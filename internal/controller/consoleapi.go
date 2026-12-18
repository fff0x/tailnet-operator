package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"golang.org/x/time/rate"
	authv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	"tsunaro.io/tailnet-operator/internal/headscale"
	operatormetrics "tsunaro.io/tailnet-operator/internal/metrics"
	"tsunaro.io/tailnet-operator/internal/policy"
)

// ConsoleAPIAudience is the audience of the projected ServiceAccount token the console presents.
// A token for this audience is useless against the Kubernetes API server.
const ConsoleAPIAudience = "tailnet-operator"

// ConsoleAPI serves the console the Headscale data it has no key for (users, tagged nodes and the
// live policy of one Tailnet), the gateways of the hub and its spokes, and a spoke's pending
// fragment. With Actions it also carries out the changes a console admin may ask for (approve a
// fragment, restart a gateway, approve or withdraw a spoke's key), so the console itself needs no
// right to delete a Pod or to patch a Tailnet. Only the ServiceAccount
// named by Subject may call it. Responses carry personal data; nothing of a request or response
// reaches logs, status, events or metric labels.
type ConsoleAPI struct {
	Client            client.Client
	OperatorNamespace string
	Subject           string
	Metrics           *operatormetrics.Metrics
	// Actions admits the write paths; the chart sets it with console.accessManagement.
	Actions bool
	// FourEyes says that the console asks two admins for an approval. Then the final approval
	// of a spoke's key needs the first one in the record, so one call cannot give both.
	FourEyes bool
}

// ConsoleNode is the subset of a tagged node the console map needs.
type ConsoleNode struct {
	Name     string     `json:"name"`
	Online   bool       `json:"online"`
	LastSeen *time.Time `json:"lastSeen,omitempty"`
	Tags     []string   `json:"tags"`
}

// Handler authenticates every request before routing it.
func (a *ConsoleAPI) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/tailnets/{name}/users", a.serve(func(ctx context.Context, hs *headscale.Client, _ *tnv1.Tailnet) (any, error) {
		users, err := hs.ListUsers(ctx)
		if users == nil {
			users = []headscale.User{}
		}
		return map[string]any{"users": users}, err
	}))
	mux.HandleFunc("GET /v1/tailnets/{name}/nodes", a.serve(func(ctx context.Context, hs *headscale.Client, _ *tnv1.Tailnet) (any, error) {
		nodes, err := hs.ListNodes(ctx)
		out := []ConsoleNode{}
		for _, n := range nodes {
			// Untagged nodes are personal devices; their names never leave the operator.
			if len(n.Tags) == 0 {
				continue
			}
			name := n.GivenName
			if name == "" {
				name = n.Name
			}
			out = append(out, ConsoleNode{Name: name, Online: n.Online, LastSeen: n.LastSeen, Tags: n.Tags})
		}
		return map[string]any{"nodes": out}, err
	}))
	mux.HandleFunc("GET /v1/tailnets/{name}/policy", a.serve(func(ctx context.Context, hs *headscale.Client, tn *tnv1.Tailnet) (any, error) {
		live, err := hs.GetPolicy(ctx)
		out := map[string]any{"policy": live}
		if err == nil {
			if origins := a.origins(ctx, tn, live); origins != nil {
				out["origins"] = origins
			}
		}
		return out, err
	}))
	mux.HandleFunc("GET /v1/tailnets/{name}/gateways", a.onTailnet(func(ctx context.Context, tn *tnv1.Tailnet, _ *http.Request) (any, int) {
		return map[string]any{"gateways": a.consoleGateways(ctx, tn)}, http.StatusOK
	}))
	mux.HandleFunc("GET /v1/tailnets/{name}/spokes/{spoke}/fragment", a.onTailnet(func(ctx context.Context, tn *tnv1.Tailnet, r *http.Request) (any, int) {
		frag, ok := a.consoleFragment(ctx, tn, r.PathValue("spoke"))
		if !ok {
			return nil, http.StatusNotFound
		}
		return frag, http.StatusOK
	}))
	if a.Actions {
		mux.HandleFunc("POST /v1/tailnets/{name}/spokes/{spoke}/approve", a.onTailnet(func(ctx context.Context, tn *tnv1.Tailnet, r *http.Request) (any, int) {
			act, ok := readAction(r)
			if !ok {
				return nil, http.StatusBadRequest
			}
			return nil, a.approveSpoke(ctx, tn, r.PathValue("spoke"), act.Hash)
		}))
		mux.HandleFunc("POST /v1/tailnets/{name}/spokes/{spoke}/key", a.onTailnet(func(ctx context.Context, tn *tnv1.Tailnet, r *http.Request) (any, int) {
			act, ok := readAction(r)
			if !ok {
				return nil, http.StatusBadRequest
			}
			return nil, a.approveSpokeKey(ctx, tn, r.PathValue("spoke"), act)
		}))
		mux.HandleFunc("DELETE /v1/tailnets/{name}/spokes/{spoke}/key", a.onTailnet(func(ctx context.Context, tn *tnv1.Tailnet, r *http.Request) (any, int) {
			return nil, a.withdrawSpokeKey(ctx, tn, r.PathValue("spoke"))
		}))
		mux.HandleFunc("POST /v1/tailnets/{name}/gateways/{gateway}/restart", a.onTailnet(func(ctx context.Context, tn *tnv1.Tailnet, r *http.Request) (any, int) {
			act, ok := readAction(r)
			if !ok {
				return nil, http.StatusBadRequest
			}
			return nil, a.restartGateway(ctx, tn, act, r.PathValue("gateway"))
		}))
	}
	tokens := rate.NewLimiter(tokenReviewLimit, tokenReviewBurst)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if code := a.authenticate(r, tokens); code != http.StatusOK {
			w.WriteHeader(code)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// tokenReviewTimeout bounds the token review of one request. Nothing is served before it, so an
// API server that does not answer must not hold the request until the caller gives up. A
// variable for the tests.
var tokenReviewTimeout = 5 * time.Second

// tokenReviewLimit and tokenReviewBurst bound how often the API server is asked about a token.
// The console asks a few times in 15 seconds, so it stays far below.
// ponytail: one allowance for every caller, so a flood from inside the cluster takes the
// console's share; the NetworkPolicy keeps everybody else out, and no verdict is cached. An
// allowance per caller would need a name before the review that names it.
var (
	tokenReviewLimit = rate.Limit(20)
	tokenReviewBurst = 40
)

func (a *ConsoleAPI) authenticate(r *http.Request, tokens *rate.Limiter) int {
	log := logf.FromContext(r.Context()).WithName("console-api")
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || token == "" {
		log.Info("request rejected", "reason", "no bearer token")
		return http.StatusUnauthorized
	}
	if !tokens.Allow() {
		// No log line: whoever floods the API would write the operator's log.
		return http.StatusTooManyRequests
	}
	tr := &authv1.TokenReview{Spec: authv1.TokenReviewSpec{Token: token, Audiences: []string{ConsoleAPIAudience}}}
	ctx, cancel := context.WithTimeout(r.Context(), tokenReviewTimeout)
	defer cancel()
	if err := a.Client.Create(ctx, tr); err != nil {
		log.Error(err, "token review failed")
		return http.StatusServiceUnavailable
	}
	switch {
	case !tr.Status.Authenticated || !slices.Contains(tr.Status.Audiences, ConsoleAPIAudience):
		log.Info("request rejected", "reason", "token not valid for the console API")
		return http.StatusUnauthorized
	case tr.Status.User.Username != a.Subject:
		log.Info("request rejected", "reason", "caller is not the console")
		return http.StatusForbidden
	}
	return http.StatusOK
}

// origins returns the grant origins of the Tailnet's render while the live policy equals it, and nil
// otherwise: a record of another policy would name wrong origins. Only a rendered ConfigMap this
// Tailnet owns counts.
func (a *ConsoleAPI) origins(ctx context.Context, tn *tnv1.Tailnet, live string) json.RawMessage {
	if tn.Spec.Policy.BaseConfigMap == "" || tn.Spec.Policy.Mode == "Export" {
		return nil
	}
	var cm corev1.ConfigMap
	if err := a.Client.Get(ctx, types.NamespacedName{Namespace: a.OperatorNamespace, Name: renderedConfigMap(tn)}, &cm); err != nil || !ownedBy(&cm, tn.UID) {
		return nil
	}
	record, rendered := cm.Data[originsKey], cm.Data[policyKey]
	if !json.Valid([]byte(record)) {
		return nil
	}
	want, err := policy.Normalize([]byte(rendered))
	if err != nil {
		return nil
	}
	if got, err := policy.Normalize([]byte(live)); err != nil || got != want {
		return nil
	}
	return json.RawMessage(record)
}

func (a *ConsoleAPI) serve(read func(context.Context, *headscale.Client, *tnv1.Tailnet) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		log := logf.FromContext(ctx).WithName("console-api")
		var tn tnv1.Tailnet
		if err := a.Client.Get(ctx, types.NamespacedName{Name: r.PathValue("name")}, &tn); err != nil {
			if apierrors.IsNotFound(err) {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			log.Error(err, "read Tailnet failed")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		key, err := readWorkingKey(ctx, a.Client, a.OperatorNamespace, tn.Name)
		if err != nil {
			log.Info("working API key unavailable", "tailnet", tn.Name)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		apiURL := apiEndpoint(&tn)
		body, err := read(ctx, headscale.New(apiURL, key, a.Metrics.Headscale(tn.Name)), &tn)
		if err != nil {
			// headscale errors are sanitized; the upstream body is never read or forwarded.
			log.Info("Headscale read failed", "tailnet", tn.Name, "error", err.Error())
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(body)
	}
}
