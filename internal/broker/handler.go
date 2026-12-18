package broker

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"tsunaro.io/tailnet-operator/internal/headscale"
)

// Headscale is the part of the control server's API that the hub carries out for a spoke.
type Headscale interface {
	ListNodes(context.Context) ([]headscale.Node, error)
	DeleteNode(ctx context.Context, id string) error
	RenameNode(ctx context.Context, id, name string) error
	CreatePreAuthKey(context.Context, headscale.CreatePreAuthKeyRequest) (*headscale.PreAuthKey, error)
	ListPreAuthKeys(context.Context) ([]headscale.PreAuthKey, error)
	ExpirePreAuthKey(ctx context.Context, id string) error
	GetPolicy(context.Context) (string, error)
}

// Spoke is what the hub holds about one spoke at the time of a request.
type Spoke struct {
	// TagPatterns bound what the spoke may touch: nodes and pre-auth keys whose tags all match.
	TagPatterns   []string
	TokenLifetime time.Duration
	// PublishedKey is the key the spoke publishes now, ApprovedKey the one the admins approved.
	PublishedKey, ApprovedKey string
	// Fragment is the spoke's adopted policy fragment; nil when the hub adopted none.
	Fragment []byte
	// Headscale works with the hub's own key; nil while the hub has none.
	Headscale Headscale
}

// Backend is the hub's state behind the Handler.
type Backend interface {
	// Spoke returns nil without an error when the hub has no such tailnet or no such spoke.
	Spoke(ctx context.Context, tailnet, spoke string) (*Spoke, error)
	// Secret is the key the hub signs tokens with.
	Secret(ctx context.Context) ([]byte, error)
	// RecordRequest notes that the spoke asked for a token with a key that is not approved.
	RecordRequest(ctx context.Context, tailnet, spoke, key string, at time.Time) error
	// Seen records that the request of time at gets a token. It reports false when a request of
	// that time or a newer one got one already, so a caught request buys nothing.
	Seen(ctx context.Context, tailnet, spoke string, at time.Time) (bool, error)
}

// Handler serves the token request and the Headscale calls of spokes. It writes no log: neither
// a token nor a policy can reach one. Observe counts each answer under a fixed operation name.
type Handler struct {
	Backend Backend
	Now     func() time.Time
	Observe func(operation string, code int)
}

const (
	prefix   = "/v1/tailnets/{tailnet}/spokes/{spoke}"
	upstream = prefix + "/headscale/api/v1"
)

// refused is the one answer to every token request and every call that the hub does not accept,
// whatever the cause: an unknown spoke looks like a wrong signature.
func refused(w http.ResponseWriter) int {
	http.Error(w, "unauthorized", http.StatusUnauthorized)
	return http.StatusUnauthorized
}

func status(w http.ResponseWriter, code int) int {
	w.WriteHeader(code)
	return code
}

func answer(w http.ResponseWriter, body any) int {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body)
	return http.StatusOK
}

// Routes returns the handler of the broker's listener.
func (h *Handler) Routes() http.Handler {
	mux := http.NewServeMux()
	route := func(pattern, operation string, serve func(http.ResponseWriter, *http.Request) int) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			r.Body = http.MaxBytesReader(w, r.Body, maxBody)
			code := serve(w, r)
			if h.Observe != nil {
				h.Observe(operation, code)
			}
		})
	}
	call := func(pattern, operation string, serve func(context.Context, http.ResponseWriter, *http.Request, *Spoke) int) {
		route(pattern, operation, func(w http.ResponseWriter, r *http.Request) int {
			sp, code := h.authorize(r)
			if sp == nil {
				if code == http.StatusUnauthorized {
					return refused(w)
				}
				return status(w, code)
			}
			return serve(r.Context(), w, r, sp)
		})
	}
	route("POST "+prefix+"/token", "token", h.token)
	call("GET "+upstream+"/node", "nodes.list", listNodes)
	call("DELETE "+upstream+"/node/{id}", "node.delete", deleteNode)
	call("POST "+upstream+"/node/{id}/rename/{name}", "node.rename", renameNode)
	call("POST "+upstream+"/preauthkey", "key.create", createKey)
	call("POST "+upstream+"/preauthkey/expire", "key.expire", expireKey)
	call("GET "+upstream+"/policy", "policy.read", readPolicy)
	// Every other call of a spoke with a valid token: the hub does not carry it out.
	call(prefix+"/headscale/", "other", func(_ context.Context, w http.ResponseWriter, _ *http.Request, _ *Spoke) int {
		return status(w, http.StatusNotFound)
	})
	return mux
}

// token answers a spoke's signed request: a token for an approved key, 202 and a note for the
// admins for a key that is not approved, and the one refusal for everything else. Every token
// request must be newer than the last one the hub answered, so a request caught on the way
// gets no second token within its skew.
func (h *Handler) token(w http.ResponseWriter, r *http.Request) int {
	tailnet, spoke := r.PathValue("tailnet"), r.PathValue("spoke")
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return refused(w)
	}
	sp, err := h.Backend.Spoke(r.Context(), tailnet, spoke)
	if err != nil {
		return status(w, http.StatusServiceUnavailable)
	}
	var req TokenRequest
	now := h.Now()
	if sp == nil || !VerifySignature(sp.PublishedKey, tailnet, spoke, body, r.Header.Get(SignatureHeader)) ||
		json.Unmarshal(body, &req) != nil || req.Time.Sub(now).Abs() > MaxSkew {
		return refused(w)
	}
	if sp.ApprovedKey != sp.PublishedKey {
		if h.Backend.RecordRequest(r.Context(), tailnet, spoke, sp.PublishedKey, now) != nil {
			return status(w, http.StatusServiceUnavailable)
		}
		return status(w, http.StatusAccepted)
	}
	switch fresh, err := h.Backend.Seen(r.Context(), tailnet, spoke, req.Time); {
	case err != nil:
		return status(w, http.StatusServiceUnavailable)
	case !fresh:
		return refused(w)
	}
	secret, err := h.Backend.Secret(r.Context())
	if err != nil || len(secret) == 0 {
		return status(w, http.StatusServiceUnavailable)
	}
	expires := now.Add(sp.TokenLifetime).UTC().Truncate(time.Second)
	return answer(w, TokenResponse{ExpiresAt: expires,
		Token: Issue(secret, Claims{Tailnet: tailnet, Spoke: spoke, Key: KeyID(sp.PublishedKey), Expires: expires.Unix()})})
}

// authorize checks a call on every request: the token is the hub's and has not ended, it is for
// this spoke, the spoke is still listed, and the approved, the published and the token's key are
// one key. So a withdrawn approval, a removed spoke and a new key take effect with the next call.
func (h *Handler) authorize(r *http.Request) (*Spoke, int) {
	tailnet, spoke := r.PathValue("tailnet"), r.PathValue("spoke")
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return nil, http.StatusUnauthorized
	}
	secret, err := h.Backend.Secret(r.Context())
	if err != nil {
		return nil, http.StatusServiceUnavailable
	}
	claims, ok := Verify(secret, token, h.Now())
	if !ok || claims.Tailnet != tailnet || claims.Spoke != spoke {
		return nil, http.StatusUnauthorized
	}
	sp, err := h.Backend.Spoke(r.Context(), tailnet, spoke)
	if err != nil {
		return nil, http.StatusServiceUnavailable
	}
	// A text that is no key has the fingerprint "", and a token must not match that.
	if sp == nil || sp.ApprovedKey == "" || sp.ApprovedKey != sp.PublishedKey || claims.Key == "" || KeyID(sp.ApprovedKey) != claims.Key {
		return nil, http.StatusUnauthorized
	}
	if sp.Headscale == nil {
		return nil, http.StatusServiceUnavailable
	}
	return sp, http.StatusOK
}

func listNodes(ctx context.Context, w http.ResponseWriter, _ *http.Request, sp *Spoke) int {
	nodes, err := sp.Headscale.ListNodes(ctx)
	if err != nil {
		return status(w, http.StatusBadGateway)
	}
	return answer(w, map[string]any{"nodes": redactNodes(nodes, sp.TagPatterns)})
}

// ownNode answers 0 when the node is the spoke's, and otherwise the status to answer with.
func ownNode(ctx context.Context, sp *Spoke, id string) int {
	if !validName(id, true) {
		return http.StatusNotFound
	}
	nodes, err := sp.Headscale.ListNodes(ctx)
	if err != nil {
		return http.StatusBadGateway
	}
	if !slices.ContainsFunc(nodes, func(n headscale.Node) bool { return n.ID == id && own(n.Tags, sp.TagPatterns) }) {
		return http.StatusNotFound
	}
	return 0
}

func deleteNode(ctx context.Context, w http.ResponseWriter, r *http.Request, sp *Spoke) int {
	id := r.PathValue("id")
	if code := ownNode(ctx, sp, id); code != 0 {
		return status(w, code)
	}
	if sp.Headscale.DeleteNode(ctx, id) != nil {
		return status(w, http.StatusBadGateway)
	}
	return answer(w, struct{}{})
}

func renameNode(ctx context.Context, w http.ResponseWriter, r *http.Request, sp *Spoke) int {
	id, name := r.PathValue("id"), r.PathValue("name")
	if !validName(name, false) {
		return status(w, http.StatusNotFound)
	}
	if code := ownNode(ctx, sp, id); code != 0 {
		return status(w, code)
	}
	if sp.Headscale.RenameNode(ctx, id, name) != nil {
		return status(w, http.StatusBadGateway)
	}
	return answer(w, struct{}{})
}

// createKey forwards the fields the operator's client sends, never the raw body: a key for a
// user, which Headscale's API also offers, cannot be asked for.
func createKey(ctx context.Context, w http.ResponseWriter, r *http.Request, sp *Spoke) int {
	var req headscale.CreatePreAuthKeyRequest
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		return status(w, http.StatusBadRequest)
	}
	if !own(req.ACLTags, sp.TagPatterns) {
		return status(w, http.StatusForbidden)
	}
	key, err := sp.Headscale.CreatePreAuthKey(ctx, req)
	if err != nil {
		return status(w, http.StatusBadGateway)
	}
	return answer(w, map[string]any{"preAuthKey": key})
}

func expireKey(ctx context.Context, w http.ResponseWriter, r *http.Request, sp *Spoke) int {
	var req struct {
		ID string `json:"id"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		return status(w, http.StatusBadRequest)
	}
	keys, err := sp.Headscale.ListPreAuthKeys(ctx)
	if err != nil {
		return status(w, http.StatusBadGateway)
	}
	if !slices.ContainsFunc(keys, func(k headscale.PreAuthKey) bool { return k.ID == req.ID && own(k.ACLTags, sp.TagPatterns) }) {
		return status(w, http.StatusNotFound)
	}
	if sp.Headscale.ExpirePreAuthKey(ctx, req.ID) != nil {
		return status(w, http.StatusBadGateway)
	}
	return answer(w, struct{}{})
}

func readPolicy(ctx context.Context, w http.ResponseWriter, _ *http.Request, sp *Spoke) int {
	live, err := sp.Headscale.GetPolicy(ctx)
	if err != nil {
		return status(w, http.StatusBadGateway)
	}
	redacted, err := redactPolicy(live, sp.Fragment)
	if err != nil {
		return status(w, http.StatusBadGateway)
	}
	return answer(w, map[string]string{"policy": redacted})
}
