package controller

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	"tsunaro.io/tailnet-operator/internal/broker"
)

// spokeGatewayTimeout bounds one spoke's gateway read. The spokes are read at the same time, so
// an unreachable one costs the console this much, not this much per spoke.
const spokeGatewayTimeout = 2 * time.Second

// ConsoleCondition is one condition as the console shows it.
type ConsoleCondition struct {
	Status  string `json:"status"`
	Reason  string `json:"reason,omitempty"`
	Message string `json:"message,omitempty"`
}

// ConsoleGateway is one TailnetGateway for the console. Cluster is empty for this hub and the
// spoke's name otherwise. Restartable means: the gateway's Pod is stale, it is readable, and an
// admin may have the operator delete it.
type ConsoleGateway struct {
	Cluster     string           `json:"cluster,omitempty"`
	Name        string           `json:"name"`
	Hostname    string           `json:"hostname,omitempty"`
	Ready       ConsoleCondition `json:"ready"`
	Workload    ConsoleCondition `json:"workload"`
	PodUID      string           `json:"podUID,omitempty"`
	Restartable bool             `json:"restartable"`
}

// ConsoleFragmentDiff lists the entries a pending spoke fragment adds to and removes from the
// approved one: the canonical JSON of each tagOwners pair, autoApprovers.routes pair and grant,
// and the node ID of each router.
type ConsoleFragmentDiff struct {
	TagsAdded     []string `json:"tagsAdded,omitempty"`
	TagsRemoved   []string `json:"tagsRemoved,omitempty"`
	RoutesAdded   []string `json:"routesAdded,omitempty"`
	RoutesRemoved []string `json:"routesRemoved,omitempty"`
	// Router node IDs; set only where the hub binds route approval to nodes.
	RoutersAdded   []string `json:"routersAdded,omitempty"`
	RoutersRemoved []string `json:"routersRemoved,omitempty"`
	GrantsAdded    []string `json:"grantsAdded,omitempty"`
	GrantsRemoved  []string `json:"grantsRemoved,omitempty"`
}

func (d ConsoleFragmentDiff) empty() bool {
	return len(d.TagsAdded)+len(d.TagsRemoved)+len(d.RoutesAdded)+len(d.RoutesRemoved)+
		len(d.RoutersAdded)+len(d.RoutersRemoved)+len(d.GrantsAdded)+len(d.GrantsRemoved) == 0
}

// ConsoleFragment is one spoke's fragment state and what its pending fragment would change.
type ConsoleFragment struct {
	Spoke        string              `json:"spoke"`
	Approval     string              `json:"approval"`
	FetchedHash  string              `json:"fetchedHash,omitempty"`
	ApprovedHash string              `json:"approvedHash,omitempty"`
	PendingHash  string              `json:"pendingHash,omitempty"`
	Diff         ConsoleFragmentDiff `json:"diff"`
}

// consoleAction is the body of a change the console asks for; it never carries free text.
type consoleAction struct {
	Hash    string `json:"hash,omitempty"`
	Cluster string `json:"cluster,omitempty"`
	PodUID  string `json:"podUID,omitempty"`
	// Key is the spoke key an admin saw and approves; Step is "first" for the first of two
	// admins and "final" for the approval that takes effect.
	Key  string `json:"key,omitempty"`
	Step string `json:"step,omitempty"`
}

// onTailnet resolves the Tailnet named in the path and runs do, which needs no Headscale key. A
// nil body answers with the code alone, so a change can answer 204.
func (a *ConsoleAPI) onTailnet(do func(context.Context, *tnv1.Tailnet, *http.Request) (any, int)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		log := logf.FromContext(r.Context()).WithName("console-api")
		var tn tnv1.Tailnet
		if err := a.Client.Get(r.Context(), types.NamespacedName{Name: r.PathValue("name")}, &tn); err != nil {
			if apierrors.IsNotFound(err) {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			log.Error(err, "read Tailnet failed")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		body, code := do(r.Context(), &tn, r)
		if body == nil {
			w.WriteHeader(code)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(body)
	}
}

func readAction(r *http.Request) (consoleAction, bool) {
	var act consoleAction
	if json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&act) != nil {
		return act, false
	}
	return act, true
}

func conditionOf(conditions []metav1.Condition, typ string) ConsoleCondition {
	c := meta.FindStatusCondition(conditions, typ)
	if c == nil {
		return ConsoleCondition{Status: string(metav1.ConditionUnknown)}
	}
	return ConsoleCondition{Status: string(c.Status), Reason: c.Reason, Message: c.Message}
}

// consoleGateways reports this hub's gateways of the Tailnet and those of every spoke that lets
// the fragment reader see them. A spoke the hub cannot reach, or that did not opt in, has no row.
func (a *ConsoleAPI) consoleGateways(ctx context.Context, tn *tnv1.Tailnet) []ConsoleGateway {
	out := a.hubGateways(ctx, tn)
	spokes := tn.Spec.Policy.Spokes
	rows := make([][]ConsoleGateway, len(spokes))
	var wg sync.WaitGroup
	for i := range spokes {
		sp := &spokes[i]
		if meta.IsStatusConditionFalse(spokeStatusOf(tn, sp.Name).Conditions, "SpokeReachable") {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			rows[i] = a.spokeGateways(ctx, sp)
		}()
	}
	wg.Wait()
	for _, row := range rows {
		out = append(out, row...)
	}
	slices.SortFunc(out, func(x, y ConsoleGateway) int {
		return strings.Compare(x.Cluster+"/"+x.Name, y.Cluster+"/"+y.Name)
	})
	return out
}

func (a *ConsoleAPI) hubGateways(ctx context.Context, tn *tnv1.Tailnet) []ConsoleGateway {
	var list tnv1.TailnetGatewayList
	if err := a.Client.List(ctx, &list); err != nil {
		logf.FromContext(ctx).WithName("console-api").Info("gateway list failed", "tailnet", tn.Name)
		return nil
	}
	var out []ConsoleGateway
	for i := range list.Items {
		if g := &list.Items[i]; string(g.Spec.TailnetRef.Name) == tn.Name {
			out = append(out, a.gatewayRow(ctx, a.Client, a.OperatorNamespace, "", g))
		}
	}
	return out
}

// spokeGateways reads the spoke's gateways with the hub's fragment-reader kubeconfig. Listing them
// is itself the opt-in: without policy.fragmentReader.restartGateways the spoke grants no access
// to the kind, the list is forbidden, and the spoke contributes no row.
func (a *ConsoleAPI) spokeGateways(ctx context.Context, sp *tnv1.SpokeRef) []ConsoleGateway {
	c, namespace := a.spokeClient(ctx, sp)
	if c == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, spokeGatewayTimeout)
	defer cancel()
	var list tnv1.TailnetGatewayList
	if err := c.List(ctx, &list); err != nil {
		return nil
	}
	out := make([]ConsoleGateway, 0, len(list.Items))
	for i := range list.Items {
		out = append(out, a.gatewayRow(ctx, c, namespace, sp.Name, &list.Items[i]))
	}
	return out
}

// spokeClient dials the spoke's API server and returns the namespace its gateway Pods live in: the
// one holding the fragment ConfigMap, which is the spoke's operator namespace.
func (a *ConsoleAPI) spokeClient(ctx context.Context, sp *tnv1.SpokeRef) (client.Client, string) {
	cfg, _, _ := spokeAPIConfig(ctx, a.Client, a.OperatorNamespace, "spoke-gateways", sp)
	if cfg == nil {
		return nil, ""
	}
	cfg.Timeout = spokeGatewayTimeout
	c, err := client.New(cfg, client.Options{Scheme: a.Client.Scheme()})
	if err != nil {
		return nil, ""
	}
	namespace, _ := spokeFragmentLocation(sp, a.OperatorNamespace)
	return c, namespace
}

// gatewayRow describes one gateway and whether an admin may restart it. Only a stale Pod may be
// restarted; reading it is the second gate, because the fragment reader is allowed to read only
// the Pods of the gateways the spoke's chart lists.
func (a *ConsoleAPI) gatewayRow(ctx context.Context, c client.Reader, namespace, cluster string, g *tnv1.TailnetGateway) ConsoleGateway {
	row := ConsoleGateway{Cluster: cluster, Name: g.Name, Hostname: g.Spec.Hostname,
		Ready:    conditionOf(g.Status.Conditions, "Ready"),
		Workload: conditionOf(g.Status.Conditions, "WorkloadCurrent")}
	if !a.Actions || row.Workload.Reason != "PodTemplateStale" {
		return row
	}
	var pod corev1.Pod
	if c.Get(ctx, types.NamespacedName{Namespace: namespace, Name: g.Name + "-0"}, &pod) != nil || pod.DeletionTimestamp != nil {
		return row
	}
	row.PodUID, row.Restartable = string(pod.UID), true
	return row
}

// consoleFragment reports what the spoke's pending fragment would change. The entries come from
// the hub-side copies this Tailnet owns, so a fragment of a foreign ConfigMap is never shown.
func (a *ConsoleAPI) consoleFragment(ctx context.Context, tn *tnv1.Tailnet, spoke string) (ConsoleFragment, bool) {
	i := slices.IndexFunc(tn.Spec.Policy.Spokes, func(s tnv1.SpokeRef) bool { return s.Name == spoke })
	if i < 0 {
		return ConsoleFragment{}, false
	}
	st := spokeStatusOf(tn, spoke)
	approval := tn.Spec.Policy.Spokes[i].Approval
	if approval == "" {
		approval = "Auto"
	}
	out := ConsoleFragment{Spoke: spoke, Approval: approval,
		FetchedHash: st.FetchedHash, ApprovedHash: st.ApprovedHash, PendingHash: st.PendingHash}
	if st.PendingHash == "" {
		return out, true
	}
	approved, err := readSpokeFragmentCopy(ctx, a.Client, a.OperatorNamespace, spokeCopyName(spoke, "approved"), tn.UID)
	if err != nil {
		return out, true
	}
	pending, err := readSpokeFragmentCopy(ctx, a.Client, a.OperatorNamespace, spokeCopyName(spoke, "pending"), tn.UID)
	if err != nil || pending == nil {
		return out, true
	}
	out.Diff = spokeDiff(approved, pending)
	return out, true
}

// approveSpoke writes the approve annotation the policy controller waits for. The hub adopts the
// fragment only while the annotation names the hash it fetched, so an approval of a hash that is
// no longer pending stays inert and is reported as ApprovalStale.
func (a *ConsoleAPI) approveSpoke(ctx context.Context, tn *tnv1.Tailnet, spoke, hash string) int {
	if !slices.ContainsFunc(tn.Spec.Policy.Spokes, func(s tnv1.SpokeRef) bool { return s.Name == spoke }) {
		return http.StatusNotFound
	}
	if hash == "" || spokeStatusOf(tn, spoke).PendingHash != hash {
		return http.StatusConflict
	}
	before := tn.DeepCopy()
	if tn.Annotations == nil {
		tn.Annotations = map[string]string{}
	}
	tn.Annotations[approveAnnotationPrefix+spoke] = hash
	if err := a.Client.Patch(ctx, tn, client.MergeFrom(before)); err != nil {
		logf.FromContext(ctx).WithName("console-api").Info("spoke approval failed", "tailnet", tn.Name, "spoke", spoke)
		if apierrors.IsConflict(err) {
			return http.StatusConflict
		}
		return http.StatusBadGateway
	}
	return http.StatusNoContent
}

// approveSpokeKey approves the key a spoke asked the hub for a token with. It refuses unless the
// request still names the key the admin saw: a spoke that changed its key meanwhile waits again.
// It also refuses a key the spoke does not publish now. The hub issues a token for the published
// key only, so an approval of another key would wait until the spoke publishes that key again.
// The write carries the resource version of the Tailnet the published key was read from.
func (a *ConsoleAPI) approveSpokeKey(ctx context.Context, tn *tnv1.Tailnet, spoke string, act consoleAction) int {
	if !slices.ContainsFunc(tn.Spec.Policy.Spokes, func(s tnv1.SpokeRef) bool { return s.Name == spoke }) {
		return http.StatusNotFound
	}
	if act.Step != "first" && act.Step != "final" {
		return http.StatusBadRequest
	}
	if act.Key == "" || spokeStatusOf(tn, spoke).HubKey != act.Key {
		return http.StatusConflict
	}
	approved := false
	err := changeSpokeKeys(ctx, a.Client, tn, func(s broker.State) bool {
		approved = s.Approve(spoke, act.Key, act.Step == "final", a.FourEyes)
		// A request signed before the approval gets no token: the approval is itself the newest
		// request the hub counts as answered.
		if approved && act.Step == "final" {
			s.Seen(spoke, time.Now())
		}
		return approved
	})
	return a.spokeKeyAnswer(ctx, tn, spoke, "approval", approved, err)
}

// withdrawSpokeKey takes a spoke's approval back. The broker reads the record on every call, so
// the spoke's running token ends with the next one.
func (a *ConsoleAPI) withdrawSpokeKey(ctx context.Context, tn *tnv1.Tailnet, spoke string) int {
	withdrawn := false
	err := changeSpokeKeys(ctx, a.Client, tn, func(s broker.State) bool {
		withdrawn = s.Withdraw(spoke)
		return withdrawn
	})
	return a.spokeKeyAnswer(ctx, tn, spoke, "withdrawal", withdrawn, err)
}

func (a *ConsoleAPI) spokeKeyAnswer(ctx context.Context, tn *tnv1.Tailnet, spoke, what string, changed bool, err error) int {
	switch {
	case err != nil:
		logf.FromContext(ctx).WithName("console-api").Info("spoke key "+what+" failed", "tailnet", tn.Name, "spoke", spoke)
		return statusFor(err, http.StatusBadGateway)
	case !changed:
		return http.StatusConflict
	}
	logf.FromContext(ctx).WithName("console-api").Info("spoke key "+what, "tailnet", tn.Name, "spoke", spoke)
	return http.StatusNoContent
}

// restartGateway deletes the gateway's Pod so the StatefulSet (OnDelete) recreates it from the
// template the spec wants. It refuses unless the Pod is stale and still the one the console saw:
// a second click, or a page left open, deletes nothing.
func (a *ConsoleAPI) restartGateway(ctx context.Context, tn *tnv1.Tailnet, act consoleAction, name string) int {
	c, namespace := client.Client(a.Client), a.OperatorNamespace
	g := &tnv1.TailnetGateway{}
	if act.Cluster != "" {
		i := slices.IndexFunc(tn.Spec.Policy.Spokes, func(s tnv1.SpokeRef) bool { return s.Name == act.Cluster })
		if i < 0 {
			return http.StatusNotFound
		}
		if c, namespace = a.spokeClient(ctx, &tn.Spec.Policy.Spokes[i]); c == nil {
			return http.StatusBadGateway
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, spokeGatewayTimeout)
		defer cancel()
	}
	if err := c.Get(ctx, types.NamespacedName{Name: name}, g); err != nil {
		return statusFor(err, http.StatusBadGateway)
	}
	if act.Cluster == "" && string(g.Spec.TailnetRef.Name) != tn.Name {
		return http.StatusNotFound
	}
	if act.PodUID == "" || conditionOf(g.Status.Conditions, "WorkloadCurrent").Reason != "PodTemplateStale" {
		return http.StatusConflict
	}
	uid := types.UID(act.PodUID)
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name + "-0"}}
	if err := c.Delete(ctx, pod, client.Preconditions{UID: &uid}); err != nil {
		logf.FromContext(ctx).WithName("console-api").Info("gateway restart failed", "gateway", name, "cluster", act.Cluster)
		return statusFor(err, http.StatusBadGateway)
	}
	logf.FromContext(ctx).WithName("console-api").Info("gateway Pod deleted on request", "gateway", name, "cluster", act.Cluster)
	return http.StatusNoContent
}

// statusFor maps an API-server error to the answer the console shows: a Pod that changed or went
// away is a conflict, not a failure of the operator.
func statusFor(err error, fallback int) int {
	switch {
	case apierrors.IsNotFound(err), apierrors.IsConflict(err):
		return http.StatusConflict
	case apierrors.IsForbidden(err), apierrors.IsUnauthorized(err):
		return http.StatusForbidden
	}
	return fallback
}
