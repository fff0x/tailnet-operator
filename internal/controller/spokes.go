package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	"tsunaro.io/tailnet-operator/internal/broker"
	"tsunaro.io/tailnet-operator/internal/gateway"
	"tsunaro.io/tailnet-operator/internal/policy"
	"tsunaro.io/tailnet-operator/internal/routes"
)

const (
	// spokeLabel marks the hub-side copies of a pulled fragment with the spoke's name.
	spokeLabel = "tsunaro.io/spoke"
	// routersKey is the data key of a spoke's fragment ConfigMap that lists the Headscale node IDs
	// of the spoke's routers as a JSON list.
	routersKey = "routers"
	// hubKeyField is the data key of a spoke's fragment ConfigMap that holds the public part of
	// the key the spoke asks the hub for tokens with.
	hubKeyField = "hubKey"
	// approveAnnotationPrefix + spoke name, value = pendingHash, adopts a pending fragment in
	// approval mode Manual. The annotation is not removed: once adopted it matches approvedHash and
	// is inert; a later fetch has a different hash and waits again.
	approveAnnotationPrefix = "tsunaro.io/approve-spoke."
	// spokeFetchTimeout bounds one fragment read from a spoke API server. ponytail: fragments are
	// polled on every reconcile (policyRequeue); a watch per spoke is the upgrade path once the
	// number of spokes makes 5-minute polling too coarse.
	spokeFetchTimeout = 10 * time.Second
)

// spokeFragments pulls every policy.spokes[] fragment from its cluster, validates it against the
// hub's limits plus the spoke's own tag patterns and route allowlist, and gates it per the spoke's
// approval mode. It returns the fragments to merge now and the per-spoke status to persist. A spoke
// that is unreachable or sends an invalid fragment keeps its last approved fragment merged: a hub
// never drops a spoke's live grants because of a transient failure. Only the caller's status write
// persists statuses; this function writes the hub-side copies (approved/pending ConfigMaps).
func (r *TailnetPolicyReconciler) spokeFragments(ctx context.Context, tn *tnv1.Tailnet, base []byte, in policy.Inputs, sites []tnv1.TailnetSite) ([]policy.Fragment, []tnv1.SpokeStatus, error) {
	spokes := tn.Spec.Policy.Spokes
	if err := r.pruneSpokeCopies(ctx, tn, spokes); err != nil {
		return nil, nil, err
	}
	byRouter := routerRoutes(tn, sites)
	now := metav1.Now()
	var frags []policy.Fragment
	var statuses []tnv1.SpokeStatus
	for i := range spokes {
		sp := &spokes[i]
		prev := spokeStatusOf(tn, sp.Name)
		st := tnv1.SpokeStatus{Name: sp.Name, FetchedHash: prev.FetchedHash, FetchedAt: prev.FetchedAt,
			ApprovedHash: prev.ApprovedHash, ApprovedAt: prev.ApprovedAt, HubKey: prev.HubKey,
			Conditions: slices.Clone(prev.Conditions)}
		set := func(typ string, ok bool, reason, msg string) {
			s := metav1.ConditionFalse
			if ok {
				s = metav1.ConditionTrue
			}
			setCond(&st.Conditions, tn.Generation, typ, s, reason, msg)
		}

		approved, approvedErr := r.readSpokeCopy(ctx, tn, spokeCopyName(sp.Name, "approved"))
		if approvedErr != nil {
			return nil, nil, approvedErr
		}
		if approved == nil {
			st.ApprovedHash, st.ApprovedAt = "", nil
		}

		fetched, data, reachable, reason, msg := r.fetchSpokeFragment(ctx, sp, tn.Spec.Policy.NodeBinding())
		set("SpokeReachable", reachable, reason, msg)
		if reachable {
			// The key the spoke publishes now. A spoke that publishes none, or a text that is no
			// key, gets no token; an unreachable spoke keeps the key the hub last read.
			st.HubKey = ""
			if hubKey := data[hubKeyField]; broker.KeyID(hubKey) != "" {
				st.HubKey = hubKey
			}
		}
		// The routes of the spoke's routers do not wait for the fragment: the hub's own sites
		// state them, and the spoke limits what its gateways take.
		switch {
		case sp.RoutesConfigMap == "":
			meta.RemoveStatusCondition(&st.Conditions, "SpokeRoutesPublished")
		case data == nil:
			set("SpokeRoutesPublished", false, "Unreachable", "the fragment ConfigMap of the spoke was not read, so its routers are not known; nothing is written")
		default:
			ok, reason, msg := r.publishSpokeRoutes(ctx, sp, data[routersKey], byRouter)
			set("SpokeRoutesPublished", ok, reason, msg)
		}
		valid := false
		var fetchedHash string
		if fetched != nil {
			rules := fragmentRules(tn, base, in, spokeTagPatterns(sp), prefixStrings(sp.RouteAllowlist), true)
			if err := policy.ValidateFragment(fetched, rules); err != nil {
				set("SpokeFragmentValid", false, "FragmentInvalid", err.Error())
			} else if canonical, err := policy.Normalize(fetched); err != nil {
				set("SpokeFragmentValid", false, "FragmentInvalid", err.Error())
			} else {
				valid = true
				fetchedHash = policy.Hash(canonical)
				set("SpokeFragmentValid", true, "Valid", "fragment within the hub's limits")
				if fetchedHash != prev.FetchedHash {
					st.FetchedAt = &now
				}
				st.FetchedHash = fetchedHash
			}
		} else if reachable {
			set("SpokeFragmentValid", false, reason, msg)
		} else {
			set("SpokeFragmentValid", false, "Unknown", "fragment not fetched")
		}

		// Gate.
		adopt := func(event string) error {
			if err := r.writeSpokeCopy(ctx, tn, sp.Name, "approved", fetched); err != nil {
				return err
			}
			if fetchedHash != prev.ApprovedHash && r.Recorder != nil {
				r.Recorder.Eventf(tn, corev1.EventTypeNormal, event, "spoke %s: fragment %s merged", sp.Name, short(fetchedHash))
			}
			if fetchedHash != prev.ApprovedHash {
				st.ApprovedAt = &now
			}
			st.ApprovedHash = fetchedHash
			approved = fetched
			return nil
		}
		switch {
		case !valid:
			// keep approved
		case sp.Approval != "Manual":
			if err := adopt("SpokeFragmentAdopted"); err != nil {
				return nil, nil, err
			}
		case fetchedHash == st.ApprovedHash:
			// nothing new
		case tn.Annotations[approveAnnotationPrefix+sp.Name] == fetchedHash:
			if err := adopt("SpokeFragmentApproved"); err != nil {
				return nil, nil, err
			}
		default:
			st.PendingHash = fetchedHash
			st.PendingSince = &now
			if prev.PendingHash == fetchedHash && prev.PendingSince != nil {
				st.PendingSince = prev.PendingSince
			}
			st.PendingDelta = spokeDelta(approved, fetched)
		}
		if st.PendingHash != "" {
			if err := r.writeSpokeCopy(ctx, tn, sp.Name, "pending", fetched); err != nil {
				return nil, nil, err
			}
			reason, msg := "ApprovalPending", fmt.Sprintf("fragment %s waits for annotation %s%s=%s; review ConfigMap %s/%s",
				short(st.PendingHash), approveAnnotationPrefix, sp.Name, st.PendingHash, r.OperatorNamespace, spokeCopyName(sp.Name, "pending"))
			if a := tn.Annotations[approveAnnotationPrefix+sp.Name]; a != "" {
				reason, msg = "ApprovalStale", fmt.Sprintf("annotation %s%s names %s, pending is %s; the spoke changed its fragment since — review again",
					approveAnnotationPrefix, sp.Name, short(a), short(st.PendingHash))
			}
			set("SpokeFragmentApproved", false, reason, msg)
		} else {
			if err := r.deleteSpokeCopy(ctx, tn, spokeCopyName(sp.Name, "pending")); err != nil {
				return nil, nil, err
			}
			switch {
			case st.ApprovedHash == "":
				set("SpokeFragmentApproved", false, "NothingApproved", "no fragment merged yet")
			case sp.Approval == "Manual":
				set("SpokeFragmentApproved", true, "Approved", "fragment "+short(st.ApprovedHash)+" merged")
			default:
				set("SpokeFragmentApproved", true, "Auto", "fragment "+short(st.ApprovedHash)+" merged")
			}
		}

		// Merge: Manual with a valid newer fetch merges approved ∩ fetched — removals the spoke
		// made take effect at once, additions wait for approval.
		merge := approved
		if st.PendingHash != "" && approved != nil {
			merge = intersectFragment(approved, fetched)
		}
		if merge != nil {
			frags = append(frags, policy.Fragment{Name: sp.Name, Doc: merge})
		}
		statuses = append(statuses, st)
	}
	return frags, statuses, nil
}

// spokesReady folds the per-spoke conditions into one Tailnet condition; the worst state wins.
func spokesReady(statuses []tnv1.SpokeStatus) (metav1.ConditionStatus, string, string) {
	var unreachable, invalid, pending, empty []string
	for _, s := range statuses {
		switch {
		case meta.IsStatusConditionFalse(s.Conditions, "SpokeReachable"):
			unreachable = append(unreachable, s.Name)
		case meta.IsStatusConditionFalse(s.Conditions, "SpokeFragmentValid"):
			invalid = append(invalid, s.Name)
		case s.PendingHash != "":
			pending = append(pending, s.Name)
		case s.ApprovedHash == "":
			empty = append(empty, s.Name)
		}
	}
	switch {
	case len(unreachable) > 0:
		return metav1.ConditionFalse, "SpokeUnreachable", "unreachable: " + strings.Join(unreachable, ", ")
	case len(invalid) > 0:
		return metav1.ConditionFalse, "SpokeFragmentInvalid", "invalid fragment: " + strings.Join(invalid, ", ")
	case len(pending) > 0:
		return metav1.ConditionFalse, "ApprovalPending", "waiting for approval: " + strings.Join(pending, ", ")
	case len(empty) > 0:
		return metav1.ConditionFalse, "NothingApproved", "no fragment merged yet: " + strings.Join(empty, ", ")
	}
	return metav1.ConditionTrue, "AllMerged", fmt.Sprintf("%d spoke fragments merged", len(statuses))
}

// spokeAPIConfig builds a client config for the spoke's API server from the hub-side kubeconfig
// Secret. A nil config comes with a reason and message ready for a status condition; neither ever
// carries the kubeconfig. purpose only names the caller in the user agent.
func spokeAPIConfig(ctx context.Context, c client.Reader, namespace, purpose string, sp *tnv1.SpokeRef) (*rest.Config, string, string) {
	var sec corev1.Secret
	if err := c.Get(ctx, types.NamespacedName{Namespace: namespace, Name: sp.KubeconfigSecretRef.Name}, &sec); err != nil {
		return nil, "KubeconfigMissing", fmt.Sprintf("Secret %s/%s: %s", namespace, sp.KubeconfigSecretRef.Name, statusOnly(err))
	}
	key := sp.KubeconfigSecretRef.Key
	if key == "" {
		key = "kubeconfig"
	}
	raw := sec.Data[key]
	if len(raw) == 0 {
		return nil, "KubeconfigMissing", fmt.Sprintf("Secret %s/%s has no key %q", namespace, sp.KubeconfigSecretRef.Name, key)
	}
	cfg, err := clientcmd.RESTConfigFromKubeConfig(raw)
	if err != nil {
		return nil, "KubeconfigInvalid", "kubeconfig does not parse"
	}
	if !rest.IsConfigTransportTLS(*cfg) {
		// client-go would silently drop the bearer token over plain http.
		return nil, "KubeconfigInvalid", "kubeconfig server must be https: the token is sent over TLS only"
	}
	cfg.Timeout = spokeFetchTimeout
	cfg.UserAgent = fieldOwner + "/" + purpose
	return cfg, "", ""
}

// spokeFragmentLocation is where the spoke keeps its fragment ConfigMap.
func spokeFragmentLocation(sp *tnv1.SpokeRef, operatorNamespace string) (namespace, name string) {
	namespace, name = sp.Namespace, sp.ConfigMap
	if namespace == "" {
		namespace = operatorNamespace
	}
	if name == "" {
		name = sp.Name + "-policy-fragment"
	}
	return namespace, name
}

// fetchSpokeFragment reads the spoke's fragment ConfigMap with the kubeconfig from the operator
// namespace. data is what the ConfigMap holds next to the fragment (the key the spoke publishes
// for the hub's broker, data key hubKey, and its router list, data key routers); it is nil when
// the ConfigMap was not read. With routers the router list becomes part of the fragment
// document: validated, hashed and approved with it. Messages never carry the kubeconfig or server error bodies — only our own words, the
// HTTP status and the dial target.
func (r *TailnetPolicyReconciler) fetchSpokeFragment(ctx context.Context, sp *tnv1.SpokeRef, routers bool) (frag []byte, data map[string]string, reachable bool, reason, msg string) {
	cfg, reason, msg := spokeAPIConfig(ctx, r.Client, r.OperatorNamespace, "spoke-fragment", sp)
	if cfg == nil {
		return nil, nil, false, reason, msg
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, nil, false, "KubeconfigInvalid", "kubeconfig yields no client"
	}
	ns, name := spokeFragmentLocation(sp, r.OperatorNamespace)
	ctx, cancel := context.WithTimeout(ctx, spokeFetchTimeout)
	defer cancel()
	cm, err := cs.CoreV1().ConfigMaps(ns).Get(ctx, name, metav1.GetOptions{})
	switch {
	case err == nil:
	case apierrors.IsNotFound(err):
		return nil, nil, true, "FragmentMissing", fmt.Sprintf("ConfigMap %s/%s not found on the spoke", ns, name)
	case apierrors.IsForbidden(err) || apierrors.IsUnauthorized(err):
		return nil, nil, false, "Forbidden", fmt.Sprintf("spoke API server answered %s for ConfigMap %s/%s; check the reader ServiceAccount and token", statusOnly(err), ns, name)
	default:
		return nil, nil, false, "Unreachable", fmt.Sprintf("spoke API server %s: %s", cfg.Host, statusOnly(err))
	}
	data = cm.Data
	if data == nil {
		data = map[string]string{}
	}
	doc, ok := data[policyKey]
	if !ok {
		return nil, data, true, "FragmentMissing", fmt.Sprintf("ConfigMap %s/%s has no key %q", ns, name, policyKey)
	}
	frag = []byte(doc)
	if list, ok := data[routersKey]; ok && routers {
		frag = policy.WithRouters(frag, list)
	}
	return frag, data, true, "Reachable", fmt.Sprintf("ConfigMap %s/%s read", ns, name)
}

// routerRoutes returns the routes this hub states per router: for each Headscale node ID that
// an unblocked site of tn names in advertisedBy.nodes, the prefixes of those sites, sorted.
func routerRoutes(tn *tnv1.Tailnet, sites []tnv1.TailnetSite) map[string][]string {
	rs, reserved := registryInputs(tn, sites)
	out := map[string][]string{}
	for _, shipped := range routes.Build(rs, reserved, nil).Shipped {
		for _, s := range sites {
			if s.Name != shipped.Name {
				continue
			}
			for _, id := range s.Spec.AdvertisedBy.Nodes {
				out[id] = append(out[id], shipped.Prefixes...)
			}
		}
	}
	for id := range out {
		slices.Sort(out[id])
		out[id] = slices.Compact(out[id])
	}
	return out
}

// spokeRoutesDoc is the document a spoke gateway reads with routes.fromHub: for each router the
// spoke names (routers, a JSON list of node IDs) the routes of byRouter, an empty list for a
// router without one. It returns the number of routers and of routes, and an error when a router
// would get more routes than a gateway takes.
func spokeRoutesDoc(routers string, byRouter map[string][]string) (string, int, int, error) {
	var ids []string
	_ = json.Unmarshal([]byte(routers), &ids) // no list, no routers: the document is empty
	doc, total := make(map[string][]string, len(ids)), 0
	for _, id := range ids {
		list := byRouter[id]
		if len(list) > gateway.MaxHubRoutes {
			return "", 0, 0, fmt.Errorf("router %s would get %d routes, more than the %d a gateway takes; nothing is written", id, len(list), gateway.MaxHubRoutes)
		}
		doc[id] = append([]string{}, list...)
		total += len(list)
	}
	out, err := json.Marshal(doc)
	return string(out), len(doc), total, err
}

// publishSpokeRoutes writes the routes of the spoke's routers into the routes ConfigMap on the
// spoke, and only when the document there differs. It returns a condition, never an error: the
// routes of a spoke must not stop the policy of the hub.
func (r *TailnetPolicyReconciler) publishSpokeRoutes(ctx context.Context, sp *tnv1.SpokeRef, routers string, byRouter map[string][]string) (ok bool, reason, msg string) {
	doc, nodes, total, err := spokeRoutesDoc(routers, byRouter)
	if err != nil {
		return false, "TooManyRoutes", err.Error()
	}
	cfg, reason, msg := spokeAPIConfig(ctx, r.Client, r.OperatorNamespace, "spoke-routes", sp)
	if cfg == nil {
		return false, "Unreachable", reason + ": " + msg
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return false, "Unreachable", "kubeconfig yields no client"
	}
	ns, _ := spokeFragmentLocation(sp, r.OperatorNamespace)
	ctx, cancel := context.WithTimeout(ctx, spokeFetchTimeout)
	defer cancel()
	cm, err := cs.CoreV1().ConfigMaps(ns).Get(ctx, sp.RoutesConfigMap, metav1.GetOptions{})
	if err == nil && cm.Data[gateway.HubRoutesKey] != doc {
		if cm.Data == nil {
			cm.Data = map[string]string{}
		}
		cm.Data[gateway.HubRoutesKey] = doc
		// The update carries the resourceVersion just read: a concurrent writer wins, and the next
		// reconcile writes again.
		_, err = cs.CoreV1().ConfigMaps(ns).Update(ctx, cm, metav1.UpdateOptions{FieldManager: fieldOwner})
	}
	switch {
	case err == nil:
		return true, "Published", fmt.Sprintf("ConfigMap %s/%s on the spoke holds %d routes for %d routers", ns, sp.RoutesConfigMap, total, nodes)
	case apierrors.IsNotFound(err):
		return false, "Missing", fmt.Sprintf("ConfigMap %s/%s not found on the spoke; a TailnetGateway there with routes.fromHub creates it", ns, sp.RoutesConfigMap)
	case apierrors.IsForbidden(err) || apierrors.IsUnauthorized(err):
		return false, "Forbidden", fmt.Sprintf("spoke API server answered %s for ConfigMap %s/%s; name it in policy.fragmentReader.routeConfigMaps of the spoke's chart", statusOnly(err), ns, sp.RoutesConfigMap)
	default:
		return false, "Unreachable", fmt.Sprintf("spoke API server %s: %s", cfg.Host, statusOnly(err))
	}
}

// statusOnly reduces a client-go error to its HTTP status or transport class; server bodies and
// URLs with credentials never reach a condition.
func statusOnly(err error) string {
	var st apierrors.APIStatus
	if errors.As(err, &st) && st.Status().Code != 0 {
		return fmt.Sprintf("HTTP %d", st.Status().Code)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		return "dial failed"
	}
	return "request failed"
}

func spokeTagPatterns(sp *tnv1.SpokeRef) []string {
	if len(sp.TagPatterns) > 0 {
		return sp.TagPatterns
	}
	return []string{"tag:*-" + sp.Name + "-*"}
}

func prefixStrings(ps []tnv1.GatewayPrefix) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, string(p))
	}
	return out
}

func spokeStatusOf(tn *tnv1.Tailnet, name string) tnv1.SpokeStatus {
	for _, s := range tn.Status.Spokes {
		if s.Name == name {
			return s
		}
	}
	return tnv1.SpokeStatus{Name: name}
}

func spokeCopyName(spoke, kind string) string { return spoke + "-policy-fragment-" + kind }

func short(hash string) string {
	if len(hash) > 12 {
		return hash[:12]
	}
	return hash
}

// readSpokeFragmentCopy returns the hub-side copy (approved/pending) if owner owns it; a foreign
// ConfigMap of that name counts as absent and is never read or overwritten.
func readSpokeFragmentCopy(ctx context.Context, c client.Reader, namespace, name string, owner types.UID) ([]byte, error) {
	var cm corev1.ConfigMap
	if err := c.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, &cm); err != nil {
		return nil, client.IgnoreNotFound(err)
	}
	if !ownedBy(&cm, owner) {
		log.FromContext(ctx).Error(nil, "spoke ConfigMap exists and is not owned by this Tailnet; ignoring it", "configmap", name)
		return nil, nil
	}
	data, ok := cm.Data[policyKey]
	if !ok {
		return nil, nil
	}
	return []byte(data), nil
}

func (r *TailnetPolicyReconciler) readSpokeCopy(ctx context.Context, tn *tnv1.Tailnet, name string) ([]byte, error) {
	return readSpokeFragmentCopy(ctx, r.Client, r.OperatorNamespace, name, tn.UID)
}

func (r *TailnetPolicyReconciler) writeSpokeCopy(ctx context.Context, tn *tnv1.Tailnet, spoke, kind string, data []byte) error {
	name := spokeCopyName(spoke, kind)
	var existing corev1.ConfigMap
	if err := r.Get(ctx, types.NamespacedName{Namespace: r.OperatorNamespace, Name: name}, &existing); err == nil {
		if !ownedBy(&existing, tn.UID) {
			if r.Recorder != nil {
				r.Recorder.Eventf(tn, corev1.EventTypeWarning, "ConfigMapNotOwned",
					"spoke ConfigMap %s/%s is owned by another resource; refusing to overwrite", r.OperatorNamespace, name)
			}
			return nil
		}
		if existing.Data[policyKey] == string(data) {
			return nil
		}
	} else if client.IgnoreNotFound(err) != nil {
		return err
	}
	cm := &corev1.ConfigMap{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"},
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: r.OperatorNamespace,
			Labels: map[string]string{"app.kubernetes.io/managed-by": fieldOwner, roleLabel: rolePolicyRender, spokeLabel: spoke}},
		Data: map[string]string{policyKey: string(data)},
	}
	if err := controllerutil.SetControllerReference(tn, cm, r.Scheme); err != nil {
		return err
	}
	return ssaApply(ctx, r.Client, cm)
}

func (r *TailnetPolicyReconciler) deleteSpokeCopy(ctx context.Context, tn *tnv1.Tailnet, name string) error {
	var cm corev1.ConfigMap
	if err := r.Get(ctx, types.NamespacedName{Namespace: r.OperatorNamespace, Name: name}, &cm); err != nil || !ownedBy(&cm, tn.UID) {
		return client.IgnoreNotFound(err)
	}
	return client.IgnoreNotFound(r.Delete(ctx, &cm, client.Preconditions{UID: &cm.UID}))
}

// pruneSpokeCopies removes the approved/pending copies of spokes no longer listed.
func (r *TailnetPolicyReconciler) pruneSpokeCopies(ctx context.Context, tn *tnv1.Tailnet, spokes []tnv1.SpokeRef) error {
	var cms corev1.ConfigMapList
	if err := r.List(ctx, &cms, client.InNamespace(r.OperatorNamespace), client.HasLabels{spokeLabel}); err != nil {
		return err
	}
	for i := range cms.Items {
		cm := &cms.Items[i]
		if !ownedBy(cm, tn.UID) {
			continue
		}
		listed := false
		for _, sp := range spokes {
			if sp.Name == cm.Labels[spokeLabel] {
				listed = true
			}
		}
		if !listed {
			if err := r.Delete(ctx, cm, client.Preconditions{UID: &cm.UID}); client.IgnoreNotFound(err) != nil {
				return err
			}
		}
	}
	return nil
}

// fragmentEntries flattens a fragment into comparable entries per block: canonical JSON of each
// tagOwners pair, autoApprovers.routes pair and grant object, and each router node ID.
type fragmentEntries struct{ tags, routes, grants, routers map[string]bool }

func entriesOf(frag []byte) fragmentEntries {
	e := fragmentEntries{tags: map[string]bool{}, routes: map[string]bool{}, grants: map[string]bool{}, routers: map[string]bool{}}
	for _, id := range policy.Routers(frag) {
		e.routers[id] = true
	}
	var doc struct {
		TagOwners     map[string]json.RawMessage `json:"tagOwners"`
		AutoApprovers struct {
			Routes map[string]json.RawMessage `json:"routes"`
		} `json:"autoApprovers"`
		Grants []json.RawMessage `json:"grants"`
	}
	canonical, err := policy.Normalize(frag)
	if err != nil || json.Unmarshal([]byte(canonical), &doc) != nil {
		return e
	}
	for k, v := range doc.TagOwners {
		e.tags[k+"="+string(v)] = true
	}
	for k, v := range doc.AutoApprovers.Routes {
		e.routes[k+"="+string(v)] = true
	}
	for _, g := range doc.Grants {
		e.grants[string(g)] = true
	}
	return e
}

// spokeDiff lists, per block and sorted, the entries fetched adds to and removes from approved.
func spokeDiff(approved, fetched []byte) ConsoleFragmentDiff {
	a, f := entriesOf(approved), entriesOf(fetched)
	diff := func(x, y map[string]bool) []string {
		var out []string
		for k := range y {
			if !x[k] {
				out = append(out, k)
			}
		}
		slices.Sort(out)
		return out
	}
	return ConsoleFragmentDiff{
		TagsAdded: diff(a.tags, f.tags), TagsRemoved: diff(f.tags, a.tags),
		GrantsAdded: diff(a.grants, f.grants), GrantsRemoved: diff(f.grants, a.grants),
		RoutesAdded: diff(a.routes, f.routes), RoutesRemoved: diff(f.routes, a.routes),
		RoutersAdded: diff(a.routers, f.routers), RoutersRemoved: diff(f.routers, a.routers),
	}
}

// spokeDelta counts what fetched adds to and removes from approved.
func spokeDelta(approved, fetched []byte) *tnv1.SpokeDelta {
	d := spokeDiff(approved, fetched)
	return &tnv1.SpokeDelta{
		TagsAdded: len(d.TagsAdded), TagsRemoved: len(d.TagsRemoved),
		GrantsAdded: len(d.GrantsAdded), GrantsRemoved: len(d.GrantsRemoved),
		RoutesAdded: len(d.RoutesAdded), RoutesRemoved: len(d.RoutesRemoved),
		RoutersAdded: len(d.RoutersAdded), RoutersRemoved: len(d.RoutersRemoved),
	}
}

// intersectFragment keeps the entries of approved that fetched still carries, so a spoke can shrink
// its grants without approval while every addition waits.
func intersectFragment(approved, fetched []byte) []byte {
	f := entriesOf(fetched)
	var doc struct {
		TagOwners     map[string]json.RawMessage `json:"tagOwners,omitempty"`
		AutoApprovers *struct {
			Routes map[string]json.RawMessage `json:"routes,omitempty"`
		} `json:"autoApprovers,omitempty"`
		Grants  []json.RawMessage `json:"grants,omitempty"`
		Routers []string          `json:"routers,omitempty"`
	}
	canonical, err := policy.Normalize(approved)
	if err != nil || json.Unmarshal([]byte(canonical), &doc) != nil {
		return approved
	}
	doc.Routers = slices.DeleteFunc(doc.Routers, func(id string) bool { return !f.routers[id] })
	for k, v := range doc.TagOwners {
		if !f.tags[k+"="+string(v)] {
			delete(doc.TagOwners, k)
		}
	}
	if doc.AutoApprovers != nil {
		for k, v := range doc.AutoApprovers.Routes {
			if !f.routes[k+"="+string(v)] {
				delete(doc.AutoApprovers.Routes, k)
			}
		}
		if len(doc.AutoApprovers.Routes) == 0 {
			doc.AutoApprovers = nil
		}
	}
	kept := doc.Grants[:0]
	for _, g := range doc.Grants {
		if f.grants[string(g)] {
			kept = append(kept, g)
		}
	}
	doc.Grants = kept
	out, err := json.Marshal(doc)
	if err != nil {
		return approved
	}
	return out
}
