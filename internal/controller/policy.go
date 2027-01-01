package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	"tsunaro.io/tailnet-operator/internal/broker"
	"tsunaro.io/tailnet-operator/internal/gateway"
	"tsunaro.io/tailnet-operator/internal/headscale"
	operatormetrics "tsunaro.io/tailnet-operator/internal/metrics"
	"tsunaro.io/tailnet-operator/internal/naming"
	"tsunaro.io/tailnet-operator/internal/policy"
	"tsunaro.io/tailnet-operator/internal/routes"
)

const (
	// policyKey is the ConfigMap key of both the base and the rendered policy.
	policyKey = "policy"
	// originsKey of the rendered ConfigMap holds what added each grant (policy.GrantOrigin, JSON).
	// A fragment ConfigMap has none.
	originsKey = "origins"
	// maxRenderBytes bounds the rendered policy and its origin record together, below the 1 MiB
	// of a ConfigMap (rule 5 of the TailnetGrant rule in grants.go).
	maxRenderBytes = 900 << 10
	// roleLabel tells the operator's ConfigMaps apart (dns hosts file vs rendered policy) so one
	// feature switching off never deletes the other's output.
	roleLabel        = "tsunaro.io/role"
	roleDNSHosts     = "dns-hosts"
	rolePolicyRender = "policy-rendered"

	policyRequeue = 5 * time.Minute
	// policyRetry is the wait after the first rejected/failed write; it doubles per consecutive
	// failure. A rejection caused by a node re-registering (test src "resolved to no IP addresses")
	// or by a Headscale-side blocker (duplicate users) clears without any Kubernetes event, so
	// rejected writes stay at policyRejectedMax; transport failures back off to policyRequeue.
	policyRetry       = 15 * time.Second
	policyRejectedMax = time.Minute
)

// TailnetPolicyReconciler owns the control server's policy for a Tailnet: it renders the base
// document from a ConfigMap plus what the bound egress/ingress CRs imply, publishes the result in a
// ConfigMap for review and — in Apply mode — writes it to the server whenever the live policy
// differs. Rendering never removes base content; Headscale validates before storing, so a rejected
// write leaves the previous policy active and shows up as PolicyApplied=False/PolicyRejected.
type TailnetPolicyReconciler struct {
	Metrics *operatormetrics.Metrics
	client.Client
	Scheme            *runtime.Scheme
	Recorder          record.EventRecorder
	OperatorNamespace string
	// Now is the clock that decides when a TailnetGrant expires; nil means time.Now.
	Now func() time.Time

	mu       sync.Mutex
	failures map[string]int // consecutive rejected/failed writes per Tailnet
}

// retryAfter records one more failed write for the Tailnet and returns the backoff before the next
// try, capped at limit.
func (r *TailnetPolicyReconciler) retryAfter(name string, limit time.Duration) time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failures == nil {
		r.failures = map[string]int{}
	}
	n := r.failures[name]
	r.failures[name] = n + 1
	return min(policyRetry<<min(n, 10), limit)
}

func (r *TailnetPolicyReconciler) clearRetry(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.failures, name)
}

// Reconcile wraps reconcile: a TailnetGrant expires without any Kubernetes event, so the next
// reconcile is due at the next expiry at the latest. A failed reconcile keeps its error backoff.
func (r *TailnetPolicyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	run := &grantRun{}
	res, err := r.reconcile(ctx, req, run)
	if err == nil && !run.next.IsZero() && run.stage != grantsNotWriter {
		if wait := max(run.next.Sub(r.now()), time.Second); res.RequeueAfter == 0 || wait < res.RequeueAfter {
			res.RequeueAfter = wait
		}
	}
	return res, err
}

func (r *TailnetPolicyReconciler) reconcile(ctx context.Context, req ctrl.Request, run *grantRun) (ctrl.Result, error) {
	l := log.FromContext(ctx)
	var tn tnv1.Tailnet
	if err := r.Get(ctx, req.NamespacedName, &tn); err != nil {
		r.clearRetry(req.Name)
		if apierrors.IsNotFound(err) {
			r.Metrics.Delete("Tailnet", req.Namespace, req.Name)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	// Grants are read before any exit below: every exit reports on them (grantStatus) and the
	// wrapper needs the next expiry.
	grants, err := r.boundGrants(ctx, tn.Name)
	if err != nil {
		return ctrl.Result{}, err
	}
	run.now, run.grants = r.now(), grants
	run.next = nextExpiry(run.now, grants)
	defer func() { r.grantStatus(ctx, run) }()
	spec := tn.Spec.Policy
	if spec.BaseConfigMap == "" && spec.Mode != "Export" {
		run.stage = grantsNotWriter
		return ctrl.Result{}, r.off(ctx, &tn)
	}
	// Idle reconciliations expose a zero baseline before later events, so increase() can
	// observe the first error or replay batch rather than starting with its nonzero total.
	r.Metrics.PolicyError(tn.Name, false)
	r.Metrics.Approved(tn.Name, 0)

	if spec.Mode == "Export" {
		run.stage = grantsNotWriter // a spoke never renders grants into its fragment
		return r.export(ctx, &tn)
	}

	// Base document.
	var baseCM corev1.ConfigMap
	if err := r.Get(ctx, types.NamespacedName{Namespace: r.OperatorNamespace, Name: spec.BaseConfigMap}, &baseCM); err != nil {
		if client.IgnoreNotFound(err) != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: time.Minute}, r.status(ctx, tn.Name, func(t *tnv1.Tailnet) {
			setCond(&t.Status.Conditions, t.Generation, "PolicyRendered", metav1.ConditionFalse, "BaseMissing",
				fmt.Sprintf("ConfigMap %s/%s not found", r.OperatorNamespace, spec.BaseConfigMap))
		})
	}
	base, ok := baseCM.Data[policyKey]
	if !ok {
		return ctrl.Result{RequeueAfter: time.Minute}, r.status(ctx, tn.Name, func(t *tnv1.Tailnet) {
			setCond(&t.Status.Conditions, t.Generation, "PolicyRendered", metav1.ConditionFalse, "BaseMissing",
				fmt.Sprintf("ConfigMap %s has no key %q", spec.BaseConfigMap, policyKey))
		})
	}

	// Render.
	in, skipped, sites, err := r.collect(ctx, &tn)
	if err != nil {
		return ctrl.Result{}, err
	}
	// Site status is written on every exit below from the freshest node list this reconcile
	// obtained (nil when the control server was not queried).
	var nodes []headscale.Node
	var stray []advertiser // nodes the route binding kept from approval; nil without the binding
	defer func() { r.siteStatus(ctx, &tn, sites, nodes, stray) }()
	// Spoke fragments committed here after review; a missing one fails closed rather than dropping
	// the spoke's grants from a live policy.
	frags, missing, err := r.readFragments(ctx, spec.FragmentConfigMaps)
	if err != nil {
		return ctrl.Result{}, err
	}
	if missing != "" {
		return ctrl.Result{RequeueAfter: time.Minute}, r.status(ctx, tn.Name, func(t *tnv1.Tailnet) {
			setCond(&t.Status.Conditions, t.Generation, "PolicyRendered", metav1.ConditionFalse, "FragmentMissing",
				fmt.Sprintf("fragment ConfigMap %s/%s not found or has no key %q", r.OperatorNamespace, missing, policyKey))
		})
	}
	// A fragment is another cluster's grants: whoever wrote the ConfigMap, it may only add what the
	// hub's limits allow (own tags, hub owners/approvers/allowlist, tcp ports, no reserved space).
	gitRules := fragmentRules(&tn, []byte(base), in, gitFragmentPatterns, nil, false)
	for i, f := range frags {
		if err := policy.ValidateFragment(f, gitRules); err != nil {
			l.Error(err, "fragment rejected; nothing written", "configmap", spec.FragmentConfigMaps[i])
			return ctrl.Result{RequeueAfter: policyRequeue}, r.status(ctx, tn.Name, func(t *tnv1.Tailnet) {
				setCond(&t.Status.Conditions, t.Generation, "PolicyRendered", metav1.ConditionFalse, "FragmentInvalid",
					fmt.Sprintf("fragment ConfigMap %s: %v", spec.FragmentConfigMaps[i], err))
			})
		}
	}
	// Fragments pulled from spoke clusters; each is validated and gated per spoke, an unreachable
	// or invalid spoke keeps its last approved fragment.
	spokeFrags, spokeStatuses, err := r.spokeFragments(ctx, &tn, []byte(base), in)
	if err != nil {
		return ctrl.Result{}, err
	}
	fragments := make([]policy.Fragment, 0, len(frags)+len(spokeFrags))
	for i, f := range frags {
		fragments = append(fragments, policy.Fragment{Name: spec.FragmentConfigMaps[i], Doc: f})
	}
	fragments = append(fragments, spokeFrags...)
	for _, f := range spokeFrags {
		frags = append(frags, f.Doc)
	}
	// TailnetGrants: valid spoke ingress tags are known only now, after every fragment is in.
	ingressTags := make([]string, 0, len(in.Ingresses))
	for _, i := range in.Ingresses {
		ingressTags = append(ingressTags, i.Tag)
	}
	var sitePrefixes []string
	for _, s := range in.Sites {
		sitePrefixes = append(sitePrefixes, s.Prefixes...)
	}
	in.Grants, run.verdicts, _ = resolveGrants(run.now, run.grants, ingressTags, policy.GrantDstTags(frags...), sitePrefixes, tn.Spec.Policy.GrantSourceAllowlist, policyRules(&tn))
	spokesCond := func(t *tnv1.Tailnet) {
		t.Status.Spokes = spokeStatuses
		if len(spec.Spokes) == 0 {
			meta.RemoveStatusCondition(&t.Status.Conditions, "SpokesReady")
			return
		}
		s, reason, msg := spokesReady(spokeStatuses)
		setCond(&t.Status.Conditions, t.Generation, "SpokesReady", s, reason, msg)
	}
	rendered, origins, sum, err := policy.RenderOrigins([]byte(base), in, fragments)
	if err == nil && renderSize(rendered, origins) > maxRenderBytes && len(in.Grants) > 0 {
		bare := in
		bare.Grants = nil
		if out, o, _, bareErr := policy.RenderOrigins([]byte(base), bare, fragments); bareErr == nil && renderSize(out, o) <= maxRenderBytes {
			// ponytail: one render per left-out grant; a bisection would need log2(n) renders.
			for err == nil && renderSize(rendered, origins) > maxRenderBytes {
				size := renderSize(rendered, origins)
				g := in.Grants[len(in.Grants)-1]
				in.Grants = in.Grants[:len(in.Grants)-1]
				run.verdicts[g.Name] = grantVerdict{reason: "PolicyTooLarge", message: fmt.Sprintf(
					"with this grant the rendered policy of Tailnet %s and its origin record take %d KiB, more than the limit of %d KiB; the youngest grants are left out first, and this grant is rendered once it fits",
					tn.Name, size>>10, maxRenderBytes>>10)}
				rendered, origins, sum, err = policy.RenderOrigins([]byte(base), in, fragments)
			}
		}
	}
	if err != nil {
		reason := "BaseInvalid"
		switch {
		case errors.Is(err, policy.ErrEmpty):
			reason = "PolicyEmpty"
		case errors.Is(err, policy.ErrFragment):
			reason = "FragmentInvalid"
		}
		l.Error(err, "policy not rendered; nothing written", "reason", reason)
		return ctrl.Result{RequeueAfter: policyRequeue}, r.status(ctx, tn.Name, func(t *tnv1.Tailnet) {
			spokesCond(t)
			setCond(&t.Status.Conditions, t.Generation, "PolicyRendered", metav1.ConditionFalse, reason, err.Error())
		})
	}
	if msg := ruleViolations(&tn, rendered, origins); msg != "" {
		l.Error(nil, "policy breaks policy.rules; nothing written", "reason", "RuleViolated")
		return ctrl.Result{RequeueAfter: policyRequeue}, r.status(ctx, tn.Name, func(t *tnv1.Tailnet) {
			spokesCond(t)
			setCond(&t.Status.Conditions, t.Generation, "PolicyRendered", metav1.ConditionFalse, "RuleViolated", msg)
		})
	}
	run.stage, run.unknown = grantsRendered, sum.UnknownSources
	canonical, err := policy.Normalize(rendered)
	if err != nil {
		return ctrl.Result{}, err
	}
	hash := policy.Hash(canonical)

	// Publish for review (owner guard as for the hosts ConfigMap).
	outName := renderedConfigMap(&tn)
	if conflict, err := r.publishRender(ctx, &tn, outName, string(rendered), origins, nil, ""); err != nil {
		return ctrl.Result{}, err
	} else if conflict {
		l.Error(nil, "rendered ConfigMap exists and is not owned by this Tailnet; refusing to overwrite", "configmap", outName)
		if r.Recorder != nil {
			r.Recorder.Eventf(&tn, corev1.EventTypeWarning, "ConfigMapNotOwned",
				"rendered ConfigMap %s/%s is owned by another resource; refusing to overwrite", r.OperatorNamespace, outName)
		}
		return ctrl.Result{RequeueAfter: policyRequeue}, nil
	}

	msg := fmt.Sprintf("%d tags, %d grants, %d routes generated", sum.Tags, sum.Grants, sum.Routes)
	if sum.Fragments > 0 {
		msg += fmt.Sprintf("; %d fragments merged", sum.Fragments)
	}
	if len(sum.Denied) > 0 {
		msg += "; denied ingress tags: " + strings.Join(sum.Denied, ", ")
	}
	if len(sum.UnknownSources) > 0 {
		msg += "; skipped undeclared sources: " + strings.Join(sum.UnknownSources, ", ")
	}
	if len(skipped) > 0 {
		msg += "; skipped (name-addressed target without grant, gateway routes that do not plan, blocked site, or egress target of a site in a reserved network): " + strings.Join(skipped, ", ")
	}
	renderedCond := func(t *tnv1.Tailnet) {
		spokesCond(t)
		advertiserCond(t, nodes, stray)
		if t.Status.Policy == nil {
			t.Status.Policy = &tnv1.PolicyStatus{}
		}
		t.Status.Policy.RenderedHash = hash
		t.Status.Policy.Generated = tnv1.PolicyGenerated{Tags: sum.Tags, Grants: sum.Grants, Routes: sum.Routes}
		setCond(&t.Status.Conditions, t.Generation, "PolicyRendered", metav1.ConditionTrue, "Rendered", msg)
	}

	if spec.Mode != "Apply" {
		// DryRun still observes the control server for the site CRs when the working key exists.
		if len(sites) > 0 {
			nodes = r.observeNodes(ctx, &tn)
		}
		return ctrl.Result{RequeueAfter: policyRequeue}, r.status(ctx, tn.Name, func(t *tnv1.Tailnet) {
			renderedCond(t)
			setCond(&t.Status.Conditions, t.Generation, "PolicyApplied", metav1.ConditionFalse, "DryRun",
				fmt.Sprintf("mode DryRun: review ConfigMap %s/%s", r.OperatorNamespace, outName))
		})
	}

	fileMode := func() (ctrl.Result, error) {
		r.clearRetry(tn.Name)
		return ctrl.Result{RequeueAfter: policyRequeue}, r.status(ctx, tn.Name, func(t *tnv1.Tailnet) {
			renderedCond(t)
			setCond(&t.Status.Conditions, t.Generation, "PolicyMode", metav1.ConditionFalse, "File",
				"operator cannot write policy; set policy.mode: database")
			setCond(&t.Status.Conditions, t.Generation, "PolicyApplied", metav1.ConditionFalse, "PolicyModeFile",
				"policy write skipped; set Headscale policy.mode: database")
		})
	}
	if c := meta.FindStatusCondition(tn.Status.Conditions, "PolicyMode"); c != nil &&
		c.Status == metav1.ConditionFalse && c.Reason == "File" && c.ObservedGeneration == tn.Generation {
		return fileMode()
	}

	// Apply: compare with the live document, write only on difference.
	apiURL := apiEndpoint(&tn)
	apiKey, err := readWorkingKey(ctx, r.Client, r.OperatorNamespace, tn.Name)
	if err != nil {
		return ctrl.Result{RequeueAfter: 15 * time.Second}, r.status(ctx, tn.Name, func(t *tnv1.Tailnet) {
			renderedCond(t)
			setCond(&t.Status.Conditions, t.Generation, "PolicyApplied", metav1.ConditionFalse, "NoAPIKey",
				"waiting for the Tailnet working API key")
		})
	}
	hs := headscale.New(apiURL, apiKey, r.Metrics.Headscale(tn.Name))
	// Route approval works from the approver entries of the policy. With the binding to nodes the
	// rendered policy carries only the base's, so the generated and fragment entries come from a
	// render without the binding.
	// ponytail: a second render in memory, only for its autoApprovers. The upgrade path is a
	// second return value of the render.
	approverDoc := rendered
	var binding *routerBinding
	if in.NodeBinding {
		byTag := in
		byTag.NodeBinding = false
		if approverDoc, _, _, err = policy.RenderOrigins([]byte(base), byTag, fragments); err != nil {
			return ctrl.Result{}, err // the same inputs rendered above
		}
		ids, err := r.routerIDs(ctx, &tn, sites)
		if err != nil {
			return ctrl.Result{}, err
		}
		binding = &routerBinding{nodes: ids}
		for _, f := range spokeFrags {
			for i := range spec.Spokes {
				if spec.Spokes[i].Name == f.Name {
					binding.spokes = append(binding.spokes, spokeRouters{patterns: spokeTagPatterns(&spec.Spokes[i]), ids: policy.Routers(f.Doc)})
				}
			}
		}
	}
	approvers, err := policy.Approvers(approverDoc)
	if err != nil {
		return ctrl.Result{}, err // rendered by us; cannot happen
	}
	liveHash := ""
	live, databaseMode, liveErr := hs.GetPolicyWithMode(ctx)
	// The policy controller can run before preflight on startup. Check the live mode as well,
	// so an established file-mode response never results in a PUT or route approvals.
	if databaseMode != nil && !*databaseMode {
		return fileMode()
	}
	if liveErr == nil {
		if n, err := policy.Normalize([]byte(live)); err == nil {
			liveHash = policy.Hash(n)
		}
	}
	prevApplied := ""
	if tn.Status.Policy != nil {
		prevApplied = tn.Status.Policy.AppliedHash
	}
	now := metav1.Now()
	r.Metrics.PolicyDrift(tn.Name, false)
	if liveHash == hash {
		run.stage = grantsLive
		r.clearRetry(tn.Name)
		nodes, stray = r.approveRoutes(ctx, hs, &tn, in, approvers, binding)
		return ctrl.Result{RequeueAfter: driftInterval(&tn)}, r.status(ctx, tn.Name, func(t *tnv1.Tailnet) {
			renderedCond(t)
			if t.Status.Policy.AppliedHash != hash {
				t.Status.Policy.AppliedHash = hash
				t.Status.Policy.AppliedAt = &now
			}
			setCond(&t.Status.Conditions, t.Generation, "PolicyApplied", metav1.ConditionTrue, "InSync", "live policy equals the rendered one")
		})
	}
	// Somebody changed the live policy behind the operator's back (headscale policy set, or a
	// second writer holding an API key). With one policy owner that is a security event.
	drift := prevApplied != "" && liveHash != "" && liveHash != prevApplied
	if drift && r.Recorder != nil {
		r.Recorder.Eventf(&tn, corev1.EventTypeWarning, "PolicyDriftOverwritten",
			"live policy differed from the last applied one (manual change?); rewriting the rendered policy")
	}
	if err := hs.SetPolicy(ctx, string(rendered)); err != nil {
		r.Metrics.PolicyError(tn.Name, true)
		reason := "PolicyRejected"
		emsg := err.Error()
		if meta.IsStatusConditionFalse(tn.Status.Conditions, "UsersUnique") {
			// Headscale answers "multiple users found" (with the colliding e-mail addresses) to every
			// policy write while two users share a name; the client never reads error bodies, so name
			// the known cause from the UsersUnique verdict instead of a bare HTTP status.
			emsg = "policy rejected: duplicate Headscale user names; see condition UsersUnique"
		}
		if liveErr != nil {
			reason = "ApplyFailed"
			emsg = fmt.Sprintf("read: %v; write: %v", liveErr, err)
		}
		if len(emsg) > 1024 {
			emsg = emsg[:1024] + "…"
		}
		// A rejection is usually cleared on the Headscale side (users, tags) without any Kubernetes
		// event, so only the retry cadence decides how fast the write recovers.
		limit := policyRejectedMax
		if reason == "ApplyFailed" {
			limit = policyRequeue
		}
		retryIn := r.retryAfter(tn.Name, limit)
		if reason == "ApplyFailed" {
			// Transport error (Headscale restarting, NetworkPolicy): transient, retried with backoff.
			l.Info("policy write failed; previous policy stays active, retrying", "reason", reason, "retryIn", retryIn, "error", err.Error())
		} else {
			l.Error(err, "policy write rejected; previous policy stays active", "reason", reason, "retryIn", retryIn)
		}
		return ctrl.Result{RequeueAfter: retryIn}, r.status(ctx, tn.Name, func(t *tnv1.Tailnet) {
			renderedCond(t)
			setCond(&t.Status.Conditions, t.Generation, "PolicyApplied", metav1.ConditionFalse, reason, emsg)
		})
	}
	if drift {
		r.Metrics.PolicyDrift(tn.Name, true) // counted once per overwrite, not per rejected attempt
	}
	run.stage = grantsLive
	r.clearRetry(tn.Name)
	nodes, stray = r.approveRoutes(ctx, hs, &tn, in, approvers, binding)
	l.Info("policy applied", "tailnet", tn.Name, "hash", hash[:12], "tags", sum.Tags, "grants", sum.Grants, "routes", sum.Routes)
	return ctrl.Result{RequeueAfter: driftInterval(&tn)}, r.status(ctx, tn.Name, func(t *tnv1.Tailnet) {
		renderedCond(t)
		t.Status.Policy.AppliedHash = hash
		t.Status.Policy.AppliedAt = &now
		setCond(&t.Status.Conditions, t.Generation, "PolicyApplied", metav1.ConditionTrue, "Applied", "rendered policy written to the control server")
	})
}

// export renders only this Tailnet's generated entries (mode Export, a spoke) into a fragment
// ConfigMap for a hub operator to merge. It never reads a base or writes the control server; the
// spoke's agents stay TagKnown=False until the hub applies the merged policy — that gap is the
// review gate for foreign grants.
func (r *TailnetPolicyReconciler) export(ctx context.Context, tn *tnv1.Tailnet) (ctrl.Result, error) {
	in, skipped, sites, err := r.collect(ctx, tn)
	if err != nil {
		return ctrl.Result{}, err
	}
	// A spoke cannot approve its own routes (the hub owns the policy), but it can read the node
	// list: sites report what the control server shows, and Approved follows the hub's merge.
	var nodes []headscale.Node
	if len(sites) > 0 {
		nodes = r.observeNodes(ctx, tn)
	}
	defer r.siteStatus(ctx, tn, sites, nodes, nil)
	rendered, sum, err := policy.RenderFragment(in)
	if err != nil {
		return ctrl.Result{}, err
	}
	canonical, err := policy.Normalize(rendered)
	if err != nil {
		return ctrl.Result{}, err
	}
	hash := policy.Hash(canonical)
	outName := tn.Spec.Policy.RenderedConfigMap
	if outName == "" {
		outName = tn.Name + "-policy-fragment"
	}
	// The hub binds route approval to nodes when its policy.routeBinding says so; it learns this
	// cluster's routers from the fragment ConfigMap.
	routers, err := r.routerIDs(ctx, tn, sites)
	if err != nil {
		return ctrl.Result{}, err
	}
	// With spec.hub the fragment ConfigMap also carries the public part of the key this cluster
	// proves itself to the hub with. The hub reads it on the same path as the fragment.
	hubKey := ""
	if tn.Spec.Hub != nil {
		seed, err := ensureHubKey(ctx, r.Client, r.Scheme, r.OperatorNamespace, tn)
		if err != nil {
			return ctrl.Result{}, err
		}
		hubKey = broker.PublicKey(seed)
	}
	if conflict, err := r.publishRender(ctx, tn, outName, string(rendered), nil, routers, hubKey); err != nil {
		return ctrl.Result{}, err
	} else if conflict {
		log.FromContext(ctx).Error(nil, "fragment ConfigMap exists and is not owned by this Tailnet; refusing to overwrite", "configmap", outName)
		if r.Recorder != nil {
			r.Recorder.Eventf(tn, corev1.EventTypeWarning, "ConfigMapNotOwned",
				"fragment ConfigMap %s/%s is owned by another resource; refusing to overwrite", r.OperatorNamespace, outName)
		}
		return ctrl.Result{RequeueAfter: policyRequeue}, nil
	}
	msg := fmt.Sprintf("%d tags, %d grants, %d routes exported", sum.Tags, sum.Grants, sum.Routes)
	if len(sum.Denied) > 0 {
		msg += "; denied ingress tags: " + strings.Join(sum.Denied, ", ")
	}
	if len(sum.UnknownSources) > 0 {
		msg += "; skipped undeclared sources: " + strings.Join(sum.UnknownSources, ", ")
	}
	if len(skipped) > 0 {
		msg += "; skipped: " + strings.Join(skipped, ", ")
	}
	// The spoke never writes, but it can read: the same API key the agents' TagKnown check uses
	// tells whether the hub has merged this fragment yet, so the status says so instead of a
	// standing "waiting". Unreadable stays the plain Export verdict — the fragment is still valid.
	applied, appliedReason, appliedMsg := metav1.ConditionFalse, "Export",
		fmt.Sprintf("mode Export: waiting for the hub to merge ConfigMap %s/%s (policy.spokes pull or a committed fragmentConfigMaps entry)", r.OperatorNamespace, outName)
	if live, err := r.liveSpokePolicy(ctx, tn); err != nil {
		appliedMsg += "; live policy not readable: " + err.Error()
	} else if missing, err := policy.MissingFromLive([]byte(live), rendered); err != nil {
		appliedMsg += "; " + err.Error()
	} else if len(missing) > 0 {
		appliedReason = "HubPending"
		appliedMsg = fmt.Sprintf("hub policy lacks %d of %d exported tags and grants (%s); fragment ConfigMap %s/%s awaits merge",
			len(missing), sum.Tags+sum.Grants, strings.Join(truncateList(missing, 5), ", "), r.OperatorNamespace, outName)
	} else {
		applied, appliedReason = metav1.ConditionTrue, "HubMerged"
		appliedMsg = fmt.Sprintf("hub policy carries all %d exported tags and grants", sum.Tags+sum.Grants)
	}
	now := metav1.Now()
	return ctrl.Result{RequeueAfter: policyRequeue}, r.status(ctx, tn.Name, func(t *tnv1.Tailnet) {
		if t.Status.Policy == nil {
			t.Status.Policy = &tnv1.PolicyStatus{}
		}
		t.Status.Policy.RenderedHash = hash
		t.Status.Policy.Generated = tnv1.PolicyGenerated{Tags: sum.Tags, Grants: sum.Grants, Routes: sum.Routes}
		if applied == metav1.ConditionTrue {
			if t.Status.Policy.AppliedHash != hash {
				t.Status.Policy.AppliedHash, t.Status.Policy.AppliedAt = hash, &now
			}
		} else {
			t.Status.Policy.AppliedHash, t.Status.Policy.AppliedAt = "", nil
		}
		setCond(&t.Status.Conditions, t.Generation, "PolicyRendered", metav1.ConditionTrue, "Rendered", msg)
		setCond(&t.Status.Conditions, t.Generation, "PolicyApplied", applied, appliedReason, appliedMsg)
		meta.RemoveStatusCondition(&t.Status.Conditions, "UnexpectedAdvertiser") // a spoke approves nothing
	})
}

// routerIDs returns the Headscale node IDs of this cluster's routers for tn, sorted: the node of
// every TailnetGateway bound to tn and the advertisedBy.nodes of its sites.
func (r *TailnetPolicyReconciler) routerIDs(ctx context.Context, tn *tnv1.Tailnet, sites []tnv1.TailnetSite) ([]string, error) {
	var gws tnv1.TailnetGatewayList
	if err := r.List(ctx, &gws); err != nil {
		return nil, err
	}
	ids := []string{}
	for _, g := range gws.Items {
		if string(g.Spec.TailnetRef.Name) == tn.Name && g.DeletionTimestamp.IsZero() && g.Status.NodeID != "" {
			ids = append(ids, g.Status.NodeID)
		}
	}
	for _, s := range sites {
		ids = append(ids, s.Spec.AdvertisedBy.Nodes...)
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

// advertiserCond reports on the Tailnet whether a node that is no known router advertises routes
// its tags would get approved. nodes == nil means the control server was not queried.
func advertiserCond(t *tnv1.Tailnet, nodes []headscale.Node, stray []advertiser) {
	status, reason, msg := advertiserVerdict(t.Spec.Policy.NodeBinding(), nodes != nil, stray)
	setCond(&t.Status.Conditions, t.Generation, "UnexpectedAdvertiser", status, reason, msg)
}

// advertiserVerdict is the UnexpectedAdvertiser condition of a Tailnet and of a site, for the
// advertisers that concern it.
func advertiserVerdict(nodeBinding, observed bool, stray []advertiser) (metav1.ConditionStatus, string, string) {
	switch {
	case !nodeBinding:
		return metav1.ConditionFalse, "TagBinding", "routes are approved by tag (policy.routeBinding: Tag, or the mode is not Apply)"
	case !observed:
		return metav1.ConditionUnknown, "NotObserved", "control server not queried in this reconcile"
	case len(stray) == 0:
		return metav1.ConditionFalse, "None", "every node that advertises an approvable route is a known router"
	}
	names := make([]string, 0, len(stray))
	approved := 0
	for _, a := range stray {
		names = append(names, fmt.Sprintf("%s (node %s)", a.Name, a.ID))
		if a.Approved {
			approved++
		}
	}
	held := "none of them holds an approved route"
	if approved > 0 {
		held = fmt.Sprintf("%d of them hold routes approved earlier, which the operator does not remove", approved)
	}
	return metav1.ConditionTrue, "Unbound", fmt.Sprintf("%d node(s) advertise routes their tags allow but are no known router: %s; %s",
		len(stray), joinMax(names, 5), held)
}

// driftInterval is how long an Apply-mode Tailnet waits before it compares the live policy with
// the rendered one again: policy.driftCheckInterval, or policyRequeue without it.
func driftInterval(tn *tnv1.Tailnet) time.Duration {
	if d := tn.Spec.Policy.DriftCheckInterval; d != nil && d.Duration > 0 {
		return d.Duration
	}
	return policyRequeue
}

// readClient returns a control-server client on the Tailnet's working API key, for the paths that
// only read (DryRun, Export).
func (r *TailnetPolicyReconciler) readClient(ctx context.Context, tn *tnv1.Tailnet) (*headscale.Client, error) {
	apiKey, err := readWorkingKey(ctx, r.Client, r.OperatorNamespace, tn.Name)
	if err != nil {
		return nil, fmt.Errorf("working api key: %w", err)
	}
	apiURL := apiEndpoint(tn)
	return headscale.New(apiURL, apiKey, r.Metrics.Headscale(tn.Name)), nil
}

// liveSpokePolicy reads the control server's policy with the Tailnet's working API key.
func (r *TailnetPolicyReconciler) liveSpokePolicy(ctx context.Context, tn *tnv1.Tailnet) (string, error) {
	hs, err := r.readClient(ctx, tn)
	if err != nil {
		return "", err
	}
	return hs.GetPolicy(ctx)
}

// observeNodes lists the control server's nodes for the site status without writing anything.
// nil means not observed (no working key, API failure); an empty tailnet is a non-nil empty list.
func (r *TailnetPolicyReconciler) observeNodes(ctx context.Context, tn *tnv1.Tailnet) []headscale.Node {
	hs, err := r.readClient(ctx, tn)
	if err != nil {
		return nil
	}
	nodes, err := hs.ListNodes(ctx)
	if err != nil {
		return nil
	}
	return append([]headscale.Node{}, nodes...)
}

// renderSize is what publishRender writes into the rendered ConfigMap: the policy and the JSON of
// its origin record.
func renderSize(rendered []byte, origins []policy.GrantOrigin) int {
	record, _ := json.Marshal(origins)
	return len(rendered) + len(record)
}

func truncateList(ss []string, n int) []string {
	if len(ss) <= n {
		return ss
	}
	return append(append([]string(nil), ss[:n]...), "…")
}

// publishRender writes the rendered policy or fragment to outName under the owner guard, with the
// grant origins of a rendered policy (nil for a fragment) and the router node IDs of a fragment
// (nil for a rendered policy) in the same write. It reports
// conflict=true when another owner holds the ConfigMap (the caller then requeues without writing).
func (r *TailnetPolicyReconciler) publishRender(ctx context.Context, tn *tnv1.Tailnet, outName, rendered string, origins []policy.GrantOrigin, routers []string, hubKey string) (conflict bool, err error) {
	var existing corev1.ConfigMap
	err = r.Get(ctx, types.NamespacedName{Namespace: r.OperatorNamespace, Name: outName}, &existing)
	// An ownerRef-less render/fragment ConfigMap of ours (e.g. left over a Tailnet re-create) is
	// adopted by the SSA apply below; a foreign or otherwise-controlled one is refused.
	if err == nil && !ownedBy(&existing, tn.UID) && !adoptable(&existing, rolePolicyRender) {
		return true, nil
	}
	if client.IgnoreNotFound(err) != nil {
		return false, err
	}
	cm := &corev1.ConfigMap{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"},
		ObjectMeta: metav1.ObjectMeta{Name: outName, Namespace: r.OperatorNamespace,
			Labels: map[string]string{"app.kubernetes.io/managed-by": fieldOwner, roleLabel: rolePolicyRender}},
		Data: map[string]string{policyKey: rendered},
	}
	if origins != nil {
		record, err := json.Marshal(origins)
		if err != nil {
			return false, err
		}
		cm.Data[originsKey] = string(record)
	}
	if routers != nil {
		list, err := json.Marshal(routers)
		if err != nil {
			return false, err
		}
		cm.Data[routersKey] = string(list)
	}
	if hubKey != "" {
		cm.Data[hubKeyField] = hubKey
	}
	if err := controllerutil.SetControllerReference(tn, cm, r.Scheme); err != nil {
		return false, err
	}
	return false, ssaApply(ctx, r.Client, cm)
}

// renderedConfigMap is the name of the ConfigMap (operator namespace) a hub publishes its render in.
func renderedConfigMap(tn *tnv1.Tailnet) string {
	if tn.Spec.Policy.RenderedConfigMap != "" {
		return tn.Spec.Policy.RenderedConfigMap
	}
	return tn.Spec.Policy.BaseConfigMap + "-rendered"
}

// readFragments loads the policy fragments (operator namespace, key "policy") this hub merges. A
// name whose ConfigMap or key is missing is returned as missing so the caller fails the render
// closed; the rendered policy is never rewritten without every listed fragment present.
func (r *TailnetPolicyReconciler) readFragments(ctx context.Context, names []string) (frags [][]byte, missing string, err error) {
	for _, name := range names {
		var cm corev1.ConfigMap
		if err := r.Get(ctx, types.NamespacedName{Namespace: r.OperatorNamespace, Name: name}, &cm); err != nil {
			if client.IgnoreNotFound(err) != nil {
				return nil, "", err
			}
			return nil, name, nil
		}
		data, ok := cm.Data[policyKey]
		if !ok {
			return nil, name, nil
		}
		frags = append(frags, []byte(data))
	}
	return frags, "", nil
}

// off removes this Tailnet's rendered ConfigMap and policy status when the feature is disabled.
func (r *TailnetPolicyReconciler) off(ctx context.Context, tn *tnv1.Tailnet) error {
	var cms corev1.ConfigMapList
	if err := r.List(ctx, &cms, client.InNamespace(r.OperatorNamespace), client.MatchingLabels{roleLabel: rolePolicyRender}); err != nil {
		return err
	}
	for i := range cms.Items {
		if cm := &cms.Items[i]; ownedBy(cm, tn.UID) {
			if err := r.Delete(ctx, cm, client.Preconditions{UID: &cm.UID}); client.IgnoreNotFound(err) != nil {
				return err
			}
		}
	}
	if tn.Status.Policy == nil {
		return nil
	}
	return r.status(ctx, tn.Name, func(t *tnv1.Tailnet) {
		t.Status.Policy = nil
		t.Status.Spokes = nil
		for _, c := range []string{"PolicyRendered", "PolicyApplied", "SpokesReady", "UnexpectedAdvertiser"} {
			if i := condIndex(t.Status.Conditions, c); i >= 0 {
				t.Status.Conditions = append(t.Status.Conditions[:i], t.Status.Conditions[i+1:]...)
			}
		}
	})
}

// collect turns the CRs bound to tn into policy inputs. Egress CRs live in the operator namespace
// (admin-controlled), ingress CRs anywhere. Targets addressed by name (no IP) get no grant and are
// returned as skipped — the policy cannot express them as a route.
func (r *TailnetPolicyReconciler) collect(ctx context.Context, tn *tnv1.Tailnet) (policy.Inputs, []string, []tnv1.TailnetSite, error) {
	in := policy.Inputs{
		NodeBinding:              tn.Spec.Policy.NodeBinding(),
		TagOwners:                tn.Spec.Policy.TagOwners,
		RouteApprovers:           tn.Spec.Policy.RouteApprovers,
		IngressSourceAllowlist:   tn.Spec.Policy.IngressSourceAllowlist,
		IngressSourceAllowlistL4: tn.Spec.Policy.IngressSourceAllowlistL4,
	}
	var skipped []string
	var egs tnv1.TailnetEgressList
	if err := r.List(ctx, &egs, client.InNamespace(r.OperatorNamespace)); err != nil {
		return in, nil, nil, err
	}
	// render must not depend on List order; a stable tag sort below keeps this order for ties
	sort.Slice(egs.Items, func(a, b int) bool {
		if egs.Items[a].Namespace != egs.Items[b].Namespace {
			return egs.Items[a].Namespace < egs.Items[b].Namespace
		}
		return egs.Items[a].Name < egs.Items[b].Name
	})
	for _, eg := range egs.Items {
		if eg.Spec.TailnetRef.Name != tn.Name {
			continue
		}
		e := policy.Egress{Namespace: eg.Namespace, Name: eg.Name, Tag: egressTag(tn, &eg)}
		for _, t := range eg.Spec.Targets {
			addr, err := netip.ParseAddr(t.Address)
			if err != nil {
				skipped = append(skipped, eg.Name+"/"+t.Name)
				continue
			}
			e.Targets = append(e.Targets, policy.Target{CIDR: netip.PrefixFrom(addr, addr.BitLen()).String(), Port: t.Port})
		}
		in.Egresses = append(in.Egresses, e)
	}
	var ins tnv1.TailnetIngressList
	if err := r.List(ctx, &ins); err != nil {
		return in, nil, nil, err
	}
	sort.Slice(ins.Items, func(a, b int) bool {
		if ins.Items[a].Namespace != ins.Items[b].Namespace {
			return ins.Items[a].Namespace < ins.Items[b].Namespace
		}
		return ins.Items[a].Name < ins.Items[b].Name
	})
	for _, ig := range ins.Items {
		if ig.Spec.TailnetRef.Name != tn.Name {
			continue
		}
		i := policy.Ingress{Namespace: ig.Namespace, Name: ig.Name, Tag: ingressTag(tn, &ig), AllowFrom: ig.Spec.AllowFrom, L4: ig.Spec.HasL4()}
		for _, ex := range ig.Spec.Exposes {
			i.Ports = append(i.Ports, ex.Port)
		}
		in.Ingresses = append(in.Ingresses, i)
	}
	// Gateways are cluster-scoped. The routes are exactly what RenderFresh advertises (same planner,
	// same inputs); a gateway whose routes do not plan is skipped and reported, never half-rendered.
	var gws tnv1.TailnetGatewayList
	if err := r.List(ctx, &gws); err != nil {
		return in, nil, nil, err
	}
	sort.Slice(gws.Items, func(a, b int) bool { return gws.Items[a].Name < gws.Items[b].Name }) // merge order must not depend on list order
	for _, g := range gws.Items {
		if string(g.Spec.TailnetRef.Name) != tn.Name || !g.DeletionTimestamp.IsZero() {
			continue
		}
		plan, err := gateway.PlanRoutes(gateway.SpecRouteInputs(&g, tn.Name, r.OperatorNamespace, egs.Items))
		if err != nil {
			skipped = append(skipped, "gateway/"+g.Name)
			if g.Status.NodeID != "" {
				in.Unplanned = append(in.Unplanned, g.Status.NodeID)
			}
			continue
		}
		in.Gateways = append(in.Gateways, policy.Gateway{Tags: slices.Clone(g.Spec.Tags), Routes: plan.Routes})
	}
	// Sites are cluster-scoped. Only sites the registry does not block are rendered; blocked ones
	// are reported on the site CR (siteStatus) and listed as skipped here.
	var sites tnv1.TailnetSiteList
	if err := r.List(ctx, &sites); err != nil {
		return in, nil, nil, err
	}
	bound := sites.Items[:0]
	for _, s := range sites.Items {
		if s.Spec.TailnetRef.Name == tn.Name && s.DeletionTimestamp.IsZero() {
			bound = append(bound, s)
		}
	}
	rs, reserved := registryInputs(tn, bound)
	reg := routes.Build(rs, reserved, nil) // blocking does not depend on live nodes
	var protected, routed []netip.Prefix   // reserved networks; what the unblocked sites route
	for _, n := range reserved {
		protected = append(protected, parsePrefixes(n.Prefixes)...)
	}
	for _, s := range reg.Shipped {
		routed = append(routed, parsePrefixes(s.Prefixes)...)
	}
	for _, s := range reg.Shipped {
		site := policy.Site{Prefixes: s.Prefixes, Approvers: s.Tags}
		for i := range bound {
			if bound[i].Name == s.Name {
				// The egress targets inside the site are routes of the site, not prefixes of it: the
				// registry above does not count them, and one that is refused never blocks the site.
				// Shipped is ordered by age, so of two sites that name a network the older one takes
				// the target.
				hosts, refused := siteEgressRoutes(&bound[i], r.OperatorNamespace, egs.Items, protected, routed)
				site.Prefixes = append(slices.Clone(s.Prefixes), hosts...)
				site.Routers = bound[i].Spec.AdvertisedBy.Nodes
				for _, p := range bound[i].Spec.EgressTargetsWithin {
					site.Within = append(site.Within, string(p))
				}
				routed = append(routed, parsePrefixes(hosts)...)
				for _, route := range refused {
					skipped = append(skipped, "site/"+s.Name+"/"+route)
				}
			}
		}
		in.Sites = append(in.Sites, site)
	}
	for name, st := range reg.States {
		if st.Blocked != nil {
			skipped = append(skipped, "site/"+name)
		}
	}
	// Stable: CRs that resolve to the same tag (two exposes of one service) keep their
	// namespace/name order above, so the rendered grant src list is deterministic.
	sort.SliceStable(in.Egresses, func(a, b int) bool { return in.Egresses[a].Tag < in.Egresses[b].Tag })
	sort.SliceStable(in.Ingresses, func(a, b int) bool { return in.Ingresses[a].Tag < in.Ingresses[b].Tag })
	sort.Strings(skipped)
	return in, skipped, bound, nil
}

// policyOwned reports whether the operator writes this Tailnet's policy (mode Apply), i.e. whether a
// missing tag is a transient state rather than an admin's omission.
func policyOwned(tn *tnv1.Tailnet) bool {
	return tn.Spec.Policy.BaseConfigMap != "" && tn.Spec.Policy.Mode == "Apply"
}

// egressTag / ingressTag mirror the tag resolution of the egress and ingress reconcilers.
func egressTag(tn *tnv1.Tailnet, eg *tnv1.TailnetEgress) string {
	if eg.Spec.Tag != "" {
		return eg.Spec.Tag
	}
	return naming.Render(tn.Spec.TagTemplate, eg.Name)
}

func ingressTag(tn *tnv1.Tailnet, in *tnv1.TailnetIngress) string {
	if in.Spec.Tag != "" {
		return in.Spec.Tag
	}
	return naming.Render(tn.Spec.IngressTagTemplate, in.Name)
}

// status applies mutate to a fresh copy of the Tailnet status, retrying on conflict — the Tailnet
// controller writes the same status object.
func (r *TailnetPolicyReconciler) status(ctx context.Context, name string, mutate func(*tnv1.Tailnet)) error {
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		var t tnv1.Tailnet
		if err := r.Get(ctx, types.NamespacedName{Name: name}, &t); err != nil {
			if apierrors.IsNotFound(err) {
				r.Metrics.Delete("Tailnet", "", name)
			}
			return client.IgnoreNotFound(err)
		}
		mutate(&t)
		return updateObservedStatus(ctx, r.Client, r.Metrics, &t)
	})
}

func condIndex(conds []metav1.Condition, t string) int {
	for i, c := range conds {
		if c.Type == t {
			return i
		}
	}
	return -1
}

// readWorkingKey reads the Tailnet's self-minted working API key.
func readWorkingKey(ctx context.Context, c client.Client, ns, tnName string) (string, error) {
	var s corev1.Secret
	if err := c.Get(ctx, types.NamespacedName{Namespace: ns, Name: workingSecretName(tnName)}, &s); err != nil {
		return "", err
	}
	v := string(s.Data[apiKeyData])
	if v == "" {
		return "", fmt.Errorf("working api key secret is empty")
	}
	return v, nil
}

// policyModeChanged wakes the policy controller when preflight discovers a mode change, without
// reacting to its own render/apply status writes.
func policyModeChanged(e event.UpdateEvent) bool {
	old, oldOK := e.ObjectOld.(*tnv1.Tailnet)
	current, currentOK := e.ObjectNew.(*tnv1.Tailnet)
	if !oldOK || !currentOK {
		return false
	}
	a := meta.FindStatusCondition(old.Status.Conditions, "PolicyMode")
	b := meta.FindStatusCondition(current.Status.Conditions, "PolicyMode")
	if a == nil || b == nil {
		return (a == nil) != (b == nil)
	}
	return a.Status != b.Status || a.Reason != b.Reason
}

// gatewayRouterChanged reports a change of a TailnetGateway's node ID or advertised routes.
func gatewayRouterChanged(e event.UpdateEvent) bool {
	old, oldOK := e.ObjectOld.(*tnv1.TailnetGateway)
	current, currentOK := e.ObjectNew.(*tnv1.TailnetGateway)
	return oldOK && currentOK && (old.Status.NodeID != current.Status.NodeID ||
		!slices.Equal(old.Status.RoutesAdvertised, current.Status.RoutesAdvertised))
}

// SetupWithManager: driven by the Tailnet, re-rendered when a bound egress, ingress, gateway, site
// or grant or the base ConfigMap changes.
func (r *TailnetPolicyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	byRef := func(_ context.Context, o client.Object) []reconcile.Request {
		var name string
		switch cr := o.(type) {
		case *tnv1.TailnetEgress:
			name = cr.Spec.TailnetRef.Name
		case *tnv1.TailnetIngress:
			name = cr.Spec.TailnetRef.Name
		case *tnv1.TailnetGateway:
			name = string(cr.Spec.TailnetRef.Name)
		case *tnv1.TailnetSite:
			name = cr.Spec.TailnetRef.Name
		case *tnv1.TailnetGrant:
			name = cr.Spec.TailnetRef.Name
		}
		if name == "" {
			return nil
		}
		return []reconcile.Request{{NamespacedName: types.NamespacedName{Name: name}}}
	}
	return ctrl.NewControllerManagedBy(mgr).
		Named("tailnetpolicy").
		// A preflight mode change matters; unrelated status writes must not re-trigger the render.
		// An approve-spoke annotation is the admin's gate for a pending spoke fragment.
		For(&tnv1.Tailnet{}, builder.WithPredicates(predicate.Or(predicate.GenerationChangedPredicate{}, predicate.AnnotationChangedPredicate{}, predicate.Funcs{
			CreateFunc:  func(event.CreateEvent) bool { return false },
			DeleteFunc:  func(event.DeleteEvent) bool { return false },
			GenericFunc: func(event.GenericEvent) bool { return false },
			UpdateFunc:  policyModeChanged,
		}))).
		// The rendered ConfigMap is ours: every reconcile writes it, so reacting to its updates would
		// re-run the reconcile once more each time. Only a deletion matters (re-create it).
		Owns(&corev1.ConfigMap{}, builder.WithPredicates(predicate.Funcs{
			CreateFunc:  func(event.CreateEvent) bool { return false },
			UpdateFunc:  func(event.UpdateEvent) bool { return false },
			GenericFunc: func(event.GenericEvent) bool { return false },
		})).
		Watches(&tnv1.TailnetEgress{}, handler.EnqueueRequestsFromMapFunc(byRef), builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Watches(&tnv1.TailnetIngress{}, handler.EnqueueRequestsFromMapFunc(byRef), builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		// A gateway's node and routes are status: a new node is a new known router, a new route
		// wants its approval now rather than at the next periodic run.
		Watches(&tnv1.TailnetGateway{}, handler.EnqueueRequestsFromMapFunc(byRef), builder.WithPredicates(predicate.Or(predicate.GenerationChangedPredicate{}, predicate.Funcs{UpdateFunc: gatewayRouterChanged}))).
		// Sites have no reconciler of their own: a deleted site must drop its metrics here.
		Watches(&tnv1.TailnetSite{}, handler.EnqueueRequestsFromMapFunc(byRef), builder.WithPredicates(predicate.Funcs{
			UpdateFunc: predicate.GenerationChangedPredicate{}.Update,
			DeleteFunc: func(e event.DeleteEvent) bool {
				r.Metrics.Delete("TailnetSite", "", e.Object.GetName())
				return true
			},
		})).
		// Grants neither: the policy reconcile renders them and writes their status.
		Watches(&tnv1.TailnetGrant{}, handler.EnqueueRequestsFromMapFunc(byRef), builder.WithPredicates(predicate.Funcs{
			UpdateFunc: predicate.GenerationChangedPredicate{}.Update,
			DeleteFunc: func(e event.DeleteEvent) bool {
				r.Metrics.Delete("TailnetGrant", "", e.Object.GetName())
				return true
			},
		})).
		Watches(&corev1.ConfigMap{}, handler.EnqueueRequestsFromMapFunc(r.byPolicyConfigMap)).
		Complete(r)
}

// byPolicyConfigMap enqueues every Tailnet whose base or one of whose fragment ConfigMaps is o
// (operator namespace only).
func (r *TailnetPolicyReconciler) byPolicyConfigMap(ctx context.Context, o client.Object) []reconcile.Request {
	if o.GetNamespace() != r.OperatorNamespace {
		return nil
	}
	var tns tnv1.TailnetList
	if err := r.List(ctx, &tns); err != nil {
		return nil
	}
	var out []reconcile.Request
	for _, t := range tns.Items {
		if t.Spec.Policy.BaseConfigMap == o.GetName() || slices.Contains(t.Spec.Policy.FragmentConfigMaps, o.GetName()) {
			out = append(out, reconcile.Request{NamespacedName: types.NamespacedName{Name: t.Name}})
		}
	}
	return out
}

// ruleViolations checks the whole render against policy.rules and returns the PolicyRendered
// message, or "" when the Tailnet sets no rules or nothing breaks them. TailnetGrants and every
// fragment, from Git or from a spoke, were checked one by one before; what is left comes from the
// base or a generated grant. Each violation names its origin.
func ruleViolations(tn *tnv1.Tailnet, rendered []byte, origins []policy.GrantOrigin) string {
	rules := policyRules(tn)
	if rules == nil {
		return ""
	}
	vs, err := policy.CheckDocument(rendered, *rules)
	if err != nil {
		return "policy.rules: the render could not be read: " + err.Error()
	}
	if len(vs) == 0 {
		return ""
	}
	parts := make([]string, 0, min(len(vs), 5))
	for _, v := range vs[:min(len(vs), 5)] {
		origin := "base"
		for _, o := range origins {
			if slices.Equal(o.Src, v.Src) && slices.Equal(o.Dst, v.Dst) {
				origin = o.Kind + " " + strings.TrimPrefix(o.Namespace+"/"+o.Name, "/")
				break
			}
		}
		parts = append(parts, v.String()+" from "+origin)
	}
	msg := fmt.Sprintf("%d violations of policy.rules; nothing is written and the live policy stays: %s", len(vs), strings.Join(parts, "; "))
	if len(vs) > len(parts) {
		msg += fmt.Sprintf("; and %d more", len(vs)-len(parts))
	}
	return msg
}
