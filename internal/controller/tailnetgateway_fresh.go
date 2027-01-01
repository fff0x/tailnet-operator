package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	"tsunaro.io/tailnet-operator/internal/gateway"
	"tsunaro.io/tailnet-operator/internal/headscale"
)

func (r *TailnetGatewayReconciler) reconcileFresh(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	g := &tnv1.TailnetGateway{}
	if err := r.RuntimeClient.Get(ctx, req.NamespacedName, g); err != nil {
		return ctrl.Result{}, &gatewayAPIError{operation: "fresh resource read", cause: err}
	}
	if g.DeletionTimestamp != nil || g.Spec.Suspend == nil || *g.Spec.Suspend {
		return ctrl.Result{}, nil
	}
	before := g.DeepCopy()
	observation, tn, hs, reason := r.observeFreshRuntime(ctx, g)
	message := "Fresh prerequisites or retained provenance are unverified; no adoption or automatic retry of partial creation."
	ready := metav1.ConditionFalse
	if reason == "Provisioning" {
		message = "Fresh resources are retained; waiting for a running Pod and verified persistent identity."
	}
	if reason == "IdentityChanged" {
		message = "Identity fields pinned at creation (tailnetRef, hostname, stateSecretRef, tags, replicas, service.loadBalancerIP/loadBalancerClass, dns zone/service/extraZones, forwards; Tailnet server and dns.hostsConfigMap) differ from the completion receipt, or the receipt predates format 3. Nothing is written: revert the change, or delete with deletionPolicy=Delete and recreate."
	}
	if observation.Ready {
		reason = "FreshRuntimeReady"
		ready = metav1.ConditionTrue
		message = "Fresh Pod is running with verified persistent identity and advertised routes; route approval and cluster DNS forwarding remain external."
	}
	g.Status.ObservedGeneration = g.Generation
	meta.SetStatusCondition(&g.Status.Conditions, metav1.Condition{Type: "Registered", Status: ready, Reason: reason, Message: message, ObservedGeneration: g.Generation})
	meta.SetStatusCondition(&g.Status.Conditions, metav1.Condition{Type: "Ready", Status: ready, Reason: reason, Message: message, ObservedGeneration: g.Generation})
	// Live DNS runs only once the writer confirms a verified completion receipt;
	// before that, the derived zone has no persisted state to reconcile.
	dnsStatus, dnsReason, dnsMessage := metav1.ConditionFalse, reason, message
	nodeUpstreams, upstreams, listed := dnsUpstreams(ctx, g, observation, hs)
	switch {
	case !gateway.HasUpstreamNodes(g):
		meta.RemoveStatusCondition(&g.Status.Conditions, "DNSUpstreams")
	case upstreams != nil:
		meta.SetStatusCondition(&g.Status.Conditions, *upstreams)
	}
	if observation.Completed && !listed {
		// The node list is unreadable: keep the last Corefile and the last DNSReady verdict.
		if c := meta.FindStatusCondition(g.Status.Conditions, "DNSReady"); c != nil {
			dnsStatus, dnsReason, dnsMessage = c.Status, c.Reason, c.Message
		}
	} else if observation.Completed {
		switch err := gateway.UpdateDNSRevision(ctx, r.RuntimeClient, g.Name, r.OperatorNamespace, nodeUpstreams); {
		case err == nil:
			dnsStatus, dnsReason, dnsMessage = metav1.ConditionTrue, "DNSInSync", "Derived zone matches the Tailnet hosts source at the recorded serial."
		case errors.Is(err, gateway.ErrDNSWriteConflict):
			dnsStatus, dnsReason, dnsMessage = metav1.ConditionFalse, "DNSUpdateConflict", "Concurrent change on the derived zone; a later reconcile will retry."
		default:
			dnsStatus, dnsReason, dnsMessage = metav1.ConditionFalse, "DNSUpdateBlocked", "Derived zone source, target or revision annotations are not verified; no update is attempted."
		}
	}
	meta.SetStatusCondition(&g.Status.Conditions, metav1.Condition{Type: "DNSReady", Status: dnsStatus, Reason: dnsReason, Message: dnsMessage, ObservedGeneration: g.Generation})
	// Images, routes (TS_ROUTES) and LB pool labels follow the spec. The reconcile never restarts
	// the running Pod (StatefulSet OnDelete): it reports staleness, and only a named request of a
	// console admin (or a kubectl delete) applies the template.
	planned := observation.Routes // without a plan RoutesInSync judges every advertised route
	if observation.Completed {
		plan, err := gateway.PlanSpecRoutes(ctx, r.RuntimeClient, r.OperatorNamespace, g)
		if err == nil {
			planned = plan.Routes
		}
		status, wReason, wMessage := r.reconcileWorkload(ctx, g, tn, observation, plan, err)
		meta.SetStatusCondition(&g.Status.Conditions, metav1.Condition{Type: "WorkloadCurrent", Status: status, Reason: wReason, Message: wMessage, ObservedGeneration: g.Generation})
	} else {
		// Not observed, not removed: an absent condition is indistinguishable from a never-reconciled CR.
		meta.SetStatusCondition(&g.Status.Conditions, metav1.Condition{Type: "WorkloadCurrent", Status: metav1.ConditionUnknown, Reason: reason, Message: message, ObservedGeneration: g.Generation})
	}
	if hub := r.hubRoutes(ctx, g); hub != nil {
		meta.SetStatusCondition(&g.Status.Conditions, *hub)
	} else {
		meta.RemoveStatusCondition(&g.Status.Conditions, "HubRoutes")
	}
	if observation.Completed {
		meta.SetStatusCondition(&g.Status.Conditions, serviceReady(g, observation))
	} else {
		meta.RemoveStatusCondition(&g.Status.Conditions, "ServiceReady")
	}
	meta.SetStatusCondition(&g.Status.Conditions, routesInSync(g, observation, planned, tn, reason))
	for _, name := range []string{"StaleNodes", "ClusterDNSForward"} {
		meta.SetStatusCondition(&g.Status.Conditions, metav1.Condition{Type: name, Status: metav1.ConditionUnknown, Reason: "ExternallyManaged", Message: "Fresh bootstrap does not manage stale nodes or cluster DNS forwarding.", ObservedGeneration: g.Generation})
	}
	if observation.Ready {
		g.Status.NodeID, g.Status.IPv4 = observation.Binding.NodeID, observation.Binding.IPv4
		g.Status.RoutesAdvertised, g.Status.RoutesApproved = observation.Routes, observation.Approved
	}
	// The egress policy is independent of the Pod and of Ready. A failed call keeps the previous
	// condition and is returned after the status write, so it never hides the other conditions.
	egress, egressErr := r.reconcileEgressPolicy(ctx, g)
	switch {
	case egressErr != nil:
	case egress == nil:
		meta.RemoveStatusCondition(&g.Status.Conditions, "EgressPolicy")
	default:
		meta.SetStatusCondition(&g.Status.Conditions, *egress)
	}
	if !equality.Semantic.DeepEqual(before.Status, g.Status) {
		if err := r.RuntimeClient.Status().Patch(ctx, g, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
			return ctrl.Result{}, &gatewayAPIError{operation: "fresh status write", cause: err}
		}
	}
	if egressErr != nil {
		return ctrl.Result{}, egressErr
	}
	// Observe every reconcile (not only on a status change): Metrics is a process-local
	// Prometheus registry, so after an operator restart the gauges stay absent until the next
	// real status change. Observe is idempotent (see tailnetgateway.go for the reasoning).
	r.Metrics.Observe(g)
	return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
}

// reconcileEgressPolicy brings the CiliumEgressGatewayPolicy of g in line with spec.egress. It
// writes the policy when the spec has one and deletes its own when the spec has none. A policy of
// that name with another owner is never changed or deleted. It returns the EgressPolicy condition,
// nil without spec.egress. The kind is not watched: this reconcile repeats every few seconds.
// With destinationsFromRoutes the destinations follow the planned routes of the spec, not the
// routes the running Pod advertises.
//
// ponytail: without spec.egress the EgressPolicy condition is the only record that a policy may
// exist, so a gateway that never reported the condition costs no API call. A policy written just
// before a crash and never reported stays until the gateway is deleted (owner reference). The
// upgrade path is a lookup on every reconcile, at the price of a discovery call per gateway.
func (r *TailnetGatewayReconciler) reconcileEgressPolicy(ctx context.Context, g *tnv1.TailnetGateway) (*metav1.Condition, error) {
	var routes []string
	if g.Spec.Egress != nil && g.Spec.Egress.Cilium.DestinationsFromRoutes {
		// Routes that do not plan give no destination; the case below reports it.
		if plan, err := gateway.PlanSpecRoutes(ctx, r.RuntimeClient, r.OperatorNamespace, g); err == nil {
			routes = plan.Routes
		}
	}
	want := gateway.RenderEgressPolicy(g, r.OperatorNamespace, routes)
	if want == nil && meta.FindStatusCondition(g.Status.Conditions, "EgressPolicy") == nil {
		return nil, nil
	}
	name := gateway.EgressPolicyName(g.Name)
	cond := func(status metav1.ConditionStatus, reason, message string) (*metav1.Condition, error) {
		if want == nil {
			return nil, nil // nothing wanted and nothing of ours left to remove
		}
		return &metav1.Condition{Type: "EgressPolicy", Status: status, Reason: reason, Message: message, ObservedGeneration: g.Generation}, nil
	}
	if want != nil {
		// A policy without destinations is never written; one that exists keeps its last state.
		if destinations, _, _ := unstructured.NestedSlice(want.Object, "spec", "destinationCIDRs"); len(destinations) == 0 {
			return cond(metav1.ConditionFalse, "NoDestinations", "destinationsFromRoutes gives no destination: the routes of the spec do not plan, or each route lies in excludedCIDRs or in service.tailnetLBCIDR. Nothing is written.")
		}
	}
	unavailable := func() (*metav1.Condition, error) {
		return cond(metav1.ConditionFalse, "CiliumUnavailable", "The cluster serves no CiliumEgressGatewayPolicy (cilium.io/v2); spec.egress.cilium needs Cilium with the egress gateway enabled.")
	}
	forbidden := func() (*metav1.Condition, error) {
		return cond(metav1.ConditionFalse, "Forbidden", "The operator may not write CiliumEgressGatewayPolicy objects; set the chart value gateway.ciliumEgressPolicy.")
	}
	have := &unstructured.Unstructured{}
	have.SetGroupVersionKind(gateway.EgressPolicyGVK)
	switch err := r.RuntimeClient.Get(ctx, client.ObjectKey{Name: name}, have); {
	case err == nil:
	case meta.IsNoMatchError(err):
		return unavailable()
	case apierrors.IsForbidden(err):
		return forbidden()
	case apierrors.IsNotFound(err):
		have = nil
	default:
		return nil, &gatewayAPIError{operation: "egress policy read", cause: err}
	}
	if have != nil && !metav1.IsControlledBy(have, g) {
		return cond(metav1.ConditionFalse, "Conflict", "CiliumEgressGatewayPolicy "+name+" exists and belongs to somebody else; the operator neither changes nor deletes it. Remove or rename that policy.")
	}
	if want == nil {
		if have != nil {
			if err := r.RuntimeClient.Delete(ctx, have, client.Preconditions{UID: ptr.To(have.GetUID())}); client.IgnoreNotFound(err) != nil {
				return nil, &gatewayAPIError{operation: "egress policy delete", cause: err}
			}
		}
		return nil, nil
	}
	applied := func() (*metav1.Condition, error) {
		return cond(metav1.ConditionTrue, "Applied", "CiliumEgressGatewayPolicy "+name+" selects the Pod of this gateway.")
	}
	if have != nil && equality.Semantic.DeepEqual(have.Object["spec"], want.Object["spec"]) {
		return applied()
	}
	switch err := r.RuntimeClient.Patch(ctx, want, client.Apply, client.FieldOwner(fieldOwner), client.ForceOwnership); {
	case err == nil:
		return applied()
	case meta.IsNoMatchError(err), apierrors.IsNotFound(err):
		return unavailable()
	case apierrors.IsForbidden(err):
		return forbidden()
	case apierrors.IsInvalid(err):
		message := err.Error()
		if len(message) > 512 {
			message = message[:512] + "…"
		}
		return cond(metav1.ConditionFalse, "Rejected", "The API server refused the policy: "+message)
	default:
		return nil, &gatewayAPIError{operation: "egress policy write", cause: err}
	}
}

// hubRoutes reports what the gateway does with the routes its hub names (routes.fromHub), nil
// without the field. It creates the ConfigMap the hub writes when that is missing, empty, and
// never deletes it: the hub can change a ConfigMap by name but cannot create one.
func (r *TailnetGatewayReconciler) hubRoutes(ctx context.Context, g *tnv1.TailnetGateway) *metav1.Condition {
	from := g.Spec.Routes.FromHub
	if from == nil {
		return nil
	}
	c := &metav1.Condition{Type: "HubRoutes", Status: metav1.ConditionFalse, ObservedGeneration: g.Generation}
	if g.Status.NodeID == "" {
		c.Status, c.Reason, c.Message = metav1.ConditionUnknown, "NoNode", "The gateway has no node yet; the routes from the hub follow once it is registered."
		return c
	}
	name := string(from.ConfigMap)
	hub, err := gateway.ReadHubRoutes(ctx, r.RuntimeClient, r.OperatorNamespace, g)
	if errors.Is(err, gateway.ErrHubRoutesMissing) {
		cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: r.OperatorNamespace, Labels: map[string]string{"app.kubernetes.io/managed-by": fieldOwner}}}
		if createErr := r.RuntimeClient.Create(ctx, cm); createErr != nil && !apierrors.IsAlreadyExists(createErr) {
			c.Reason, c.Message = "Invalid", "ConfigMap "+name+" does not exist and could not be created. The Pod template is not written."
			return c
		}
	}
	switch {
	case errors.Is(err, gateway.ErrHubRoutesMissing), errors.Is(err, gateway.ErrHubRoutesNotPublished):
		c.Reason = "NotPublished"
		c.Message = "ConfigMap " + name + " has no entry for node " + g.Status.NodeID + ". The hub writes it when its Tailnet names this ConfigMap in policy.spokes[].routesConfigMap and this cluster's chart names it in policy.fragmentReader.routeConfigMaps. The Pod template is not written until the entry exists."
	case err != nil:
		c.Reason = "Invalid"
		c.Message = fmt.Sprintf("ConfigMap %s could not be read, its key %q is no JSON object of lists, or the entry of node %s has more than %d routes. The Pod template is not written.", name, gateway.HubRoutesKey, g.Status.NodeID, gateway.MaxHubRoutes)
	case len(hub.Rejected) > 0:
		c.Reason = "Rejected"
		c.Message = fmt.Sprintf("%d of %d routes from the hub are not IPv4 or lie outside routes.fromHub.allowed and are not advertised: %s.", len(hub.Rejected), len(hub.Rejected)+len(hub.Accepted), joinMax(hub.Rejected, 5))
	default:
		c.Status, c.Reason = metav1.ConditionTrue, "Accepted"
		c.Message = fmt.Sprintf("%d routes from the hub are routes of this gateway.", len(hub.Accepted))
	}
	return c
}

// reconcileWorkload brings the Service pool labels and the StatefulSet template (images, routes,
// env, container ports) in line with the spec and reports whether the running Pod already matches.
// plan and err are the result of gateway.PlanSpecRoutes for g.
func (r *TailnetGatewayReconciler) reconcileWorkload(ctx context.Context, g *tnv1.TailnetGateway, tn *tnv1.Tailnet, o gateway.FreshObservation, plan gateway.RoutePlan, err error) (metav1.ConditionStatus, string, string) {
	if errors.Is(err, gateway.ErrHubRoutesMissing) || errors.Is(err, gateway.ErrHubRoutesNotPublished) || errors.Is(err, gateway.ErrHubRoutesInvalid) {
		return metav1.ConditionFalse, "WorkloadUpdateBlocked", "The routes from the hub are not available (condition HubRoutes); nothing is written."
	}
	if err != nil {
		return metav1.ConditionFalse, "WorkloadUpdateBlocked", "Spec routes do not plan (invalid prefix, tailnetLBCIDR without loadBalancerIP, or a non-IPv4 route); nothing is written."
	}
	// Both writes are attempted independently: a blocked Service never stalls the template.
	svcErr := gateway.UpdateServiceRevision(ctx, r.RuntimeClient, r.OperatorNamespace, g, o)
	switch err := gateway.UpdateWorkloadRevision(ctx, r.RuntimeClient, r.OperatorNamespace, g, tn, o, plan.Routes); {
	case errors.Is(err, gateway.ErrWorkloadConflict):
		return metav1.ConditionFalse, "WorkloadUpdateConflict", "Concurrent change on the StatefulSet; a later reconcile will retry."
	case err != nil:
		return metav1.ConditionFalse, "WorkloadUpdateBlocked", "StatefulSet or completion receipt is not verified; the Pod template is not updated."
	}
	switch {
	case errors.Is(svcErr, gateway.ErrServiceConflict):
		return metav1.ConditionFalse, "ServiceUpdateConflict", "Concurrent change on the LoadBalancer Service; a later reconcile will retry."
	case svcErr != nil:
		return metav1.ConditionFalse, "ServiceUpdateBlocked", "LoadBalancer Service or completion receipt is not verified, or a pool label key already exists on the Service; the Service is not updated."
	}
	if !o.PodPresent {
		return metav1.ConditionUnknown, "Provisioning", "No verified Pod yet."
	}
	var pending []string
	for _, route := range plan.Routes {
		if !slices.Contains(o.PodRoutes, route) {
			pending = append(pending, route)
		}
	}
	if o.PodCurrent && slices.Equal(o.PodRoutes, plan.Routes) {
		return metav1.ConditionTrue, "PodCurrent", "Running Pod matches the template wanted by the spec."
	}
	message := "StatefulSet follows the spec; delete Pod " + g.Name + "-0 to apply it (OnDelete). The running Pod keeps serving."
	if len(pending) > 0 {
		message += " Routes not yet advertised: " + strings.Join(pending, ", ") + "."
	}
	if len(o.PodRoutes) > len(plan.Routes)-len(pending) {
		message += " Routes the Pod advertises beyond the spec stay until it restarts."
	}
	return metav1.ConditionFalse, "PodTemplateStale", message
}

// routesInSync reports whether Headscale approved every route the completion receipt advertises.
// It only reads: approvals come from the policy controller (autoApprovers replay), never from here.
// A route outside planned, which the Pod offers until it restarts, needs no approval: the message
// names it, the status does not change.
func routesInSync(g *tnv1.TailnetGateway, o gateway.FreshObservation, planned []string, tn *tnv1.Tailnet, reason string) metav1.Condition {
	c := metav1.Condition{Type: "RoutesInSync", Status: metav1.ConditionUnknown, Reason: reason, Message: "Routes are judged once the gateway is Ready.", ObservedGeneration: g.Generation}
	if !o.Ready {
		return c
	}
	var missing, extra []string
	for _, route := range o.Routes {
		switch {
		case slices.Contains(o.Approved, route):
		case slices.Contains(planned, route):
			missing = append(missing, route)
		default:
			extra = append(extra, route)
		}
	}
	if len(missing) == 0 {
		c.Status, c.Reason, c.Message = metav1.ConditionTrue, "Approved", "Every advertised route is approved."
		if len(extra) > 0 {
			c.Message = "Every route of the spec is approved. The Pod also offers, without approval and until it restarts: " + strings.Join(extra, ", ") + "."
		}
		return c
	}
	c.Status, c.Reason = metav1.ConditionFalse, "NotApproved"
	c.Message = "Advertised but not approved: " + strings.Join(missing, ", ") + ". "
	if tn != nil && policyOwned(tn) {
		c.Message += "The policy controller approves them from autoApprovers within 5 minutes; if this persists, check the Tailnet's PolicyRendered condition."
	} else {
		c.Message += "The Tailnet does not own its policy (needs policy.baseConfigMap and mode Apply): approve them in Headscale (headscale nodes approve-routes) or via your own autoApprovers."
	}
	return c
}

func (r *TailnetGatewayReconciler) observeFreshRuntime(ctx context.Context, g *tnv1.TailnetGateway) (gateway.FreshObservation, *tnv1.Tailnet, gateway.GatewayHeadscale, string) {
	tn, hs, reason := r.freshHeadscale(ctx, g)
	if hs == nil {
		return gateway.FreshObservation{}, tn, nil, reason
	}
	observation, err := gateway.ReconcileFresh(ctx, r.RuntimeClient, r.OperatorNamespace, g, tn, hs, time.Now)
	if errors.Is(err, gateway.ErrFreshIdentity) {
		return gateway.FreshObservation{}, tn, hs, "IdentityChanged"
	}
	if err != nil {
		return gateway.FreshObservation{}, tn, hs, "FreshBlocked"
	}
	return observation, tn, hs, "Provisioning"
}

// dnsUpstreams resolves dns.extraZones[].upstreamNodes from the node list once the fresh set is
// complete. It returns the addresses by zone, the DNSUpstreams condition (nil while not judged)
// and false when the node list could not be read, so the caller keeps the last Corefile.
func dnsUpstreams(ctx context.Context, g *tnv1.TailnetGateway, o gateway.FreshObservation, hs gateway.GatewayHeadscale) (map[string][]string, *metav1.Condition, bool) {
	if !gateway.HasUpstreamNodes(g) || !o.Completed || hs == nil {
		return nil, nil, true
	}
	c := &metav1.Condition{Type: "DNSUpstreams", ObservedGeneration: g.Generation}
	nodes, err := hs.ListNodes(ctx)
	if err != nil {
		c.Status, c.Reason, c.Message = metav1.ConditionUnknown, "NodesUnavailable", "The node list could not be read; the Corefile keeps the last resolved upstream addresses."
		return nil, c, false
	}
	resolved, unresolved := gateway.ResolveUpstreamNodes(g, nodes)
	if len(unresolved) != 0 {
		c.Status, c.Reason = metav1.ConditionFalse, "NodeUnknown"
		c.Message = "No single node with the given name and tag (or it is this gateway, or it has no IPv4 address): " + strings.Join(unresolved, ", ") + ". A zone without a resolved upstream answers only its hosts entries."
		return resolved, c, true
	}
	c.Status, c.Reason, c.Message = metav1.ConditionTrue, "Resolved", "Every upstream node resolves to one node with the given name and tag."
	return resolved, c, true
}

// freshHeadscale resolves the Tailnet and an authenticated client, or a reason.
func (r *TailnetGatewayReconciler) freshHeadscale(ctx context.Context, g *tnv1.TailnetGateway) (*tnv1.Tailnet, *headscale.Client, string) {
	tn := &tnv1.Tailnet{}
	if r.RuntimeClient.Get(ctx, client.ObjectKey{Name: string(g.Spec.TailnetRef.Name)}, tn) != nil {
		return nil, nil, "NoTailnet"
	}
	token, err := readWorkingKey(ctx, r.RuntimeClient, r.OperatorNamespace, tn.Name)
	if err != nil {
		return nil, nil, "NoAPIKey"
	}
	endpoint := apiEndpoint(tn)
	// This is the same working-key and API-endpoint selection used by egress.
	// Neither credential values nor arbitrary server/API errors enter status/logs.
	return tn, headscale.New(endpoint, token), ""
}

// reconcileTeardown runs only for a terminating CR that carries the teardown
// finalizer. Switching deletionPolicy back to Retain while terminating drops the
// finalizer and retains everything; Headscale or attribution failures block.
func (r *TailnetGatewayReconciler) reconcileTeardown(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	g := &tnv1.TailnetGateway{}
	if err := r.RuntimeClient.Get(ctx, req.NamespacedName, g); err != nil {
		if client.IgnoreNotFound(err) == nil {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, &gatewayAPIError{operation: "teardown resource read", cause: err}
	}
	if g.DeletionTimestamp == nil || !controllerutil.ContainsFinalizer(g, gateway.TeardownFinalizer) {
		return ctrl.Result{}, nil
	}
	progress, reason := gateway.TeardownProgress{}, "Deleting"
	if g.Spec.DeletionPolicy != tnv1.GatewayDeletionPolicyDelete {
		progress, reason = gateway.TeardownProgress{Step: "retained", Done: true}, "Retained"
	} else if tn, hs, why := r.freshHeadscale(ctx, g); hs == nil {
		progress, reason = gateway.TeardownProgress{Step: why}, "TeardownBlocked"
	} else if p, err := gateway.TeardownFresh(ctx, r.RuntimeClient, r.OperatorNamespace, g, tn, hs); err != nil {
		progress, reason = p, "TeardownBlocked"
	} else {
		progress = p
	}
	if progress.Done {
		before := g.DeepCopy()
		controllerutil.RemoveFinalizer(g, gateway.TeardownFinalizer)
		if err := r.RuntimeClient.Patch(ctx, g, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
			return ctrl.Result{}, &gatewayAPIError{operation: "finalizer removal", cause: err}
		}
		// Bounded fields only; the receipt inventory and Headscale IDs stay out of logs.
		log.FromContext(ctx).Info("gateway teardown finished; finalizer released", "gateway", g.Name, "outcome", reason)
		if r.Recorder != nil {
			r.Recorder.Eventf(g, corev1.EventTypeNormal, "GatewayTeardownFinished", "teardown finished (%s); finalizer released", reason)
		}
		return ctrl.Result{}, nil
	}
	before := g.DeepCopy()
	g.Status.ObservedGeneration = g.Generation
	message := "Teardown in progress; step: " + progress.Step + "."
	if reason == "TeardownBlocked" {
		message = "Teardown blocked at step " + progress.Step + "; nothing further is deleted. Set deletionPolicy=Retain to release the finalizer and keep all resources."
	}
	meta.RemoveStatusCondition(&g.Status.Conditions, "ServiceReady")
	conditions := []string{"Registered", "RoutesInSync", "DNSReady", "StaleNodes", "ClusterDNSForward", "WorkloadCurrent", "Ready"}
	if meta.FindStatusCondition(g.Status.Conditions, "DNSUpstreams") != nil {
		conditions = append(conditions, "DNSUpstreams")
	}
	for _, name := range conditions {
		status := metav1.ConditionUnknown
		if name == "Ready" {
			status = metav1.ConditionFalse
		}
		meta.SetStatusCondition(&g.Status.Conditions, metav1.Condition{Type: name, Status: status, Reason: reason, Message: message, ObservedGeneration: g.Generation})
	}
	if !equality.Semantic.DeepEqual(before.Status, g.Status) {
		if err := r.RuntimeClient.Status().Patch(ctx, g, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
			return ctrl.Result{}, &gatewayAPIError{operation: "teardown status write", cause: err}
		}
	}
	return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
}

// serviceReady reports the platform's LoadBalancer allocation, which Ready deliberately ignores:
// a gateway can be registered and serving routes while its Service address is still being assigned.
func serviceReady(g *tnv1.TailnetGateway, o gateway.FreshObservation) metav1.Condition {
	c := metav1.Condition{Type: "ServiceReady", ObservedGeneration: g.Generation}
	if len(o.LoadBalancerIPs) == 0 {
		c.Status, c.Reason, c.Message = metav1.ConditionFalse, "LBPending",
			"the LoadBalancer Service has no assigned address yet; check the load balancer controller and its address pool"
		return c
	}
	c.Status, c.Reason, c.Message = metav1.ConditionTrue, "LoadBalancerAssigned",
		fmt.Sprintf("the LoadBalancer Service is assigned %s", strings.Join(o.LoadBalancerIPs, ", "))
	return c
}
