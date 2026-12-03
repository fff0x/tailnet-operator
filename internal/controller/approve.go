package controller

import (
	"context"
	"net/netip"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/log"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	"tsunaro.io/tailnet-operator/internal/headscale"
	"tsunaro.io/tailnet-operator/internal/policy"
)

// approver is one autoApprovers.routes entry: a prefix and the tags that may advertise inside it.
//
// ponytail: only tag: aliases are matched; user/group approvers are ignored (nodes carry tags, not
// users, in this operator's model). Upgrade path: resolve users via the node's user field.
type approver struct {
	prefix netip.Prefix
	tags   []string
}

func parseApprovers(approvers map[string][]string) []approver {
	var aps []approver
	for cidr, aliases := range approvers {
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			continue
		}
		var tags []string
		for _, a := range aliases {
			if strings.HasPrefix(a, "tag:") {
				tags = append(tags, a)
			}
		}
		if len(tags) > 0 {
			aps = append(aps, approver{p, tags})
		}
	}
	return aps
}

// approvable returns the routes n advertises that lie inside an approver prefix naming one of n's
// tags, sorted and without duplicates — approved or not.
func approvable(n headscale.Node, aps []approver) []string {
	var out []string
	for _, r := range n.AvailableRoutes {
		rp, err := netip.ParsePrefix(r)
		if err != nil {
			continue
		}
		for _, a := range aps {
			if a.prefix.Bits() <= rp.Bits() && a.prefix.Contains(rp.Addr()) && slices.ContainsFunc(n.Tags, func(t string) bool { return slices.Contains(a.tags, t) }) {
				out = append(out, r)
				break
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// approvals replays what Headscale's autoApprovers would have done on a route-change event: for
// every node, every advertised-but-unapproved route that lies inside an approver prefix naming one
// of the node's tags gets approved. bound, when not nil, limits this to the node IDs it holds
// (policy.routeBinding: Node); nil approves by tag alone. Returns, per node ID with a delta, the
// full sorted approved list (existing ∪ new, because the API replaces the list) and the newly
// added routes. Never removes an approval.
type approval struct{ Routes, Added []string }

func approvals(nodes []headscale.Node, approvers map[string][]string, bound map[string]bool) map[string]approval {
	aps := parseApprovers(approvers)
	out := map[string]approval{}
	for _, n := range nodes {
		if bound != nil && !bound[n.ID] {
			continue
		}
		add := slices.DeleteFunc(approvable(n, aps), func(r string) bool { return slices.Contains(n.ApprovedRoutes, r) })
		if len(add) > 0 {
			all := append(slices.Clone(n.ApprovedRoutes), add...)
			slices.Sort(all)
			out[n.ID] = approval{Routes: slices.Compact(all), Added: add}
		}
	}
	return out
}

// advertiser is a node whose tags alone would get it routes, but which is no known router.
type advertiser struct {
	ID, Name string
	Routes   []string // advertised routes an approver entry covers
	Approved bool     // one of them is approved already (from before the binding, or by hand)
}

// unexpected lists the nodes that bound keeps from approval: they advertise at least one route an
// approver entry covers for their tags, and are not in bound. nil bound (binding by tag) has none.
func unexpected(nodes []headscale.Node, approvers map[string][]string, bound map[string]bool) []advertiser {
	if bound == nil {
		return nil
	}
	aps := parseApprovers(approvers)
	var out []advertiser
	for _, n := range nodes {
		if bound[n.ID] {
			continue
		}
		if rs := approvable(n, aps); len(rs) > 0 {
			out = append(out, advertiser{ID: n.ID, Name: n.GivenName, Routes: rs,
				Approved: slices.ContainsFunc(rs, func(r string) bool { return slices.Contains(n.ApprovedRoutes, r) })})
		}
	}
	return out
}

// routerBinding names the known routers of a Tailnet with policy.routeBinding: Node.
type routerBinding struct {
	// Node IDs of this cluster's gateways and of the sites' advertisedBy.nodes.
	nodes []string
	// Routers named by the adopted fragment of each spoke.
	spokes []spokeRouters
}

type spokeRouters struct{ patterns, ids []string }

// bound resolves the binding against the node list. A router a spoke names counts only when each
// of its tags matches that spoke's tag patterns: a spoke cannot bind a node that carries a tag of
// the hub or of another spoke. A nil binding is nil (binding by tag).
func (b *routerBinding) bound(nodes []headscale.Node) map[string]bool {
	if b == nil {
		return nil
	}
	out := map[string]bool{}
	for _, id := range b.nodes {
		out[id] = true
	}
	for _, sp := range b.spokes {
		for _, n := range nodes {
			if slices.Contains(sp.ids, n.ID) && !slices.ContainsFunc(n.Tags, func(t string) bool { return !policy.Allowed(t, sp.patterns) }) {
				out[n.ID] = true
			}
		}
	}
	return out
}

// approveRoutes applies approvals for the approver entries of the policy. Failures are logged and
// reported as events; they never fail the policy reconcile that called this. Returns the node
// list it worked from, with successful approvals folded in, so callers can observe routes without
// a second list (nil when the list failed), and the advertisers the binding kept from approval.
func (r *TailnetPolicyReconciler) approveRoutes(ctx context.Context, hs *headscale.Client, tn *tnv1.Tailnet, approvers map[string][]string, binding *routerBinding) ([]headscale.Node, []advertiser) {
	l := log.FromContext(ctx)
	nodes, err := hs.ListNodes(ctx)
	if err != nil {
		l.Error(err, "route approval replay skipped: node list failed")
		return nil, nil
	}
	bound := binding.bound(nodes)
	for id, a := range approvals(nodes, approvers, bound) {
		if err := hs.SetApprovedRoutes(ctx, id, a.Routes); err != nil {
			l.Error(err, "route approval failed", "node", id, "routes", a.Added)
			if r.Recorder != nil {
				r.Recorder.Eventf(tn, corev1.EventTypeWarning, "RouteApprovalFailed", "node %s: %v", id, err)
			}
			continue
		}
		r.Metrics.Approved(tn.Name, len(a.Added))
		l.Info("routes approved (autoApprover replay)", "node", id, "routes", a.Added)
		if r.Recorder != nil {
			r.Recorder.Eventf(tn, corev1.EventTypeNormal, "RoutesApproved", "node %s: %s", id, strings.Join(a.Added, ", "))
		}
		for i := range nodes {
			if nodes[i].ID == id {
				nodes[i].ApprovedRoutes = a.Routes
			}
		}
	}
	return nodes, unexpected(nodes, approvers, bound)
}
