package gateway

import (
	"net/netip"
	"slices"
	"sort"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
)

// EgressPolicyGVK is the Cilium kind rendered from spec.egress.cilium. The operator carries no
// Cilium dependency: the object is built and read as unstructured.
var EgressPolicyGVK = schema.GroupVersionKind{Group: "cilium.io", Version: "v2", Kind: "CiliumEgressGatewayPolicy"}

// Labels of the gateway Pod that the egress policy selects. They are a contract: other policies
// (network policies, firewall automation) may select the Pod by them.
const (
	PodNameLabel       = "app.kubernetes.io/name"
	PodNameLabelValue  = "tailnet-gateway"
	PodGatewayUIDLabel = gatewayUIDLabel
)

// EgressPolicyName is the name of the cluster-scoped policy of gateway name.
func EgressPolicyName(name string) string { return "tailnet-gateway-" + name }

// egressCIDRs returns the destinations and the excluded destinations of the policy of g.
//
// With destinationCIDRs, both lists are the ones of the spec. With destinationsFromRoutes, the
// destinations are the planned routes that lie in no entry of excludedCIDRs and not in
// service.tailnetLBCIDR, and the excluded destinations are excludedCIDRs and service.tailnetLBCIDR.
// Cilium keeps destinations and exclusions in one longest-prefix table: a route that contains an
// exclusion stays a destination and Cilium takes the exclusion out of it, but a route inside an
// exclusion would win against it. Such a route is therefore no destination.
func egressCIDRs(g *tnv1.TailnetGateway, routes []string) (destinations, excluded []string) {
	c := g.Spec.Egress.Cilium
	for _, p := range c.ExcludedCIDRs {
		excluded = append(excluded, string(p))
	}
	if !c.DestinationsFromRoutes {
		for _, p := range c.DestinationCIDRs {
			destinations = append(destinations, string(p))
		}
		return destinations, excluded
	}
	if lb := string(g.Spec.Service.TailnetLBCIDR); !slices.Contains(excluded, lb) {
		excluded = append(excluded, lb)
	}
	for _, r := range routes {
		route, err := netip.ParsePrefix(r)
		if err != nil {
			continue
		}
		inside := slices.ContainsFunc(excluded, func(e string) bool {
			p, err := netip.ParsePrefix(e)
			return err == nil && p.Bits() <= route.Bits() && p.Contains(route.Addr())
		})
		if !inside {
			destinations = append(destinations, r)
		}
	}
	return destinations, excluded
}

// RenderEgressPolicy returns the CiliumEgressGatewayPolicy for g, owned by g, or nil without
// spec.egress. Its selector matches exactly the Pod of this gateway in namespace: the UID label
// is unique to the gateway, the namespace label keeps a Pod elsewhere that copies the labels out.
// routes are the planned routes of g; only destinationsFromRoutes reads them. When they give no
// destination, spec.destinationCIDRs is empty and the caller must not write the policy.
func RenderEgressPolicy(g *tnv1.TailnetGateway, namespace string, routes []string) *unstructured.Unstructured {
	if g.Spec.Egress == nil {
		return nil
	}
	c := g.Spec.Egress.Cilium
	destinations, excluded := egressCIDRs(g, routes)
	cidrs := func(in []string) []any {
		out := make([]any, 0, len(in))
		for _, p := range in {
			out = append(out, p)
		}
		sort.Slice(out, func(a, b int) bool { return out[a].(string) < out[b].(string) })
		return out
	}
	nodes := map[string]any{}
	for k, v := range c.NodeSelector.MatchLabels {
		nodes[k] = string(v)
	}
	egress := map[string]any{"nodeSelector": map[string]any{"matchLabels": nodes}}
	if c.EgressIP != "" {
		egress["egressIP"] = string(c.EgressIP)
	}
	if c.Interface != "" {
		egress["interface"] = c.Interface
	}
	spec := map[string]any{
		"selectors": []any{map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{
			PodNameLabel:                  PodNameLabelValue,
			PodGatewayUIDLabel:            string(g.UID),
			"io.kubernetes.pod.namespace": namespace,
		}}}},
		"destinationCIDRs": cidrs(destinations),
		"egressGateway":    egress,
	}
	if len(excluded) > 0 {
		spec["excludedCIDRs"] = cidrs(excluded)
	}
	u := &unstructured.Unstructured{Object: map[string]any{"spec": spec}}
	u.SetGroupVersionKind(EgressPolicyGVK)
	u.SetName(EgressPolicyName(g.Name))
	u.SetLabels(map[string]string{"app.kubernetes.io/managed-by": "tailnet-operator", gatewayUIDLabel: string(g.UID)})
	u.SetOwnerReferences([]metav1.OwnerReference{*metav1.NewControllerRef(g, tnv1.GroupVersion.WithKind("TailnetGateway"))})
	return u
}
