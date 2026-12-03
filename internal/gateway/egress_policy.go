package gateway

import (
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

// RenderEgressPolicy returns the CiliumEgressGatewayPolicy for g, owned by g, or nil without
// spec.egress. Its selector matches exactly the Pod of this gateway in namespace: the UID label
// is unique to the gateway, the namespace label keeps a Pod elsewhere that copies the labels out.
func RenderEgressPolicy(g *tnv1.TailnetGateway, namespace string) *unstructured.Unstructured {
	if g.Spec.Egress == nil {
		return nil
	}
	c := g.Spec.Egress.Cilium
	cidrs := func(in []tnv1.GatewayPrefix) []any {
		out := make([]any, 0, len(in))
		for _, p := range in {
			out = append(out, string(p))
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
		"destinationCIDRs": cidrs(c.DestinationCIDRs),
		"egressGateway":    egress,
	}
	if len(c.ExcludedCIDRs) > 0 {
		spec["excludedCIDRs"] = cidrs(c.ExcludedCIDRs)
	}
	u := &unstructured.Unstructured{Object: map[string]any{"spec": spec}}
	u.SetGroupVersionKind(EgressPolicyGVK)
	u.SetName(EgressPolicyName(g.Name))
	u.SetLabels(map[string]string{"app.kubernetes.io/managed-by": "tailnet-operator", gatewayUIDLabel: string(g.UID)})
	u.SetOwnerReferences([]metav1.OwnerReference{*metav1.NewControllerRef(g, tnv1.GroupVersion.WithKind("TailnetGateway"))})
	return u
}
