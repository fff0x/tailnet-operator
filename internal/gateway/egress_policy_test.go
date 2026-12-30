package gateway

import (
	"reflect"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
)

func egressFixture() *tnv1.TailnetGateway {
	g := freshFixture().Gateway
	g.Spec.Egress = &tnv1.GatewayEgress{Cilium: tnv1.GatewayCiliumEgress{
		DestinationCIDRs: []tnv1.GatewayPrefix{"192.0.2.0/24", "10.20.0.0/16"},
		NodeSelector:     tnv1.GatewayEgressNodeSelector{MatchLabels: map[string]tnv1.GatewayLabelValue{"example.com/egress": "true"}},
		EgressIP:         "203.0.113.7",
	}}
	return g
}

func TestRenderEgressPolicy(t *testing.T) {
	if RenderEgressPolicy(freshFixture().Gateway, "operator", nil) != nil {
		t.Fatal("a gateway without spec.egress rendered a policy")
	}
	g := egressFixture()
	u := RenderEgressPolicy(g, "operator", nil)
	if u.GetAPIVersion() != "cilium.io/v2" || u.GetKind() != "CiliumEgressGatewayPolicy" || u.GetName() != "tailnet-gateway-router" || u.GetNamespace() != "" {
		t.Fatalf("identity: %s %s %q in %q", u.GetAPIVersion(), u.GetKind(), u.GetName(), u.GetNamespace())
	}
	if !metav1.IsControlledBy(u, g) || len(u.GetOwnerReferences()) != 1 || u.GetOwnerReferences()[0].Kind != "TailnetGateway" {
		t.Fatalf("owner: %+v", u.GetOwnerReferences())
	}
	want := map[string]any{
		"selectors": []any{map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{
			"app.kubernetes.io/name":      "tailnet-gateway",
			"tsunaro.io/gateway-uid":      "fixture-uid",
			"io.kubernetes.pod.namespace": "operator",
		}}}},
		"destinationCIDRs": []any{"10.20.0.0/16", "192.0.2.0/24"},
		"egressGateway": map[string]any{
			"nodeSelector": map[string]any{"matchLabels": map[string]any{"example.com/egress": "true"}},
			"egressIP":     "203.0.113.7",
		},
	}
	if got := u.Object["spec"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("spec:\n got %v\nwant %v", got, want)
	}

	g.Spec.Egress.Cilium.EgressIP, g.Spec.Egress.Cilium.Interface = "", "eth1"
	g.Spec.Egress.Cilium.ExcludedCIDRs = []tnv1.GatewayPrefix{"192.0.2.128/25"}
	spec := RenderEgressPolicy(g, "operator", nil).Object["spec"].(map[string]any)
	egress := spec["egressGateway"].(map[string]any)
	if _, ok := egress["egressIP"]; ok || egress["interface"] != "eth1" {
		t.Fatalf("interface variant: %v", egress)
	}
	if !reflect.DeepEqual(spec["excludedCIDRs"], []any{"192.0.2.128/25"}) {
		t.Fatalf("excludedCIDRs: %v", spec["excludedCIDRs"])
	}
}

// destinationsFromRoutes: the destinations are the planned routes outside excludedCIDRs and
// outside the tailnet LB range (198.51.100.0/24 in the fixture), and the policy excludes both.
func TestRenderEgressPolicyFromRoutes(t *testing.T) {
	g := egressFixture()
	c := &g.Spec.Egress.Cilium
	c.DestinationCIDRs, c.DestinationsFromRoutes = nil, true
	c.ExcludedCIDRs = []tnv1.GatewayPrefix{"192.0.2.128/25", "10.30.0.0/16"}
	routes := []string{
		"10.0.0.0/8",       // contains an exclusion: stays, Cilium takes 10.30.0.0/16 out
		"10.30.0.0/16",     // equal to an exclusion
		"192.0.2.0/24",     // contains an exclusion: stays
		"192.0.2.130/32",   // inside an exclusion
		"198.51.100.0/24",  // the tailnet LB range, part of every route plan
		"198.51.100.64/26", // inside the tailnet LB range
		"203.0.113.8/32",   // outside every exclusion
	}
	spec := RenderEgressPolicy(g, "operator", routes).Object["spec"].(map[string]any)
	if want := []any{"10.0.0.0/8", "192.0.2.0/24", "203.0.113.8/32"}; !reflect.DeepEqual(spec["destinationCIDRs"], want) {
		t.Fatalf("destinationCIDRs:\n got %v\nwant %v", spec["destinationCIDRs"], want)
	}
	if want := []any{"10.30.0.0/16", "192.0.2.128/25", "198.51.100.0/24"}; !reflect.DeepEqual(spec["excludedCIDRs"], want) {
		t.Fatalf("excludedCIDRs:\n got %v\nwant %v", spec["excludedCIDRs"], want)
	}
	// An exclusion that names the LB range is not repeated.
	c.ExcludedCIDRs = []tnv1.GatewayPrefix{"198.51.100.0/24"}
	spec = RenderEgressPolicy(g, "operator", routes).Object["spec"].(map[string]any)
	if want := []any{"198.51.100.0/24"}; !reflect.DeepEqual(spec["excludedCIDRs"], want) {
		t.Fatalf("excludedCIDRs with the LB range named: %v", spec["excludedCIDRs"])
	}
	// No route outside the exclusions: the destinations are empty, and the caller writes nothing.
	spec = RenderEgressPolicy(g, "operator", []string{"198.51.100.0/24"}).Object["spec"].(map[string]any)
	if got := spec["destinationCIDRs"].([]any); len(got) != 0 {
		t.Fatalf("destinationCIDRs without a route outside the exclusions: %v", got)
	}
	// Without the field the routes are not read.
	g = egressFixture()
	spec = RenderEgressPolicy(g, "operator", routes).Object["spec"].(map[string]any)
	if want := []any{"10.20.0.0/16", "192.0.2.0/24"}; !reflect.DeepEqual(spec["destinationCIDRs"], want) {
		t.Fatalf("explicit destinationCIDRs changed: %v", spec["destinationCIDRs"])
	}
	if _, ok := spec["excludedCIDRs"]; ok {
		t.Fatalf("explicit destinationCIDRs got exclusions: %v", spec["excludedCIDRs"])
	}
}

// The Pod labels the policy selects are a contract: the Pod template carries exactly the values
// the selector names, and spec.egress never changes the template, so setting or removing it
// leaves the running Pod current.
func TestEgressPolicySelectsPodTemplate(t *testing.T) {
	plain := freshStatefulSet(t)
	if got := plain.Spec.Template.Labels["app.kubernetes.io/name"]; got != "tailnet-gateway" {
		t.Fatalf("app.kubernetes.io/name = %q", got)
	}
	if got := plain.Spec.Template.Labels["tsunaro.io/gateway-uid"]; got != "fixture-uid" {
		t.Fatalf("tsunaro.io/gateway-uid = %q", got)
	}
	in := freshFixture()
	in.Gateway = egressFixture()
	selector := RenderEgressPolicy(in.Gateway, in.Namespace, nil).Object["spec"].(map[string]any)["selectors"].([]any)[0].(map[string]any)["podSelector"].(map[string]any)["matchLabels"].(map[string]any)
	for k, v := range selector {
		if k == "io.kubernetes.pod.namespace" {
			if v != plain.Namespace {
				t.Fatalf("namespace label %v, StatefulSet in %q", v, plain.Namespace)
			}
			continue
		}
		if plain.Spec.Template.Labels[k] != v {
			t.Fatalf("selector %s=%v does not match the Pod template %v", k, v, plain.Spec.Template.Labels)
		}
	}
	plan, err := RenderFresh(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, obj := range plan.Objects {
		if sts, ok := obj.(*appsv1.StatefulSet); ok {
			if got, want := podTemplateHash(sts.Spec.Template), podTemplateHash(plain.Spec.Template); got != want {
				t.Fatalf("spec.egress changed the Pod template hash: %s != %s", got, want)
			}
			return
		}
	}
	t.Fatal("no StatefulSet rendered")
}
