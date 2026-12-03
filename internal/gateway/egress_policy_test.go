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
	if RenderEgressPolicy(freshFixture().Gateway, "operator") != nil {
		t.Fatal("a gateway without spec.egress rendered a policy")
	}
	g := egressFixture()
	u := RenderEgressPolicy(g, "operator")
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
	spec := RenderEgressPolicy(g, "operator").Object["spec"].(map[string]any)
	egress := spec["egressGateway"].(map[string]any)
	if _, ok := egress["egressIP"]; ok || egress["interface"] != "eth1" {
		t.Fatalf("interface variant: %v", egress)
	}
	if !reflect.DeepEqual(spec["excludedCIDRs"], []any{"192.0.2.128/25"}) {
		t.Fatalf("excludedCIDRs: %v", spec["excludedCIDRs"])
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
	selector := RenderEgressPolicy(in.Gateway, in.Namespace).Object["spec"].(map[string]any)["selectors"].([]any)[0].(map[string]any)["podSelector"].(map[string]any)["matchLabels"].(map[string]any)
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
