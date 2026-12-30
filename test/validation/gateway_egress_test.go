//go:build integration

package validation

import (
	"context"
	"path/filepath"
	"slices"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	"tsunaro.io/tailnet-operator/internal/gateway"
)

// forbiddenEgressClient answers every read of the egress policy kind as an API server does for
// a ServiceAccount without the optional RBAC rule.
type forbiddenEgressClient struct{ client.Client }

func (c forbiddenEgressClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if obj.GetObjectKind().GroupVersionKind() == gateway.EgressPolicyGVK {
		return apierrors.NewForbidden(schema.GroupResource{Group: "cilium.io", Resource: "ciliumegressgatewaypolicies"}, key.Name, nil)
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

// spec.egress.cilium on a fresh gateway: the operator writes, follows and removes its own
// CiliumEgressGatewayPolicy and reports every reason of the EgressPolicy condition. The kind is
// a stand-in CRD with an open schema, so Cilium itself is not part of the proof. Ready stays
// what it is in every case: the fixtures have no Pod and report Provisioning throughout.
func gatewayEgressCases(t *testing.T, newFixture func(*testing.T, bool) *gatewayWriterFixture, admin client.Client, ctx context.Context, cfg *rest.Config, root string) {
	egress := func(ip string) *tnv1.GatewayEgress {
		return &tnv1.GatewayEgress{Cilium: tnv1.GatewayCiliumEgress{
			DestinationCIDRs: []tnv1.GatewayPrefix{"192.0.2.0/24"},
			NodeSelector:     tnv1.GatewayEgressNodeSelector{MatchLabels: map[string]tnv1.GatewayLabelValue{"example.com/egress": "true"}},
			EgressIP:         tnv1.GatewayIP(ip),
		}}
	}
	set := func(t *testing.T, f *gatewayWriterFixture, e *tnv1.GatewayEgress) {
		t.Helper()
		gatewayWriterMust(t, admin.Get(ctx, client.ObjectKeyFromObject(f.g), f.g), "read gateway")
		f.g.Spec.Egress = e
		gatewayWriterMust(t, admin.Update(ctx, f.g), "update spec.egress")
		f.reconcile("Provisioning")
	}
	want := func(t *testing.T, f *gatewayWriterFixture, status metav1.ConditionStatus, reason string) {
		t.Helper()
		c := meta.FindStatusCondition(f.g.Status.Conditions, "EgressPolicy")
		if reason == "" {
			if c != nil {
				t.Fatalf("EgressPolicy must be absent, got %s/%s", c.Status, c.Reason)
			}
			return
		}
		if c == nil || c.Status != status || c.Reason != reason || c.ObservedGeneration != f.g.Generation {
			t.Fatalf("EgressPolicy: want %s/%s, got %+v", status, reason, c)
		}
	}
	policy := func(t *testing.T, f *gatewayWriterFixture) *unstructured.Unstructured {
		t.Helper()
		u := &unstructured.Unstructured{}
		u.SetGroupVersionKind(gateway.EgressPolicyGVK)
		if err := admin.Get(ctx, client.ObjectKey{Name: gateway.EgressPolicyName(f.g.Name)}, u); err != nil {
			if apierrors.IsNotFound(err) {
				return nil
			}
			t.Fatalf("read egress policy: %v", err)
		}
		return u
	}
	egressIP := func(u *unstructured.Unstructured) string {
		ip, _, _ := unstructured.NestedString(u.Object, "spec", "egressGateway", "egressIP")
		return ip
	}

	// Runs before the stand-in CRD exists.
	t.Run("egress policy without the Cilium kind", func(t *testing.T) {
		f := newFixture(t, false)
		f.reconcile("Provisioning")
		want(t, f, "", "")
		set(t, f, egress("203.0.113.7"))
		want(t, f, metav1.ConditionFalse, "CiliumUnavailable")
		set(t, f, nil)
		want(t, f, "", "")
	})

	_, err := envtest.InstallCRDs(cfg, envtest.CRDInstallOptions{Paths: []string{filepath.Join(root, "test", "validation", "testdata", "ciliumegressgatewaypolicies.yaml")}, ErrorIfPathMissing: true})
	gatewayWriterMust(t, err, "install the stand-in CiliumEgressGatewayPolicy CRD")

	t.Run("egress policy is written, follows the spec and is removed", func(t *testing.T) {
		f := newFixture(t, false)
		set(t, f, egress("203.0.113.7"))
		want(t, f, metav1.ConditionTrue, "Applied")
		u := policy(t, f)
		if u == nil || !metav1.IsControlledBy(u, f.g) || egressIP(u) != "203.0.113.7" {
			t.Fatalf("policy after create: %v", u)
		}
		selectors, _, _ := unstructured.NestedSlice(u.Object, "spec", "selectors")
		match, _, _ := unstructured.NestedStringMap(selectors[0].(map[string]any), "podSelector", "matchLabels")
		if len(selectors) != 1 || match["tsunaro.io/gateway-uid"] != string(f.g.UID) || match["io.kubernetes.pod.namespace"] != f.ns || match["app.kubernetes.io/name"] != "tailnet-gateway" {
			t.Fatalf("selector: %v", selectors)
		}
		// Unchanged spec: no further write.
		writes, rv := f.writes.writes, u.GetResourceVersion()
		f.reconcile("Provisioning")
		if f.writes.writes != writes || policy(t, f).GetResourceVersion() != rv {
			t.Fatal("an unchanged egress policy was written again")
		}
		// The receipt and the StatefulSet stay as they are: the field is not part of the identity
		// and not part of the Pod template.
		before := f.snapshot()
		set(t, f, egress("203.0.113.8"))
		want(t, f, metav1.ConditionTrue, "Applied")
		if got := egressIP(policy(t, f)); got != "203.0.113.8" {
			t.Fatalf("policy did not follow the spec: egressIP %q", got)
		}
		if u2 := policy(t, f); u2.GetUID() != u.GetUID() {
			t.Fatal("the policy was replaced instead of changed")
		}
		for k, v := range f.snapshot() {
			if before[k] != v {
				t.Fatalf("spec.egress changed child %s", k)
			}
		}
		set(t, f, nil)
		want(t, f, "", "")
		if policy(t, f) != nil {
			t.Fatal("removing spec.egress left the policy behind")
		}
		f.assertMints(1)
	})

	t.Run("egress destinations follow the routes", func(t *testing.T) {
		f := newFixture(t, false)
		lists := func() (destinations, excluded []string) {
			u := policy(t, f)
			if u == nil {
				t.Fatal("no egress policy")
			}
			destinations, _, _ = unstructured.NestedStringSlice(u.Object, "spec", "destinationCIDRs")
			excluded, _, _ = unstructured.NestedStringSlice(u.Object, "spec", "excludedCIDRs")
			return destinations, excluded
		}
		fromRoutes := egress("203.0.113.7")
		fromRoutes.Cilium.DestinationCIDRs, fromRoutes.Cilium.DestinationsFromRoutes = nil, true
		set(t, f, fromRoutes)
		want(t, f, metav1.ConditionTrue, "Applied")
		lan, lb := string(f.g.Spec.Routes.LAN[0]), string(f.g.Spec.Service.TailnetLBCIDR)
		if d, e := lists(); len(f.g.Spec.Routes.LAN) != 1 || !slices.Equal(d, []string{lan}) || !slices.Equal(e, []string{lb}) {
			t.Fatalf("policy from routes %v: destinations %v, excluded %v", f.g.Spec.Routes.LAN, d, e)
		}
		// A new route becomes a destination without a change of spec.egress.
		gatewayWriterMust(t, admin.Get(ctx, client.ObjectKeyFromObject(f.g), f.g), "read gateway")
		f.g.Spec.Routes.LAN = append(f.g.Spec.Routes.LAN, "203.0.113.64/26")
		gatewayWriterMust(t, admin.Update(ctx, f.g), "update routes.lan")
		f.reconcile("Provisioning")
		want(t, f, metav1.ConditionTrue, "Applied")
		followed := []string{lan, "203.0.113.64/26"}
		slices.Sort(followed)
		if d, _ := lists(); !slices.Equal(d, followed) {
			t.Fatalf("destinations did not follow routes.lan: %v", d)
		}
		// Every route excluded: nothing is written, and the policy keeps its last state.
		rv := policy(t, f).GetResourceVersion()
		fromRoutes.Cilium.ExcludedCIDRs = []tnv1.GatewayPrefix{tnv1.GatewayPrefix(lan), "203.0.113.0/24"}
		set(t, f, fromRoutes)
		want(t, f, metav1.ConditionFalse, "NoDestinations")
		if got := policy(t, f).GetResourceVersion(); got != rv {
			t.Fatal("a policy without destinations was written")
		}
		set(t, f, nil)
		want(t, f, "", "")
		if policy(t, f) != nil {
			t.Fatal("removing spec.egress left the policy behind")
		}
	})

	t.Run("a foreign egress policy of the same name stays untouched", func(t *testing.T) {
		f := newFixture(t, false)
		f.reconcile("Provisioning")
		foreign := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"destinationCIDRs": []any{"198.51.100.0/24"}}}}
		foreign.SetGroupVersionKind(gateway.EgressPolicyGVK)
		foreign.SetName(gateway.EgressPolicyName(f.g.Name))
		gatewayWriterMust(t, admin.Create(ctx, foreign), "create foreign policy")
		t.Cleanup(func() { _ = admin.Delete(ctx, foreign) })
		set(t, f, egress("203.0.113.7"))
		want(t, f, metav1.ConditionFalse, "Conflict")
		set(t, f, nil)
		want(t, f, "", "")
		u := policy(t, f)
		if u == nil || u.GetUID() != foreign.GetUID() || u.GetResourceVersion() != foreign.GetResourceVersion() {
			t.Fatal("the foreign policy was changed or deleted")
		}
	})

	t.Run("egress policy without the RBAC rule", func(t *testing.T) {
		f := newFixture(t, false)
		f.r.RuntimeClient = forbiddenEgressClient{f.writes}
		set(t, f, egress("203.0.113.7"))
		want(t, f, metav1.ConditionFalse, "Forbidden")
		if policy(t, f) != nil {
			t.Fatal("a policy exists although the operator may not write it")
		}
	})
}
