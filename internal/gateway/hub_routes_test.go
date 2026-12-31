package gateway

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
)

func TestSplitHubRoutes(t *testing.T) {
	allowed := []tnv1.GatewayPrefix{"10.20.0.0/16", "192.0.2.0/24"}
	doc := `{"7":["10.20.1.0/24","10.20.9.9/32","192.0.2.0/24","10.21.0.0/24","10.0.0.0/8","2001:db8::/64","10.20.1.1/24","nonsense"],"8":[]}`
	got, err := SplitHubRoutes(doc, "7", allowed)
	if err != nil || !slices.Equal(got.Accepted, []string{"10.20.1.0/24", "10.20.9.9/32", "192.0.2.0/24"}) ||
		// Outside the limit, wider than the limit, another family, not canonical, no prefix.
		!slices.Equal(got.Rejected, []string{"10.21.0.0/24", "10.0.0.0/8", "2001:db8::/64", "10.20.1.1/24", "nonsense"}) {
		t.Fatalf("split = %+v, %v", got, err)
	}
	// An empty entry is a statement of the hub; a missing one is not.
	if got, err := SplitHubRoutes(doc, "8", allowed); err != nil || len(got.Accepted)+len(got.Rejected) != 0 {
		t.Fatalf("empty entry = %+v, %v", got, err)
	}
	many := make([]string, MaxHubRoutes+1)
	for i := range many {
		many[i] = fmt.Sprintf("10.20.%d.%d/32", i/256, i%256)
	}
	for name, tc := range map[string]struct {
		doc  string
		want error
	}{
		"no document":    {"", ErrHubRoutesNotPublished},
		"other node":     {`{"9":["10.20.1.0/24"]}`, ErrHubRoutesNotPublished},
		"no json":        {`{"7":`, ErrHubRoutesInvalid},
		"list":           {`["10.20.1.0/24"]`, ErrHubRoutesInvalid},
		"entry no list":  {`{"7":"10.20.1.0/24"}`, ErrHubRoutesInvalid},
		"too many":       {`{"7":["` + strings.Join(many, `","`) + `"]}`, ErrHubRoutesInvalid},
		"limit is exact": {`{"7":["` + strings.Join(many[:MaxHubRoutes], `","`) + `"]}`, nil},
	} {
		if _, err := SplitHubRoutes(tc.doc, "7", allowed); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
}

// PlanSpecRoutes adds the accepted hub routes, and a gateway whose hub entry is missing plans
// nothing at all: a template without the hub routes would drop them at the next Pod restart.
func TestPlanSpecRoutesFromHub(t *testing.T) {
	s := runtime.NewScheme()
	_ = tnv1.AddToScheme(s)
	_ = corev1.AddToScheme(s)
	g := freshFixture().Gateway
	g.Spec.Routes.AdvertiseEgressTargets = new(bool)
	g.Spec.Routes.FromHub = &tnv1.GatewayHubRoutes{ConfigMap: "hub-routes", Allowed: []tnv1.GatewayPrefix{"10.20.0.0/16"}}
	routes := func(doc string) *corev1.ConfigMap {
		return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "hub-routes", Namespace: "operator"}, Data: map[string]string{HubRoutesKey: doc}}
	}
	ctx := context.Background()
	published := fake.NewClientBuilder().WithScheme(s).WithObjects(routes(`{"7":["10.20.1.0/24","172.16.0.0/12"]}`)).Build()

	// Before the gateway has a node there is nothing to look up.
	if plan, err := PlanSpecRoutes(ctx, published, "operator", g); err != nil || !slices.Equal(plan.Routes, []string{"192.0.2.0/24", "198.51.100.0/24"}) {
		t.Fatalf("plan without a node = %v, %v", plan.Routes, err)
	}
	g.Status.NodeID = "7"
	if plan, err := PlanSpecRoutes(ctx, published, "operator", g); err != nil || !slices.Equal(plan.Routes, []string{"10.20.1.0/24", "192.0.2.0/24", "198.51.100.0/24"}) {
		t.Fatalf("plan with hub routes = %v, %v", plan.Routes, err)
	}
	for name, tc := range map[string]struct {
		objects []*corev1.ConfigMap
		want    error
	}{
		"no ConfigMap":   {nil, ErrHubRoutesMissing},
		"empty":          {[]*corev1.ConfigMap{{ObjectMeta: metav1.ObjectMeta{Name: "hub-routes", Namespace: "operator"}}}, ErrHubRoutesNotPublished},
		"other node":     {[]*corev1.ConfigMap{routes(`{"8":[]}`)}, ErrHubRoutesNotPublished},
		"not a document": {[]*corev1.ConfigMap{routes(`routes`)}, ErrHubRoutesInvalid},
	} {
		b := fake.NewClientBuilder().WithScheme(s)
		for _, o := range tc.objects {
			b = b.WithObjects(o)
		}
		if plan, err := PlanSpecRoutes(ctx, b.Build(), "operator", g); !errors.Is(err, tc.want) || len(plan.Routes) != 0 {
			t.Errorf("%s: plan = %v, err = %v, want %v", name, plan.Routes, err, tc.want)
		}
	}
	// Without the field the ConfigMap is never read.
	g.Spec.Routes.FromHub = nil
	if plan, err := PlanSpecRoutes(ctx, fake.NewClientBuilder().WithScheme(s).Build(), "operator", g); err != nil || len(plan.Routes) != 2 {
		t.Fatalf("plan without fromHub = %v, %v", plan.Routes, err)
	}
}
