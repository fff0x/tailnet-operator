package controller

import (
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	"tsunaro.io/tailnet-operator/internal/gateway"
)

// A route the Pod offers beyond the spec needs no approval; a route of the spec does.
func TestRoutesInSync(t *testing.T) {
	const lan, host = "192.0.2.0/24", "198.51.100.3/32"
	for _, tc := range []struct {
		name              string
		approved, planned []string
		status            metav1.ConditionStatus
		mentions          string
	}{
		{"all approved", []string{lan, host}, []string{lan}, metav1.ConditionTrue, "Every advertised route is approved."},
		{"route of the spec missing", []string{lan}, []string{lan, host}, metav1.ConditionFalse, "Advertised but not approved: " + host},
		{"route beyond the spec missing", []string{lan}, []string{lan}, metav1.ConditionTrue, "until it restarts: " + host},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := routesInSync(&tnv1.TailnetGateway{}, gateway.FreshObservation{Ready: true, Routes: []string{lan, host}, Approved: tc.approved}, tc.planned, nil, "")
			if c.Status != tc.status || !strings.Contains(c.Message, tc.mentions) {
				t.Fatalf("%+v", c)
			}
		})
	}
}

func TestServiceReadyFollowsLoadBalancerAllocation(t *testing.T) {
	g := &tnv1.TailnetGateway{}
	pending := serviceReady(g, gateway.FreshObservation{})
	if pending.Status != metav1.ConditionFalse || pending.Reason != "LBPending" {
		t.Fatalf("%+v", pending)
	}
	assigned := serviceReady(g, gateway.FreshObservation{LoadBalancerIPs: []string{"192.0.2.17"}})
	if assigned.Status != metav1.ConditionTrue || assigned.Reason != "LoadBalancerAssigned" {
		t.Fatalf("%+v", assigned)
	}
}
