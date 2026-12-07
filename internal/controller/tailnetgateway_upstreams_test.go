package controller

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	"tsunaro.io/tailnet-operator/internal/gateway"
	"tsunaro.io/tailnet-operator/internal/headscale"
)

type upstreamNodesHeadscale struct {
	nodes []headscale.Node
	err   error
}

func (h upstreamNodesHeadscale) ListNodes(context.Context) ([]headscale.Node, error) {
	return h.nodes, h.err
}

func (upstreamNodesHeadscale) CreatePreAuthKey(context.Context, headscale.CreatePreAuthKeyRequest) (*headscale.PreAuthKey, error) {
	return nil, errors.New("not used")
}

func TestDNSUpstreamsCondition(t *testing.T) {
	g := &tnv1.TailnetGateway{Spec: tnv1.TailnetGatewaySpec{Hostname: "hub-gw", DNS: tnv1.GatewayDNS{ExtraZones: []tnv1.GatewayExtraZone{
		{Zone: "corp.example", UpstreamNodes: []tnv1.GatewayUpstreamNode{{Name: "prod-2-gw", Tag: "tag:gw"}}},
	}}}}
	done := gateway.FreshObservation{Completed: true}
	gw := headscale.Node{GivenName: "prod-2-gw", Tags: []string{"tag:gw"}, IPAddresses: []string{"100.64.0.11"}}

	resolved, c, listed := dnsUpstreams(context.Background(), g, done, upstreamNodesHeadscale{nodes: []headscale.Node{gw}})
	if !listed || c == nil || c.Status != metav1.ConditionTrue || c.Reason != "Resolved" || !reflect.DeepEqual(resolved, map[string][]string{"corp.example": {"100.64.0.11"}}) {
		t.Fatalf("resolved: %v %+v", resolved, c)
	}
	gw.Tags = nil
	_, c, listed = dnsUpstreams(context.Background(), g, done, upstreamNodesHeadscale{nodes: []headscale.Node{gw}})
	if !listed || c.Status != metav1.ConditionFalse || c.Reason != "NodeUnknown" || !strings.Contains(c.Message, "corp.example/prod-2-gw") {
		t.Fatalf("unknown: %+v", c)
	}
	_, c, listed = dnsUpstreams(context.Background(), g, done, upstreamNodesHeadscale{err: errors.New("down")})
	if listed || c.Status != metav1.ConditionUnknown || c.Reason != "NodesUnavailable" {
		t.Fatalf("unavailable: %+v", c)
	}
	// Not judged before completion, and never without upstream nodes.
	if _, c, listed = dnsUpstreams(context.Background(), g, gateway.FreshObservation{}, upstreamNodesHeadscale{err: errors.New("down")}); c != nil || !listed {
		t.Fatal("judged before completion")
	}
	if _, c, listed = dnsUpstreams(context.Background(), &tnv1.TailnetGateway{}, done, upstreamNodesHeadscale{err: errors.New("down")}); c != nil || !listed {
		t.Fatal("judged without upstream nodes")
	}
}
