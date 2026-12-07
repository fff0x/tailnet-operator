package gateway

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"k8s.io/utils/ptr"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	"tsunaro.io/tailnet-operator/internal/headscale"
)

func TestResolveUpstreamNodes(t *testing.T) {
	g := &tnv1.TailnetGateway{Spec: tnv1.TailnetGatewaySpec{Hostname: "hub-gw", DNS: tnv1.GatewayDNS{ExtraZones: []tnv1.GatewayExtraZone{
		{Zone: "corp.example", Upstreams: []tnv1.GatewayIP{"10.0.0.53"}, UpstreamNodes: []tnv1.GatewayUpstreamNode{{Name: "prod-2-gw", Tag: "tag:gw-prod-2-main"}}},
		{Zone: "partner.example", UpstreamNodes: []tnv1.GatewayUpstreamNode{
			{Name: "spoofed", Tag: "tag:gw"}, {Name: "twice", Tag: "tag:gw"}, {Name: "hub-gw", Tag: "tag:gw"}, {Name: "v6", Tag: "tag:gw"},
		}},
	}}}}
	nodes := []headscale.Node{
		{GivenName: "prod-2-gw", Tags: []string{"tag:gw-prod-2-main"}, IPAddresses: []string{"fd7a:115c:a1e0::b", "100.64.0.11"}},
		{GivenName: "spoofed", IPAddresses: []string{"100.64.0.30"}}, // the name, but not the tag
		{GivenName: "twice", Tags: []string{"tag:gw"}, IPAddresses: []string{"100.64.0.31"}},
		{GivenName: "twice", Tags: []string{"tag:gw"}, IPAddresses: []string{"100.64.0.32"}},
		{GivenName: "hub-gw", Tags: []string{"tag:gw"}, IPAddresses: []string{"100.64.0.33"}},
		{GivenName: "v6", Tags: []string{"tag:gw"}, IPAddresses: []string{"fd7a:115c:a1e0::34"}},
	}
	resolved, unresolved := ResolveUpstreamNodes(g, nodes)
	if !reflect.DeepEqual(resolved, map[string][]string{"corp.example": {"100.64.0.11"}}) {
		t.Fatalf("resolved %v", resolved)
	}
	if want := []string{"partner.example/spoofed", "partner.example/twice", "partner.example/hub-gw", "partner.example/v6"}; !reflect.DeepEqual(unresolved, want) {
		t.Fatalf("unresolved %v", unresolved)
	}
	if !HasUpstreamNodes(g) || HasUpstreamNodes(&tnv1.TailnetGateway{}) {
		t.Fatal("HasUpstreamNodes")
	}
}

func TestRenderDNSUpstreamNodes(t *testing.T) {
	in := dnsFixture()
	in.Config.ExtraZones = []tnv1.GatewayExtraZone{
		{Zone: "corp.example", Upstreams: []tnv1.GatewayIP{"10.0.0.53"}, UpstreamNodes: []tnv1.GatewayUpstreamNode{{Name: "a", Tag: "tag:gw"}, {Name: "b", Tag: "tag:gw"}}},
		{Zone: "partner.example", UpstreamNodes: []tnv1.GatewayUpstreamNode{{Name: "c", Tag: "tag:gw"}}},
	}
	// Before resolution the node-only zone serves hosts and forwards nowhere.
	got, err := RenderDNS(in)
	if err != nil {
		t.Fatal(err)
	}
	partner := got.Corefile[strings.Index(got.Corefile, "partner.example {"):]
	if !strings.Contains(got.Corefile, "forward . 10.0.0.53 {") || strings.Contains(partner, "forward") || !strings.Contains(partner, "hosts hosts partner.example {") {
		t.Fatalf("unresolved corefile %q", got.Corefile)
	}
	// Resolved addresses follow the IP upstreams; a repeat or the server address is dropped.
	in.NodeUpstreams = map[string][]string{"corp.example": {"100.64.0.11", "10.0.0.53"}, "partner.example": {"192.0.2.1"}}
	got, err = RenderDNS(in)
	if err != nil {
		t.Fatal(err)
	}
	partner = got.Corefile[strings.Index(got.Corefile, "partner.example {"):]
	if !strings.Contains(got.Corefile, "forward . 10.0.0.53 100.64.0.11 {") || strings.Contains(partner, "forward") {
		t.Fatalf("resolved corefile %q", got.Corefile)
	}
	// A new node address is a semantic change: it advances the serial.
	in.NodeUpstreams = map[string][]string{"corp.example": {"100.64.0.11"}}
	base, err := PlanDNSRevision(in, nil)
	if err != nil {
		t.Fatal(err)
	}
	in.NodeUpstreams = map[string][]string{"corp.example": {"100.64.0.12"}}
	next, err := PlanDNSRevision(in, &DNSRevision{Serial: 1, ContentHash: base.ContentHash, ResourceVersion: "rv"})
	if err != nil || !next.Changed || next.Serial != 2 {
		t.Fatal("node address change did not advance the serial")
	}
	for name, mutate := range map[string]func(*DNSInputs){
		"more addresses than nodes": func(i *DNSInputs) {
			i.NodeUpstreams = map[string][]string{"partner.example": {"100.64.0.1", "100.64.0.2"}}
		},
		"bad address": func(i *DNSInputs) { i.NodeUpstreams = map[string][]string{"partner.example": {"100.64.0.1 x"}} },
		"nine entries": func(i *DNSInputs) {
			i.Config.ExtraZones[0].Upstreams = make([]tnv1.GatewayIP, 7)
			for n := range i.Config.ExtraZones[0].Upstreams {
				i.Config.ExtraZones[0].Upstreams[n] = tnv1.GatewayIP("10.0.1." + string(rune('1'+n)))
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := in
			c.Config = *in.Config.DeepCopy()
			mutate(&c)
			if _, err := RenderDNS(c); !errors.Is(err, ErrDNSConfiguration) {
				t.Fatal("invalid node upstreams accepted")
			}
		})
	}
}

// Node names are pinned identity: adding, renaming or retagging one is a new gateway identity.
func TestFreshScopeUpstreamNodes(t *testing.T) {
	in := freshFixture()
	g, tn := in.Gateway, in.Tailnet
	g.Spec.AuthKeySecretRef = nil
	g.Spec.Suspend = ptr.To(false)
	g.ResourceVersion, tn.ResourceVersion = "10", "11"
	tn.UID = "tailnet-uid"
	g.Spec.DNS.ExtraZones = []tnv1.GatewayExtraZone{{Zone: "corp.example", UpstreamNodes: []tnv1.GatewayUpstreamNode{{Name: "prod-2-gw", Tag: "tag:gw"}}}}
	initial, err := freshScope(g, tn, in.Namespace)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*tnv1.GatewayExtraZone){
		"name": func(z *tnv1.GatewayExtraZone) { z.UpstreamNodes[0].Name = "kc-2-gw" },
		"tag":  func(z *tnv1.GatewayExtraZone) { z.UpstreamNodes[0].Tag = "tag:other" },
		"ip":   func(z *tnv1.GatewayExtraZone) { z.Upstreams = []tnv1.GatewayIP{"10.0.0.53"} },
	} {
		c := g.DeepCopy()
		mutate(&c.Spec.DNS.ExtraZones[0])
		if got, err := freshScope(c, tn, in.Namespace); err != nil || reflect.DeepEqual(got, initial) {
			t.Fatalf("%s: changed upstream node kept the identity", name)
		}
	}
}
