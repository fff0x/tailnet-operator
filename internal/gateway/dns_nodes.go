package gateway

import (
	"net/netip"
	"slices"
	"strings"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	"tsunaro.io/tailnet-operator/internal/headscale"
)

// HasUpstreamNodes reports whether any dns.extraZones entry names a Tailnet node as upstream.
func HasUpstreamNodes(g *tnv1.TailnetGateway) bool {
	return slices.ContainsFunc(g.Spec.DNS.ExtraZones, func(z tnv1.GatewayExtraZone) bool { return len(z.UpstreamNodes) != 0 })
}

// ResolveUpstreamNodes returns, per extra zone, the address of each dns.extraZones[].upstreamNodes
// entry in spec order, and the entries ("zone/name") that did not resolve. An entry resolves to the
// first IPv4 address of the one node whose given name equals its name and that carries its tag.
// No match, several matches and the gateway's own node do not resolve: a device that only takes
// the name must not receive the zone's queries.
func ResolveUpstreamNodes(g *tnv1.TailnetGateway, nodes []headscale.Node) (map[string][]string, []string) {
	out := make(map[string][]string)
	var unresolved []string
	for _, zone := range g.Spec.DNS.ExtraZones {
		for _, want := range zone.UpstreamNodes {
			matches, address := 0, ""
			for _, n := range nodes {
				if n.GivenName != want.Name || !slices.Contains(n.Tags, want.Tag) || strings.EqualFold(n.GivenName, g.Spec.Hostname) {
					continue
				}
				matches++
				for _, raw := range n.IPAddresses {
					if addr, err := netip.ParseAddr(raw); err == nil && addr.Is4() {
						address = addr.String()
						break
					}
				}
			}
			if matches != 1 || address == "" {
				unresolved = append(unresolved, string(zone.Zone)+"/"+want.Name)
				continue
			}
			out[string(zone.Zone)] = append(out[string(zone.Zone)], address)
		}
	}
	return out, unresolved
}
