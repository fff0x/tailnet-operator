package policy

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Rules are the structural checks of Tailnet.spec.policy.rules. They look at the form of each
// grant, not at what it reaches; SSH rules are not checked.
type Rules struct {
	// BroadSources count as broad; empty → DefaultBroadSources.
	BroadSources []string
	// BroadSourceDestinations a broad source may reach although they cover more than one host:
	// an IP prefix (a destination inside it passes) or a destination as written.
	BroadSourceDestinations []string
	// WildcardDestinationSources may name the destination "*".
	WildcardDestinationSources []string
}

// DefaultBroadSources are the broad sources when Rules.BroadSources is empty.
var DefaultBroadSources = []string{"*", "autogroup:member"}

// Rule names in a Violation.
const (
	RuleBroadSource         = "broadSource"
	RuleWildcardDestination = "wildcardDestination"
	RuleNoACLs              = "noACLs"
)

// RuleGrant is one grant as the rules see it.
type RuleGrant struct {
	Src, Dst []string
}

// Violation is one grant that breaks one rule.
type Violation struct {
	RuleGrant
	Rule   string
	Detail string
}

func (v Violation) String() string {
	return fmt.Sprintf("grant src %v dst %v: %s (%s)", v.Src, v.Dst, v.Detail, v.Rule)
}

// CheckDocument checks every grant of a policy document (base, render or fragment) and reports
// an acls block as a violation: the rules read grants only.
func CheckDocument(doc []byte, r Rules) ([]Violation, error) {
	m, err := parse(doc)
	if err != nil {
		return nil, err
	}
	var out []Violation
	if len(arr(m["acls"])) != 0 {
		out = append(out, Violation{Rule: RuleNoACLs, Detail: "the policy has acls; convert them to grants, which the rules check"})
	}
	hosts := map[string]string{}
	if h, ok := m["hosts"].(map[string]any); ok {
		for k, v := range h {
			s, _ := v.(string)
			hosts[k] = s
		}
	}
	for _, g := range arr(m["grants"]) {
		gm, _ := g.(map[string]any)
		out = append(out, CheckGrant(RuleGrant{Src: strs(gm["src"]), Dst: strs(gm["dst"])}, hosts, r)...)
	}
	return out, nil
}

// CheckGrant applies the rules to one grant:
//  1. A grant with a broad source reaches only single hosts (/32, /128, an address, a host alias
//     of one), identities (tag:, group:, users, autogroup: other than autogroup:internet) or a
//     destination of BroadSourceDestinations. An unknown host alias breaks the rule.
//  2. A grant with the destination "*" has only sources of WildcardDestinationSources; rule 1
//     does not judge "*" again.
func CheckGrant(g RuleGrant, hosts map[string]string, r Rules) []Violation {
	broad := r.BroadSources
	if len(broad) == 0 {
		broad = DefaultBroadSources
	}
	var out []Violation
	if slices.Contains(g.Dst, "*") {
		for _, s := range g.Src {
			if !slices.Contains(r.WildcardDestinationSources, s) {
				out = append(out, Violation{RuleGrant: g, Rule: RuleWildcardDestination, Detail: fmt.Sprintf("source %s may not reach destination *", s)})
			}
		}
	}
	src := slices.IndexFunc(g.Src, func(s string) bool { return slices.Contains(broad, s) })
	if src < 0 {
		return out
	}
	for _, d := range g.Dst {
		if d == "*" || slices.Contains(r.BroadSourceDestinations, d) {
			continue
		}
		if wide, why := wideDestination(d, hosts); wide && !insideException(d, hosts, r.BroadSourceDestinations) {
			out = append(out, Violation{RuleGrant: g, Rule: RuleBroadSource, Detail: fmt.Sprintf("broad source %s reaches %s, %s", g.Src[src], d, why)})
		}
	}
	return out
}

// wideDestination reports whether a grant destination covers more than one host.
func wideDestination(d string, hosts map[string]string) (bool, string) {
	switch {
	case d == "autogroup:internet":
		return true, "the internet"
	case strings.HasPrefix(d, "tag:"), strings.HasPrefix(d, "group:"), strings.HasPrefix(d, "autogroup:"), strings.Contains(d, "@"):
		return false, ""
	}
	p, ok := destinationPrefix(d, hosts)
	switch {
	case !ok:
		return true, "a destination that is neither an address, a prefix nor a known host alias"
	case !p.IsSingleIP():
		return true, fmt.Sprintf("a prefix wider than one host (%s)", p)
	}
	return false, ""
}

func insideException(d string, hosts map[string]string, exceptions []string) bool {
	p, ok := destinationPrefix(d, hosts)
	if !ok {
		return false
	}
	for _, e := range exceptions {
		if ep, err := netip.ParsePrefix(e); err == nil && ep.Bits() <= p.Bits() && ep.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// destinationPrefix parses an address, a prefix or a host alias of either.
func destinationPrefix(d string, hosts map[string]string) (netip.Prefix, bool) {
	if v, ok := hosts[d]; ok {
		d = v
	}
	if a, err := netip.ParseAddr(d); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	p, err := netip.ParsePrefix(d)
	return p.Masked(), err == nil
}
