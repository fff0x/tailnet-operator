package broker

import (
	"encoding/json"

	"tsunaro.io/tailnet-operator/internal/headscale"
	"tsunaro.io/tailnet-operator/internal/policy"
)

// own reports whether an object with these tags belongs to the spoke: it has a tag, and each of
// its tags matches one of the spoke's patterns.
func own(tags, patterns []string) bool {
	for _, tag := range tags {
		if !policy.Allowed(tag, patterns) {
			return false
		}
	}
	return len(tags) > 0
}

// redactNodes keeps the spoke's own nodes whole. Of every other node it keeps the offered and
// the approved routes, which the spoke needs to tell whether a route is taken, and nothing that
// names the node, its owner or its addresses.
func redactNodes(nodes []headscale.Node, patterns []string) []headscale.Node {
	out := make([]headscale.Node, 0, len(nodes))
	for _, n := range nodes {
		if !own(n.Tags, patterns) {
			n = headscale.Node{AvailableRoutes: n.AvailableRoutes, ApprovedRoutes: n.ApprovedRoutes}
		}
		out = append(out, n)
	}
	return out
}

// redactPolicy is what a spoke sees of the live policy: the name of each tag and each group,
// without owners and members, and those grants of the spoke's adopted fragment that are live.
func redactPolicy(live string, fragment []byte) (string, error) {
	type document struct {
		TagOwners map[string]json.RawMessage `json:"tagOwners"`
		Groups    map[string]json.RawMessage `json:"groups"`
		Grants    []json.RawMessage          `json:"grants"`
	}
	read := func(doc []byte) (document, error) {
		var d document
		canonical, err := policy.Normalize(doc)
		if err != nil {
			return d, err
		}
		return d, json.Unmarshal([]byte(canonical), &d)
	}
	l, err := read([]byte(live))
	if err != nil {
		return "", err
	}
	mine := map[string]bool{}
	if len(fragment) > 0 {
		f, err := read(fragment)
		if err != nil {
			return "", err
		}
		for _, g := range f.Grants {
			mine[string(g)] = true
		}
	}
	names := func(m map[string]json.RawMessage) map[string][]string {
		out := make(map[string][]string, len(m))
		for name := range m {
			out[name] = []string{}
		}
		return out
	}
	grants := []json.RawMessage{}
	for _, g := range l.Grants {
		if mine[string(g)] {
			grants = append(grants, g)
		}
	}
	out, err := json.Marshal(map[string]any{"tagOwners": names(l.TagOwners), "groups": names(l.Groups), "grants": grants})
	return string(out), err
}

// validName reports whether name can stand as one path segment of a Headscale call: a node ID
// (digits) or a node name (lowercase letters, digits and hyphens).
func validName(name string, digitsOnly bool) bool {
	if name == "" || len(name) > 63 {
		return false
	}
	for _, c := range name {
		switch {
		case c >= '0' && c <= '9':
		case digitsOnly:
			return false
		case c >= 'a' && c <= 'z', c == '-':
		default:
			return false
		}
	}
	return true
}
