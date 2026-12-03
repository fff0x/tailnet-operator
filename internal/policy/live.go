package policy

import (
	"fmt"
	"strings"
)

// MissingFromLive reports which entries of a spoke's fragment the live policy does not carry yet:
// a tagOwners key or a grant by its canonical form. autoApprovers are not compared — a hub that
// binds route approval to nodes never renders them, and a hub adopts a fragment whole or not at
// all, so tags and grants tell. Empty means the hub has merged everything (or the fragment is
// empty). Entries are human-readable, sorted, for a status message.
func MissingFromLive(live, fragment []byte) ([]string, error) {
	l, err := parse(live)
	if err != nil {
		return nil, fmt.Errorf("live policy: %w", err)
	}
	f, err := parse(fragment)
	if err != nil {
		return nil, fmt.Errorf("fragment: %w", err)
	}
	var missing []string
	liveOwners, _ := l["tagOwners"].(map[string]any)
	if fo, ok := f["tagOwners"].(map[string]any); ok {
		for _, t := range sortedKeys(fo) {
			if _, exists := liveOwners[t]; !exists {
				missing = append(missing, t)
			}
		}
	}
	seen := map[string]bool{}
	for _, g := range arr(l["grants"]) {
		seen[canon(g)] = true
	}
	for _, g := range arr(f["grants"]) {
		if !seen[canon(g)] {
			m, _ := g.(map[string]any)
			missing = append(missing, "grant "+strings.Join(strs(m["src"]), ",")+" → "+strings.Join(strs(m["dst"]), ","))
		}
	}
	return missing, nil
}
