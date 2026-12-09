package policy

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestCheckGrant(t *testing.T) {
	hosts := map[string]string{"nas": "192.168.1.10", "lan": "192.168.1.0/24", "v6lan": "fd00::/64"}
	r := Rules{BroadSourceDestinations: []string{"10.20.0.0/16", "lan"}, WildcardDestinationSources: []string{"group:admin"}}
	for _, tc := range []struct {
		name string
		g    RuleGrant
		want []string // rule per violation, in order
	}{
		{"member to host", RuleGrant{Src: []string{"autogroup:member"}, Dst: []string{"192.168.1.10", "192.168.1.11/32", "nas", "fd00::1/128"}}, nil},
		{"member to identities", RuleGrant{Src: []string{"autogroup:member"}, Dst: []string{"tag:web", "group:ops", "alice@", "autogroup:self"}}, nil},
		{"member to every node", RuleGrant{Src: []string{"autogroup:member"}, Dst: []string{"autogroup:member", "autogroup:tagged"}}, nil},
		{"star to every node", RuleGrant{Src: []string{"*"}, Dst: []string{"autogroup:tagged"}}, nil},
		{"member to prefix", RuleGrant{Src: []string{"autogroup:member"}, Dst: []string{"192.168.2.0/24"}}, []string{RuleBroadSource}},
		{"member to v6 alias", RuleGrant{Src: []string{"group:ops", "autogroup:member"}, Dst: []string{"v6lan"}}, []string{RuleBroadSource}},
		{"member to internet", RuleGrant{Src: []string{"autogroup:member"}, Dst: []string{"autogroup:internet"}}, []string{RuleBroadSource}},
		{"member to unknown alias", RuleGrant{Src: []string{"autogroup:member"}, Dst: []string{"printer"}}, []string{RuleBroadSource}},
		{"star to prefix", RuleGrant{Src: []string{"*"}, Dst: []string{"10.0.0.0/8"}}, []string{RuleBroadSource}},
		{"member inside exception", RuleGrant{Src: []string{"autogroup:member"}, Dst: []string{"10.20.3.0/24", "10.20.0.0/16"}}, nil},
		{"member to exception alias", RuleGrant{Src: []string{"autogroup:member"}, Dst: []string{"lan", "192.168.1.0/25"}}, []string{RuleBroadSource}},
		{"group to prefix", RuleGrant{Src: []string{"group:ops"}, Dst: []string{"10.0.0.0/8"}}, nil},
		{"admin to star", RuleGrant{Src: []string{"group:admin"}, Dst: []string{"*"}}, nil},
		{"ops to star", RuleGrant{Src: []string{"group:admin", "group:ops"}, Dst: []string{"*"}}, []string{RuleWildcardDestination}},
		{"member to star", RuleGrant{Src: []string{"autogroup:member"}, Dst: []string{"*"}}, []string{RuleWildcardDestination}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := CheckGrant(tc.g, hosts, r)
			var rules []string
			for _, v := range got {
				rules = append(rules, v.Rule)
				if !strings.Contains(v.String(), v.Detail) || v.Detail == "" {
					t.Fatalf("message %q", v.String())
				}
			}
			if strings.Join(rules, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("violations %v, want %v", got, tc.want)
			}
		})
	}
	// "192.168.1.0/25" lies inside the alias "lan" but the alias is only an exception as written.
	// Custom broad sources replace the default.
	if got := CheckGrant(RuleGrant{Src: []string{"autogroup:member"}, Dst: []string{"10.0.0.0/8"}}, nil, Rules{BroadSources: []string{"group:everyone"}}); len(got) != 0 {
		t.Fatalf("default broad source still applied: %v", got)
	}
	if got := CheckGrant(RuleGrant{Src: []string{"group:everyone"}, Dst: []string{"10.0.0.0/8"}}, nil, Rules{BroadSources: []string{"group:everyone"}}); len(got) != 1 {
		t.Fatalf("custom broad source not applied: %v", got)
	}
}

func TestCheckDocument(t *testing.T) {
	doc := []byte(`{
		// HuJSON comments are fine
		"hosts": {"lan": "192.168.1.0/24"},
		"tagOwners": {},
		"grants": [
			{"src": ["autogroup:member"], "dst": ["lan"], "ip": ["tcp:443"]},
			{"src": ["tag:egress"], "dst": ["10.0.0.0/8"], "ip": ["*"]},
		],
	}`)
	got, err := CheckDocument(doc, Rules{})
	if err != nil || len(got) != 1 || got[0].Rule != RuleBroadSource || got[0].Dst[0] != "lan" {
		t.Fatalf("got %v, %v", got, err)
	}
	if got, _ := CheckDocument(doc, Rules{BroadSourceDestinations: []string{"192.168.0.0/16"}}); len(got) != 0 {
		t.Fatalf("exception not applied: %v", got)
	}
	acls := []byte(`{"tagOwners": {}, "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}`)
	if got, _ := CheckDocument(acls, Rules{}); len(got) != 1 || got[0].Rule != RuleNoACLs {
		t.Fatalf("acls not reported: %v", got)
	}
	if _, err := CheckDocument([]byte("{"), Rules{}); err == nil {
		t.Fatal("broken document accepted")
	}
}

func TestValidateFragmentRules(t *testing.T) {
	frag := []byte(`{"tagOwners": {"tag:spoke-api": []}, "grants": [{"src": ["autogroup:member"], "dst": ["10.30.0.0/24"], "ip": ["tcp:443"]}]}`)
	base := FragmentRules{TagPatterns: []string{"tag:spoke-*"}, IngressSourceAllowlist: []string{"autogroup:member"}}
	if err := ValidateFragment(frag, base); err != nil {
		t.Fatalf("fragment rejected without rules: %v", err)
	}
	base.Rules = &Rules{}
	if err := ValidateFragment(frag, base); !errors.Is(err, ErrFragment) || !strings.Contains(err.Error(), "policy.rules") || !strings.Contains(err.Error(), "10.30.0.0/24") {
		t.Fatalf("fragment breaking policy.rules accepted: %v", err)
	}
}

// The example base is what new installations copy. It must pass the default rules, so that
// switching policy.rules on does not first stop the write.
func TestExampleBasePassesDefaultRules(t *testing.T) {
	doc, err := os.ReadFile("../../deploy/examples/policy-base.jsonc")
	if err != nil {
		t.Fatal(err)
	}
	got, err := CheckDocument(doc, Rules{})
	if err != nil || len(got) != 0 {
		t.Fatalf("violations %v, %v", got, err)
	}
}
