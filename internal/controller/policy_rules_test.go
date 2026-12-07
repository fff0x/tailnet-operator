package controller

import (
	"strings"
	"testing"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	"tsunaro.io/tailnet-operator/internal/policy"
)

// A TailnetGrant that breaks policy.rules is not rendered, while the others are: one console
// grant must not stop every policy write, including the removal of an expired grant.
func TestResolveGrantsRules(t *testing.T) {
	member := func(s *tnv1.TailnetGrantSpec) { s.Sources = []string{"autogroup:member"} }
	sites := []string{"10.20.0.0/16"}
	grants := []tnv1.TailnetGrant{
		grantFixture("wide", 0, func(s *tnv1.TailnetGrantSpec) { member(s); prefixes("10.20.1.0/24")(s) }),
		grantFixture("host", 0, func(s *tnv1.TailnetGrantSpec) { member(s); prefixes("10.20.1.7/32")(s) }),
		grantFixture("ops", 0, prefixes("10.20.1.0/24")),
		grantFixture("gone", -1, func(s *tnv1.TailnetGrantSpec) { member(s); prefixes("10.20.1.0/24")(s) }),
	}
	allow := []string{"autogroup:member"}
	in, verdicts, _ := resolveGrants(grantClock, grants, nil, nil, sites, allow, &policy.Rules{})
	if len(in) != 2 || in[0].Name != "host" || in[1].Name != "ops" {
		t.Fatalf("rendered %+v", in)
	}
	if v := verdicts["wide"]; v.reason != "RuleViolated" || !strings.Contains(v.message, "10.20.1.0/24") || !strings.Contains(v.message, "corp") {
		t.Fatalf("wide verdict %+v", v)
	}
	if v := verdicts["gone"]; !v.expired {
		t.Fatalf("expired grant verdict %+v", v)
	}
	if in, _, _ := resolveGrants(grantClock, grants, nil, nil, sites, allow, &policy.Rules{BroadSourceDestinations: sites}); len(in) != 3 {
		t.Fatalf("exception not applied: %+v", in)
	}
	if in, _, _ := resolveGrants(grantClock, grants, nil, nil, sites, allow, nil); len(in) != 3 {
		t.Fatalf("rules applied without policy.rules: %+v", in)
	}
}

func TestRuleViolations(t *testing.T) {
	tn := &tnv1.Tailnet{}
	rendered := []byte(`{"tagOwners": {}, "grants": [
		{"src": ["autogroup:member"], "dst": ["192.168.1.0/24"], "ip": ["*"]},
		{"src": ["group:ops"], "dst": ["*"], "ip": ["*"]},
		{"src": ["tag:egress-db"], "dst": ["*"], "ip": ["tcp:5432"]}
	]}`)
	origins := []policy.GrantOrigin{{Src: []string{"tag:egress-db"}, Dst: []string{"*"}, Origin: policy.Origin{Kind: policy.OriginEgress, Namespace: "app", Name: "db"}}}
	if msg := ruleViolations(tn, rendered, origins); msg != "" {
		t.Fatalf("checked without policy.rules: %s", msg)
	}
	tn.Spec.Policy.Rules = &tnv1.PolicyRules{WildcardDestinationSources: []string{"group:ops"}}
	msg := ruleViolations(tn, rendered, origins)
	for _, want := range []string{"2 violations", "nothing is written", "192.168.1.0/24", "from base", "from TailnetEgress app/db"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("message %q lacks %q", msg, want)
		}
	}
	tn.Spec.Policy.Rules.WildcardDestinationSources = append(tn.Spec.Policy.Rules.WildcardDestinationSources, "tag:egress-db")
	tn.Spec.Policy.Rules.BroadSourceDestinations = []string{"192.168.0.0/16"}
	if msg := ruleViolations(tn, rendered, origins); msg != "" {
		t.Fatalf("exceptions not applied: %s", msg)
	}
}
