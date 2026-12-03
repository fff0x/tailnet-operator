package controller

import (
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	pol "tsunaro.io/tailnet-operator/internal/policy"
)

// The rule: policy.ingressSourceAllowlistL4, when set, holds in place of ingressSourceAllowlist for
// a TailnetIngress with at least one expose in mode l4 (also next to HTTP exposes). An ingress with
// HTTP exposes only always uses ingressSourceAllowlist; so does every ingress when the L4 list is
// not set. PolicyDenied names the field that decided.
func TestIngressSources(t *testing.T) {
	const member = "autogroup:member"
	both := tnv1.PolicySpec{IngressSourceAllowlist: []string{"group:*", member}, IngressSourceAllowlistL4: []string{"group:*"}}
	one := tnv1.PolicySpec{IngressSourceAllowlist: []string{"group:*", member}}
	l4 := []tnv1.Expose{{Name: "ssh", Port: 22}}
	explicit := []tnv1.Expose{{Name: "ssh", Port: 22, Mode: "l4"}}
	http := []tnv1.Expose{{Name: "web", Port: 443, Mode: "http"}}
	mixed := []tnv1.Expose{{Name: "web", Port: 443, Mode: "http"}, {Name: "ssh", Port: 22}}
	for name, tc := range map[string]struct {
		policy  tnv1.PolicySpec
		exposes []tnv1.Expose
		field   string // the field named in the denial; "" = granted
	}{
		"l4, L4 list set":            {both, l4, "policy.ingressSourceAllowlistL4 "},
		"explicit l4, L4 list set":   {both, explicit, "policy.ingressSourceAllowlistL4 "},
		"mixed, L4 list set":         {both, mixed, "policy.ingressSourceAllowlistL4 "},
		"http only, L4 list set":     {both, http, ""},
		"l4, L4 list not set":        {one, l4, ""},
		"mixed, L4 list not set":     {one, mixed, ""},
		"http only, L4 list not set": {one, http, ""},
	} {
		spec := tnv1.TailnetIngressSpec{AllowFrom: []string{"group:shop", member}, Exposes: tc.exposes}
		_, denied := ingressSources(&spec, &tc.policy)
		if (denied == "") != (tc.field == "") || !strings.Contains(denied, tc.field) || (denied != "" && !strings.Contains(denied, "["+member+"]")) {
			t.Errorf("%s: denied = %q, want field %q", name, denied, tc.field)
		}
	}
	// A source outside both lists is refused by the general list for an HTTP ingress.
	spec := tnv1.TailnetIngressSpec{AllowFrom: []string{"tag:bot"}, Exposes: http}
	if _, denied := ingressSources(&spec, &both); !strings.Contains(denied, "policy.ingressSourceAllowlist [") {
		t.Errorf("http ingress: denied = %q", denied)
	}
}

// The rule: a hub checks the fragments of its spokes against ingressSourceAllowlist only. The L4
// list works in the cluster that renders the ingress.
func TestFragmentRulesIgnoreL4List(t *testing.T) {
	tn := &tnv1.Tailnet{Spec: tnv1.TailnetSpec{Policy: tnv1.PolicySpec{
		IngressSourceAllowlist: []string{"group:*", "autogroup:member"}, IngressSourceAllowlistL4: []string{"group:*"}}}}
	got := fragmentRules(tn, []byte(`{}`), pol.Inputs{}, []string{"tag:*"}, nil, false).IngressSourceAllowlist
	if strings.Join(got, ",") != "group:*,autogroup:member" {
		t.Fatalf("fragment allowlist = %v", got)
	}
}

// The rule: BroadSource is True/Broad when allowFrom holds "*" or an autogroup that the allowlist
// in force admits, and False/None otherwise. It never changes another condition.
func TestBroadSourceCondition(t *testing.T) {
	for name, tc := range map[string]struct {
		allowFrom, allowlist []string
		status               metav1.ConditionStatus
		reason               string
	}{
		"autogroup admitted":     {[]string{"group:shop", "autogroup:member"}, []string{"group:*", "autogroup:member"}, metav1.ConditionTrue, "Broad"},
		"wildcard admitted":      {[]string{"*"}, []string{"*"}, metav1.ConditionTrue, "Broad"},
		"autogroup not admitted": {[]string{"autogroup:member"}, []string{"group:*"}, metav1.ConditionFalse, "None"},
		"groups and tags only":   {[]string{"group:shop", "tag:ci"}, []string{"*"}, metav1.ConditionFalse, "None"},
		"no allowlist":           {[]string{"autogroup:member"}, nil, metav1.ConditionFalse, "None"},
	} {
		in := &tnv1.TailnetIngress{ObjectMeta: metav1.ObjectMeta{Generation: 2}, Spec: tnv1.TailnetIngressSpec{AllowFrom: tc.allowFrom}}
		setCond(&in.Status.Conditions, 2, "Ready", metav1.ConditionTrue, "Ready", "")
		broadSourceCondition(in, tc.allowlist)
		if got := condReason(in.Status.Conditions, "BroadSource"); got != tc.reason {
			t.Errorf("%s: BroadSource reason = %s, want %s", name, got, tc.reason)
		}
		for _, c := range in.Status.Conditions {
			if c.Type == "BroadSource" && c.Status != tc.status {
				t.Errorf("%s: BroadSource status = %s, want %s", name, c.Status, tc.status)
			}
		}
		if len(in.Status.Conditions) != 2 || condReason(in.Status.Conditions, "Ready") != "Ready" {
			t.Errorf("%s: conditions = %+v", name, in.Status.Conditions)
		}
	}
}
