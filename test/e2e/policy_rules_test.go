//go:build e2e

package e2e

import (
	"context"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
)

// TestPolicyRulesStopTheWrite: with policy.rules, a base grant from autogroup:member to a prefix
// wider than one host stops the write and the live policy stays; an exception lets it through.
// Load-bearing: real Headscale accepts the violating policy, so only the operator stops it.
func TestPolicyRulesStopTheWrite(t *testing.T) {
	const (
		allowed = `{"tagOwners":{"tag:fabric":[]},"grants":[{"src":["tag:fabric"],"dst":["192.0.2.1"],"ip":["tcp:443"]}]}`
		wide    = `{"tagOwners":{"tag:fabric":[]},"grants":[{"src":["tag:fabric"],"dst":["192.0.2.1"],"ip":["tcp:443"]},{"src":["autogroup:member"],"dst":["198.51.100.0/24"],"ip":["tcp:443"]}]}`
		acls    = `{"tagOwners":{"tag:fabric":[]},"acls":[{"action":"accept","src":["*"],"dst":["192.0.2.9:443"]}]}`
	)
	for _, version := range versions {
		t.Run(version, func(t *testing.T) {
			onlyGrantVersion(t, version)
			ctx, cancel := context.WithTimeout(testContext(t), 120*time.Second)
			defer cancel()
			hs := startHeadscale(t, ctx, version, "database", false)
			name := createTailnet(t, ctx, hs)
			enablePolicy(t, ctx, name, allowed, "Apply")
			updateTailnet(t, ctx, name, func(tn *tnv1.Tailnet) { tn.Spec.Policy.Rules = &tnv1.PolicyRules{} })
			eventually(t, ctx, "allowed base applied", func() bool {
				return policyInSync(t, ctx, name) && strings.Contains(livePolicy(t, ctx, hs), "192.0.2.1")
			})

			updateBase(t, ctx, name, wide)
			waitCondition(t, ctx, name, "PolicyRendered", metav1.ConditionFalse, "RuleViolated")
			if c := meta.FindStatusCondition(getTailnet(t, ctx, name).Status.Conditions, "PolicyRendered"); !strings.Contains(c.Message, "198.51.100.0/24") || !strings.Contains(c.Message, "from base") {
				t.Fatalf("message does not name the grant and its origin: %q", c.Message)
			}
			if strings.Contains(livePolicy(t, ctx, hs), "198.51.100.0/24") {
				t.Fatal("violating policy was written")
			}
			updateTailnet(t, ctx, name, func(tn *tnv1.Tailnet) {
				tn.Spec.Policy.Rules.BroadSourceDestinations = []string{"198.51.100.0/24"}
			})
			eventually(t, ctx, "exception lets the grant through", func() bool {
				return policyInSync(t, ctx, name) && strings.Contains(livePolicy(t, ctx, hs), "198.51.100.0/24")
			})

			updateBase(t, ctx, name, acls)
			waitCondition(t, ctx, name, "PolicyRendered", metav1.ConditionFalse, "RuleViolated")
			if strings.Contains(livePolicy(t, ctx, hs), "192.0.2.9") {
				t.Fatal("policy with acls was written")
			}
			if err := hs.client().SetPolicy(ctx, wide); err != nil {
				t.Fatalf("real Headscale refuses the violating policy itself, the rule is not load-bearing: %v", err)
			}
		})
	}
}
