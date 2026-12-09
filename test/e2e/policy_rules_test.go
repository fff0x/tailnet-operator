//go:build e2e

package e2e

import (
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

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

// TestPolicyRulesGrants: a TailnetGrant that breaks policy.rules is not rendered, while the others
// are: one console grant must not stop every policy write, including the removal of an expired
// grant. An exception lets the grant through.
func TestPolicyRulesGrants(t *testing.T) {
	const base = `{"tagOwners":{"tag:fabric":[]},"grants":[{"src":["tag:fabric"],"dst":["192.0.2.1"],"ip":["tcp:443"]}]}`
	for _, version := range versions {
		t.Run(version, func(t *testing.T) {
			onlyGrantVersion(t, version)
			ctx := testContext(t)
			hs := startHeadscale(t, ctx, version, "database", false)
			name := createTailnet(t, ctx, hs)
			enablePolicy(t, ctx, name, base, "Apply")
			updateTailnet(t, ctx, name, func(tn *tnv1.Tailnet) {
				tn.Spec.Policy.Rules = &tnv1.PolicyRules{}
				tn.Spec.Policy.GrantSourceAllowlist = []string{"autogroup:member"}
			})
			eventually(t, ctx, "base applied with rules", func() bool {
				return policyInSync(t, ctx, name) && strings.Contains(livePolicy(t, ctx, hs), "192.0.2.1")
			})
			site := &tnv1.TailnetSite{ObjectMeta: metav1.ObjectMeta{Name: name + "-rules"}}
			site.Spec.TailnetRef.Name = name
			site.Spec.Owner = "e2e"
			site.Spec.Prefixes = []tnv1.GatewayPrefix{"198.51.100.0/24"}
			if err := kube.Create(ctx, site); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				cl, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				_ = client.IgnoreNotFound(kube.Delete(cl, site))
			})

			const user, leaving = "rules-user@example.com", "rules-leaving@example.com"
			prefix := func(p tnv1.GatewayPrefix) tnv1.GrantTarget {
				return tnv1.GrantTarget{Prefixes: []tnv1.GatewayPrefix{p}}
			}
			wide := createGrant(t, ctx, name+"-wide", name, "autogroup:member", prefix("198.51.100.128/25"), nil, 443)
			host := createGrant(t, ctx, name+"-host", name, "autogroup:member", prefix("198.51.100.5/32"), nil, 443)
			person := createGrant(t, ctx, name+"-person", name, user, prefix("198.51.100.0/25"), nil, 443)
			expires := time.Now().Add(20 * time.Second).Truncate(time.Second)
			expiring := createGrant(t, ctx, name+"-expiring", name, leaving, prefix("198.51.100.6/32"), &expires, 443)
			eventually(t, ctx, "violating grant left out, the others live", func() bool {
				live := livePolicy(t, ctx, hs)
				return grantIs(t, ctx, wide.Name, "RuleViolated") && grantIs(t, ctx, host.Name, "Granted") &&
					grantIs(t, ctx, person.Name, "Granted") && grantIs(t, ctx, expiring.Name, "Granted") &&
					strings.Contains(live, `"198.51.100.5/32"`) && strings.Contains(live, user) && strings.Contains(live, leaving) &&
					!strings.Contains(live, "198.51.100.128/25") && policyInSync(t, ctx, name)
			})
			if !time.Now().Before(expires) {
				t.Fatal("fixture too slow: the grant expired before it was observed as granted")
			}

			eventually(t, ctx, "expired grant removed while the violation stays", func() bool {
				return !strings.Contains(livePolicy(t, ctx, hs), leaving) && grantIs(t, ctx, expiring.Name, "Expired")
			})
			if !grantIs(t, ctx, wide.Name, "RuleViolated") {
				t.Fatal("the violating grant changed its verdict")
			}

			updateTailnet(t, ctx, name, func(tn *tnv1.Tailnet) {
				tn.Spec.Policy.Rules.BroadSourceDestinations = []string{"198.51.100.0/24"}
			})
			eventually(t, ctx, "exception lets the grant through", func() bool {
				return grantIs(t, ctx, wide.Name, "Granted") && strings.Contains(livePolicy(t, ctx, hs), "198.51.100.128/25") && policyInSync(t, ctx, name)
			})
		})
	}
}

// TestPolicyRulesSpokeFragment: a pulled fragment that breaks the hub's policy.rules is refused like
// an invalid one; the last approved fragment stays. Without the rules the same fragment is merged.
func TestPolicyRulesSpokeFragment(t *testing.T) {
	ctx := testContext(t)
	hs := startHeadscale(t, ctx, "v0.29.7", "database", false)
	name := createTailnet(t, ctx, hs)
	enablePolicy(t, ctx, name, `{"groups":{"group:ops":["ops@"]},"tagOwners":{"tag:fabric":["group:ops"]},"grants":[{"src":["tag:fabric"],"dst":["192.0.2.1"],"ip":["tcp:443"]}]}`, "Apply")
	updateTailnet(t, ctx, name, func(tn *tnv1.Tailnet) {
		tn.Spec.Policy.TagOwners = []string{"group:ops"}
		tn.Spec.Policy.IngressSourceAllowlist = []string{"autogroup:member"}
	})
	eventually(t, ctx, "base applied", func() bool {
		return policyInSync(t, ctx, name) && strings.Contains(livePolicy(t, ctx, hs), "192.0.2.1")
	})

	fragment := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: name + "-prod-2-fragment", Namespace: namespace},
		Data: map[string]string{"policy": spokeFragmentDoc}}
	if err := kube.Create(ctx, fragment); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = kube.Delete(context.Background(), fragment) })
	kubeconfig, _ := spokeReaderKubeconfig(t, ctx, name, fragment.Name)
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name + "-prod-2-kubeconfig", Namespace: namespace},
		Data: map[string][]byte{"kubeconfig": []byte(kubeconfig)}}
	if err := kube.Create(ctx, secret); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = kube.Delete(context.Background(), secret)
		for _, kind := range []string{"approved", "pending"} {
			_ = kube.Delete(context.Background(), &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "prod-2-policy-fragment-" + kind, Namespace: namespace}})
		}
	})
	updateTailnet(t, ctx, name, func(tn *tnv1.Tailnet) {
		// The allowlist admits the wide destination, so that only the rules can refuse it.
		tn.Spec.Policy.Spokes = []tnv1.SpokeRef{{Name: "prod-2", KubeconfigSecretRef: tnv1.SpokeKubeconfigRef{Name: secret.Name}, ConfigMap: fragment.Name,
			RouteAllowlist: []tnv1.GatewayPrefix{"198.51.100.0/24"}}}
	})
	eventually(t, ctx, "spoke fragment merged", func() bool { return strings.Contains(livePolicy(t, ctx, hs), "tag:egress-prod-2-db") })
	updateTailnet(t, ctx, name, func(tn *tnv1.Tailnet) { tn.Spec.Policy.Rules = &tnv1.PolicyRules{} })
	waitCondition(t, ctx, name, "SpokesReady", metav1.ConditionTrue, "AllMerged")

	wide := strings.Replace(spokeFragmentDoc, `"grants":[`, `"grants":[{"src":["autogroup:member"],"dst":["198.51.100.0/24"],"ip":["tcp:443"]},`, 1)
	if err := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		var cm corev1.ConfigMap
		if err := kube.Get(ctx, types.NamespacedName{Namespace: namespace, Name: fragment.Name}, &cm); err != nil {
			return err
		}
		cm.Data = map[string]string{"policy": wide}
		return kube.Update(ctx, &cm)
	}); err != nil {
		t.Fatal(err)
	}
	// A spec change wakes the hub without waiting for the periodic requeue.
	updateTailnet(t, ctx, name, func(tn *tnv1.Tailnet) { tn.Spec.AuthKeyLifetime.Duration += time.Hour })
	eventually(t, ctx, "fragment refused for policy.rules", func() bool {
		st := spokeStatus(getTailnet(t, ctx, name), "prod-2")
		if st == nil {
			return false
		}
		c := meta.FindStatusCondition(st.Conditions, "SpokeFragmentValid")
		return c != nil && c.Status == metav1.ConditionFalse && c.Reason == "FragmentInvalid" && strings.Contains(c.Message, "policy.rules")
	})
	if live := livePolicy(t, ctx, hs); strings.Contains(live, "198.51.100.0/24") || !strings.Contains(live, "tag:egress-prod-2-db") {
		t.Fatal("the refused fragment reached Headscale or the approved one was dropped")
	}

	updateTailnet(t, ctx, name, func(tn *tnv1.Tailnet) { tn.Spec.Policy.Rules = nil })
	eventually(t, ctx, "the same fragment merged without the rules", func() bool {
		return strings.Contains(livePolicy(t, ctx, hs), "198.51.100.0/24")
	})
}
