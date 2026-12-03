package controller

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	"tsunaro.io/tailnet-operator/internal/headscale"
)

// The rule: a user node is a node without tags. NodeExpiry is False/NoExpiry when at least one of
// them has no expiry (field missing, null or the zero time), True/Set otherwise (also with no user
// node), and Unknown/CannotVerify when the node list cannot be read. The message carries counts
// only: node names and user names must not reach the status.
func TestNodeExpiryCondition(t *testing.T) {
	const (
		laptop  = "alice-laptop"
		expires = `"expiry":"2027-01-01T00:00:00Z"`
		zero    = `"expiry":"0001-01-01T00:00:00Z"`
	)
	node := func(extra string) string { return `{"id":"1","name":"` + laptop + `"` + extra + `}` }
	cases := []struct {
		name, body string
		status     int
		cond       metav1.ConditionStatus
		reason     string
		contains   string
	}{
		{"no nodes", `{"nodes":[]}`, 200, metav1.ConditionTrue, "Set", "0 user node(s)"},
		{"all with expiry", `{"nodes":[` + node(","+expires) + `,` + node(","+expires) + `]}`, 200, metav1.ConditionTrue, "Set", "2 user node(s)"},
		{"one without the field", `{"nodes":[` + node(","+expires) + `,` + node("") + `]}`, 200, metav1.ConditionFalse, "NoExpiry", "1 of 2 user nodes"},
		{"one with null", `{"nodes":[` + node(`,"expiry":null`) + `]}`, 200, metav1.ConditionFalse, "NoExpiry", "1 of 1 user nodes"},
		{"one with the zero time", `{"nodes":[` + node(","+zero) + `,` + node(","+expires) + `,` + node(","+expires) + `]}`, 200, metav1.ConditionFalse, "NoExpiry", "1 of 3 user nodes"},
		{"only tagged nodes without expiry", `{"nodes":[` + node(`,"tags":["tag:fabric"]`) + `,` + node(`,"tags":["tag:egress-x"],`+zero) + `]}`, 200, metav1.ConditionTrue, "Set", "0 user node(s)"},
		{"api error", `boom`, 500, metav1.ConditionUnknown, "CannotVerify", "could not list"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/v1/node" {
					http.NotFound(w, r)
					return
				}
				w.WriteHeader(c.status)
				_, _ = w.Write([]byte(c.body))
			}))
			defer srv.Close()
			tn := &tnv1.Tailnet{ObjectMeta: metav1.ObjectMeta{Generation: 3}}
			before := len(tn.Status.Conditions)
			nodeExpiryCondition(context.Background(), headscale.New(srv.URL, "k"), tn)
			got := meta.FindStatusCondition(tn.Status.Conditions, "NodeExpiry")
			if got == nil || got.Status != c.cond || got.Reason != c.reason || got.ObservedGeneration != 3 {
				t.Fatalf("condition = %+v", got)
			}
			if !strings.Contains(got.Message, c.contains) || strings.Contains(got.Message, laptop) {
				t.Fatalf("message %q must mention %q and never a node name", got.Message, c.contains)
			}
			// A warning only: it sets its own condition and nothing else.
			if len(tn.Status.Conditions) != before+1 {
				t.Fatalf("conditions = %+v", tn.Status.Conditions)
			}
		})
	}
}
