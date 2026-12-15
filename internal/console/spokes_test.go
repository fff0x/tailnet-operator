package console

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	"tsunaro.io/tailnet-operator/internal/broker"
)

// spokeOperator answers the console API paths of this feature and records every change the
// console asks for, with its body.
type spokeOperator struct {
	srv   *httptest.Server
	mu    sync.Mutex
	posts []string
	frag  fragmentState
	gws   []gatewayRow
	code  int // what a change answers; 0 means 204
}

func newSpokeOperator(t *testing.T) *spokeOperator {
	t.Helper()
	o := &spokeOperator{
		frag: fragmentState{Spoke: "alpha", Approval: "Manual", FetchedHash: "sha256:1", ApprovedHash: "sha256:0", PendingHash: "sha256:1",
			Diff: fragmentDiff{TagsAdded: []string{`"tag:egress-alpha-db"`}, RoutesAdded: []string{`"10.9.0.5/32"`},
				RoutersAdded: []string{"4711"}, GrantsRemoved: []string{`{"dst":["10.9.0.6/32"]}`}}},
		gws: []gatewayRow{
			{Name: "hub-gw", Hostname: "gw-hub", Ready: apiCondition{Status: "True", Reason: "FreshRuntimeReady"},
				Workload: apiCondition{Status: "False", Reason: "PodTemplateStale", Message: "Routes not yet advertised: 10.9.0.0/24."},
				PodUID:   "pod-1", Restartable: true},
			{Cluster: "alpha", Name: "edge-gw", Ready: apiCondition{Status: "True", Reason: "FreshRuntimeReady"},
				Workload: apiCondition{Status: "True", Reason: "PodCurrent"}},
		},
	}
	o.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o.mu.Lock()
		defer o.mu.Unlock()
		if r.Method == http.MethodPost || r.Method == http.MethodDelete {
			body, _ := io.ReadAll(r.Body)
			change := r.URL.Path + " " + string(body)
			if r.Method == http.MethodDelete {
				change = "DELETE " + r.URL.Path
			}
			o.posts = append(o.posts, change)
			w.WriteHeader(or2(o.code, http.StatusNoContent))
			return
		}
		switch r.URL.Path {
		case "/v1/tailnets/lab/gateways":
			_ = json.NewEncoder(w).Encode(map[string]any{"gateways": o.gws})
		case "/v1/tailnets/lab/spokes/alpha/fragment":
			_ = json.NewEncoder(w).Encode(o.frag)
		case "/v1/tailnets/lab/users":
			_, _ = w.Write([]byte(`{"users":[]}`))
		case "/v1/tailnets/lab/nodes":
			_, _ = w.Write([]byte(`{"nodes":[]}`))
		case "/v1/tailnets/lab/policy":
			_, _ = w.Write([]byte(`{"policy":"{}"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(o.srv.Close)
	return o
}

func or2(v, fallback int) int {
	if v == 0 {
		return fallback
	}
	return v
}

func (o *spokeOperator) changes() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.posts...)
}

// newSpokeConsole runs the console with access management against that operator.
func newSpokeConsole(t *testing.T, manage bool) (*testConsole, *spokeOperator) {
	t.Helper()
	o := newSpokeOperator(t)
	objs := append(sampleObjects(), &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: testNS, Name: testAnchorCM}})
	mutate := func(cfg *Config) {}
	if manage {
		dir := t.TempDir()
		mutate = func(cfg *Config) { cfg.AuditDir, cfg.AuditAnchor, cfg.Namespace = dir, testAnchorCM, testNS }
	}
	c := newTestConsole(t, mutate, objs...)
	c.dir = newDirectory(o.srv.URL, tokenFile(t, "tok"))
	c.now = func() time.Time { return grantNow }
	if c.audit != nil {
		c.audit.now = c.now
	}
	return c, o
}

func (c *testConsole) page(t *testing.T, target string, cookies []*http.Cookie) string {
	t.Helper()
	resp := c.do(t, http.MethodGet, target, cookies)
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: status %d\n%s", target, resp.StatusCode, body)
	}
	return string(body)
}

// The overview names the stale gateway and the waiting fragment for everybody, and offers the
// two changes only to an admin with access management.
func TestOverviewGatewaysAndSpokes(t *testing.T) {
	c, _ := newSpokeConsole(t, true)
	user := []*http.Cookie{cookie(c.signIn(t, flow{returnTo: "/"}, map[string]any{"groups": []string{"users"}}), sessionCookie)}
	for _, tc := range []struct{ what, html string }{
		{"user", c.page(t, "/", user)},
		{"admin", c.page(t, "/", c.admin(t))},
	} {
		for _, want := range []string{"Needs attention", "hub-gw", "Routes not yet advertised: 10.9.0.0/24.",
			"edge-gw", "spoke alpha", "+2 / −1"} {
			if !strings.Contains(tc.html, want) {
				t.Errorf("%s page lacks %q", tc.what, want)
			}
		}
		links := strings.Contains(tc.html, `href="/gateways/lab/hub-gw"`) && strings.Contains(tc.html, `href="/spokes/lab/alpha"`)
		if links != (tc.what == "admin") {
			t.Errorf("%s page links to the changes: %v", tc.what, links)
		}
	}
	// A current gateway is listed and leads to its page, but nothing offers to restart it.
	html := c.page(t, "/", c.admin(t))
	if !strings.Contains(html, `href="/gateways/lab/edge-gw?cluster=alpha"><code>edge-gw</code>`) {
		t.Error("the Gateways panel does not lead to the current gateway's page")
	}
	if strings.Contains(html, `href="/gateways/lab/edge-gw?cluster=alpha">Restart`) {
		t.Error("a current gateway may be restarted")
	}

	// Without access management the pages do not exist at all.
	plain, _ := newSpokeConsole(t, false)
	admin := plain.admin(t)
	for _, target := range []string{"/spokes/lab/alpha", "/gateways/lab/hub-gw"} {
		if resp := plain.do(t, http.MethodGet, target, admin); resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s without access management: status %d", target, resp.StatusCode)
		}
	}
	if html := plain.page(t, "/", admin); !strings.Contains(html, "hub-gw") || strings.Contains(html, `href="/gateways/`) {
		t.Error("the read-only overview shows no gateways, or offers a restart")
	}
}

// The spoke page shows the diff, and a release writes the audit entry before it asks the operator.
func TestSpokeApprove(t *testing.T) {
	c, o := newSpokeConsole(t, true)
	admin := c.admin(t)
	html := c.page(t, "/spokes/lab/alpha", admin)
	for _, want := range []string{"tag:egress-alpha-db", "10.9.0.5/32", "10.9.0.6/32", "Removals are already in effect",
		"adds 3 and removes 1", "Router nodes", "4711", "sha256:1"} {
		if !strings.Contains(html, want) {
			t.Errorf("spoke page lacks %q", want)
		}
	}
	// A page left open releases nothing: the hash must be the one that waits.
	c.expect(t, "stale hash", c.post(t, "/spokes/lab/alpha/approve", admin, url.Values{"hash": {"sha256:0"}}), http.StatusConflict)
	if n := len(o.changes()); n != 0 {
		t.Fatalf("a refused release asked the operator: %v", o.changes())
	}
	approved := c.post(t, "/spokes/lab/alpha/approve", admin, url.Values{"hash": {"sha256:1"}})
	c.expect(t, "approve", approved, http.StatusSeeOther)
	if loc := approved.Header.Get("Location"); loc != "/" {
		t.Errorf("approve did not return to the overview: %q", loc)
	}
	if got := o.changes(); len(got) != 1 || got[0] != `/v1/tailnets/lab/spokes/alpha/approve {"hash":"sha256:1"}` {
		t.Fatalf("operator saw %v", got)
	}
	e := c.lastEntry(t, "spoke.approve")
	if e.Tailnet != "lab" || e.Details["spoke"] != "alpha" || e.Details["hash"] != "sha256:1" || e.Details["from"] != "sha256:0" ||
		e.Details["added"] != float64(3) || e.Details["removed"] != float64(1) || e.Actor == nil {
		t.Fatalf("audit entry %+v", e)
	}
	if diff, _ := json.Marshal(e.Details["diff"]); !strings.Contains(string(diff), "tag:egress-alpha-db") || !strings.Contains(string(diff), `"routersAdded":["4711"]`) {
		t.Errorf("audit entry keeps no diff: %s", diff)
	}
	// The operator refusing the release is a conflict, and the attempt stays in the log.
	o.code = http.StatusConflict
	c.expect(t, "operator refuses", c.post(t, "/spokes/lab/alpha/approve", admin, url.Values{"hash": {"sha256:1"}}), http.StatusConflict)
	if f := c.lastEntry(t, actionFailed); f.Details["action"] != "spoke.approve" || f.Details["status"] != float64(409) {
		t.Fatalf("failure entry %+v", f)
	}
	if html := c.page(t, "/spokes/lab/alpha", admin); !strings.Contains(html, actionFailed) {
		t.Error("the spoke's history hides the failed release")
	}

	// The audit log groups the fragment's lifecycle: the release and its later failure both lead
	// to the history of the spoke.
	audit, _ := io.ReadAll(c.do(t, http.MethodGet, "/audit", admin).Body)
	if n := strings.Count(string(audit), `data-href="/audit?spoke=lab%2Falpha"`); n < 2 {
		t.Errorf("audit log leads %d rows to the spoke's history, want the release and its failure", n)
	}

	// Without the anchor the console refuses before it asks.
	if err := c.writer.Delete(context.Background(), &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: testNS, Name: testAnchorCM}}); err != nil {
		t.Fatal(err)
	}
	o.code = 0
	before := len(o.changes())
	c.expect(t, "no audit", c.post(t, "/spokes/lab/alpha/approve", admin, url.Values{"hash": {"sha256:1"}}), http.StatusServiceUnavailable)
	if len(o.changes()) != before {
		t.Fatalf("released without the audit log: %v", o.changes())
	}
	if resp := c.do(t, http.MethodGet, "/spokes/lab/zeta", admin); resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown spoke: status %d", resp.StatusCode)
	}
}

// accessKey and nextKey are keys a spoke publishes for the hub's broker.
var accessKey, nextKey = broker.PublicKey(bytes.Repeat([]byte{7}, 32)), broker.PublicKey(bytes.Repeat([]byte{8}, 32))

// setAccess gives spoke alpha of Tailnet lab the published key and the hub's record, as the
// operator would.
func (c *testConsole) setAccess(t *testing.T, published string, k broker.KeyState) {
	t.Helper()
	var tn tnv1.Tailnet
	if err := c.writer.Get(context.Background(), client.ObjectKey{Name: "lab"}, &tn); err != nil {
		t.Fatal(err)
	}
	tn.Annotations = map[string]string{broker.Annotation: broker.State{"alpha": k}.Encode()}
	for i := range tn.Status.Spokes {
		if tn.Status.Spokes[i].Name == "alpha" {
			tn.Status.Spokes[i].HubKey = published
		}
	}
	if err := c.writer.Update(context.Background(), &tn); err != nil {
		t.Fatal(err)
	}
}

// A spoke's key waits under "Needs attention"; an admin approves exactly the key the page showed
// and withdraws the approval, and both are in the log.
func TestSpokeAccess(t *testing.T) {
	c, o := newSpokeConsole(t, true)
	admin := c.admin(t)
	user := c.as(t, "carol", false)
	fingerprint := broker.KeyID(accessKey)
	// The pages escape "+" in a key and its fingerprint; a browser shows and sends it as it is.
	shown := func(s string) string { return strings.ReplaceAll(s, "+", "&#43;") }

	// A spoke without spec.hub publishes no key: nothing is offered.
	if html := c.page(t, "/spokes/lab/alpha", admin); strings.Contains(html, "Access to the control server") {
		t.Error("a spoke without a key has an access section")
	}
	c.expect(t, "nothing waits", c.post(t, "/spokes/lab/alpha/access/approve", admin, url.Values{"key": {accessKey}}), http.StatusConflict)
	c.expect(t, "nothing approved", c.post(t, "/spokes/lab/alpha/access/withdraw", admin, nil), http.StatusConflict)

	at := time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC)
	c.setAccess(t, accessKey, broker.KeyState{Requested: accessKey, RequestedAt: &at})
	for who, cookies := range map[string][]*http.Cookie{"user": user, "admin": admin} {
		html := c.page(t, "/", cookies)
		if !strings.Contains(html, "Spoke access") || !strings.Contains(html, shown(fingerprint)) {
			t.Errorf("%s overview does not name the waiting key", who)
		}
	}
	html := c.page(t, "/spokes/lab/alpha", admin)
	for _, want := range []string{"Access to the control server", shown(fingerprint), "2027-01-15 08:00 UTC", "Approve this key", `value="` + shown(accessKey) + `"`} {
		if !strings.Contains(html, want) {
			t.Errorf("spoke page lacks %q", want)
		}
	}
	if strings.Contains(html, "Withdraw the approval") {
		t.Error("the page offers to withdraw an approval nobody gave")
	}
	c.expect(t, "user", c.post(t, "/spokes/lab/alpha/access/approve", user, url.Values{"key": {accessKey}}), http.StatusForbidden)
	c.expect(t, "another key", c.post(t, "/spokes/lab/alpha/access/approve", admin, url.Values{"key": {nextKey}}), http.StatusConflict)
	if n := len(o.changes()); n != 0 {
		t.Fatalf("a refused approval asked the operator: %v", o.changes())
	}
	c.expect(t, "approve", c.post(t, "/spokes/lab/alpha/access/approve", admin, url.Values{"key": {accessKey}}), http.StatusSeeOther)
	if got := o.changes(); len(got) != 1 || got[0] != `/v1/tailnets/lab/spokes/alpha/key {"key":"`+accessKey+`","step":"final"}` {
		t.Fatalf("operator saw %v", got)
	}
	if e := c.lastEntry(t, actionAccessApprove); e.Tailnet != "lab" || e.Details["spoke"] != "alpha" || e.Details["key"] != fingerprint ||
		e.Details["step"] != "final" || e.Actor == nil {
		t.Fatalf("audit entry %+v", e)
	}

	// Approved: nothing waits, the approval can be withdrawn.
	c.setAccess(t, accessKey, broker.KeyState{Approved: accessKey})
	if html := c.page(t, "/", admin); strings.Contains(html, "Spoke access") {
		t.Error("an approved key still needs attention")
	}
	html = c.page(t, "/spokes/lab/alpha", admin)
	if strings.Contains(html, "Approve this key") || !strings.Contains(html, "Withdraw the approval") || strings.Contains(html, "not in use") {
		t.Error("the page of an approved spoke offers an approval, no withdrawal, or calls the key unused")
	}
	// The spoke made a new key: the approved one is out of use, and the new one waits only once
	// the spoke has asked with it.
	c.setAccess(t, nextKey, broker.KeyState{Approved: accessKey})
	if html := c.page(t, "/spokes/lab/alpha", admin); !strings.Contains(html, "not in use") || strings.Contains(html, "Approve this key") {
		t.Error("a key the spoke has not asked with is offered, or the old one looks in use")
	}
	c.setAccess(t, nextKey, broker.KeyState{Approved: accessKey, Requested: nextKey, RequestedAt: &at})
	if html := c.page(t, "/spokes/lab/alpha", admin); !strings.Contains(html, `value="`+shown(nextKey)+`"`) {
		t.Error("the new key does not wait")
	}
	c.expect(t, "withdraw", c.post(t, "/spokes/lab/alpha/access/withdraw", admin, nil), http.StatusSeeOther)
	if got := o.changes(); len(got) != 2 || got[1] != "DELETE /v1/tailnets/lab/spokes/alpha/key" {
		t.Fatalf("operator saw %v", got)
	}
	if e := c.lastEntry(t, actionAccessWithdraw); e.Details["spoke"] != "alpha" || e.Details["key"] != fingerprint || e.Actor == nil {
		t.Fatalf("audit entry %+v", e)
	}
	if html := c.page(t, "/spokes/lab/alpha", admin); !strings.Contains(html, actionAccessWithdraw) || !strings.Contains(html, actionAccessApprove) {
		t.Error("the spoke's history lacks the approval or the withdrawal")
	}
	// The operator refusing is a conflict, and the attempt stays in the log.
	o.code = http.StatusConflict
	c.expect(t, "operator refuses", c.post(t, "/spokes/lab/alpha/access/approve", admin, url.Values{"key": {nextKey}}), http.StatusConflict)
	if f := c.lastEntry(t, actionFailed); f.Details["action"] != actionAccessApprove || f.Details["spoke"] != "alpha" {
		t.Fatalf("failure entry %+v", f)
	}
}

// With four-eyes approval a key needs two different admins: the first is recorded, the second
// makes the approval take effect.
func TestSpokeAccessFourEyes(t *testing.T) {
	c, o := newSpokeConsole(t, true)
	c.fourEyes = true
	ada, bea := c.as(t, "ada", true), c.as(t, "bea", true)
	form := url.Values{"key": {accessKey}}
	approve := func(who []*http.Cookie, status int, step string) {
		t.Helper()
		before := len(o.changes())
		c.expect(t, "approve", c.post(t, "/spokes/lab/alpha/access/approve", who, form), status)
		got := o.changes()[before:]
		switch {
		case step == "" && len(got) != 0:
			t.Fatalf("a refused approval asked the operator: %v", got)
		case step != "" && (len(got) != 1 || got[0] != `/v1/tailnets/lab/spokes/alpha/key {"key":"`+accessKey+`","step":"`+step+`"}`):
			t.Fatalf("operator saw %v, want step %s", got, step)
		}
	}
	waiting, first := broker.KeyState{Requested: accessKey}, broker.KeyState{Requested: accessKey, First: accessKey}

	c.setAccess(t, accessKey, waiting)
	if html := c.page(t, "/spokes/lab/alpha", ada); !strings.Contains(html, "Yours is the first") {
		t.Error("the page does not say that two admins must approve")
	}
	approve(ada, http.StatusSeeOther, "first")
	if e := c.lastEntry(t, actionAccessApprove); e.Details["step"] != "first" {
		t.Fatalf("audit entry %+v", e)
	}
	c.setAccess(t, accessKey, first)
	if html := c.page(t, "/", ada); !strings.Contains(html, "one admin has approved") {
		t.Error("the overview does not say that one admin has approved")
	}
	approve(ada, http.StatusConflict, "")
	approve(bea, http.StatusSeeOther, "final")

	// A withdrawal ends the first approval: the next one is a first again, also from the other admin.
	c.setAccess(t, accessKey, first)
	c.expect(t, "withdraw", c.post(t, "/spokes/lab/alpha/access/withdraw", bea, nil), http.StatusSeeOther)
	c.setAccess(t, accessKey, waiting)
	approve(bea, http.StatusSeeOther, "first")
	c.setAccess(t, accessKey, first)
	approve(bea, http.StatusConflict, "")

	// A first approval is for one key. For the next key the same admin may be first again.
	form = url.Values{"key": {nextKey}}
	c.setAccess(t, nextKey, broker.KeyState{Requested: nextKey})
	before := len(o.changes())
	c.expect(t, "next key", c.post(t, "/spokes/lab/alpha/access/approve", bea, form), http.StatusSeeOther)
	if got := o.changes()[before:]; len(got) != 1 || !strings.HasSuffix(got[0], `"step":"first"}`) {
		t.Fatalf("operator saw %v", got)
	}
	// A record of a first approval that the log does not hold (written with kubectl) counts for
	// nothing: this admin is the first.
	c.setAccess(t, accessKey, first)
	form = url.Values{"key": {accessKey}}
	approve(ada, http.StatusSeeOther, "first")

	// A first approval the operator refused is none.
	c.setAccess(t, accessKey, first)
	c.expect(t, "withdraw", c.post(t, "/spokes/lab/alpha/access/withdraw", ada, nil), http.StatusSeeOther)
	c.setAccess(t, accessKey, waiting)
	c.expect(t, "nothing to withdraw", c.post(t, "/spokes/lab/alpha/access/withdraw", ada, nil), http.StatusConflict)
	o.code = http.StatusBadGateway
	c.expect(t, "operator fails", c.post(t, "/spokes/lab/alpha/access/approve", ada, form), http.StatusBadGateway)
	o.code = 0
	c.setAccess(t, accessKey, first) // as if the record said otherwise
	approve(bea, http.StatusSeeOther, "first")

	// The hub's record decides whether a first approval stands. Without one in the record, the
	// one in the log counts for nothing.
	c.setAccess(t, accessKey, waiting)
	approve(ada, http.StatusSeeOther, "first")
}

// A restart asks once more, deletes exactly the Pod the page showed, and is in the log.
func TestGatewayRestart(t *testing.T) {
	c, o := newSpokeConsole(t, true)
	admin := c.admin(t)
	html := c.page(t, "/gateways/lab/hub-gw", admin)
	for _, want := range []string{"Routes not yet advertised", "carries no traffic", `value="pod-1"`} {
		if !strings.Contains(html, want) {
			t.Errorf("gateway page lacks %q", want)
		}
	}
	c.expect(t, "wrong pod", c.post(t, "/gateways/lab/hub-gw/restart", admin, url.Values{"podUID": {"pod-0"}}), http.StatusConflict)
	// A current gateway has its page too, without the form; a restart of it is refused.
	if current := c.page(t, "/gateways/lab/edge-gw?cluster=alpha", admin); !strings.Contains(current, "nothing to restart") ||
		strings.Contains(current, "Restart the Pod") {
		t.Error("the page of a current gateway offers a restart, or does not say why not")
	}
	c.expect(t, "current gateway", c.post(t, "/gateways/lab/edge-gw/restart?cluster=alpha", admin, url.Values{"podUID": {""}}), http.StatusConflict)
	c.expect(t, "unknown gateway", c.do(t, http.MethodGet, "/gateways/lab/nowhere", admin), http.StatusNotFound)
	if n := len(o.changes()); n != 0 {
		t.Fatalf("a refused restart asked the operator: %v", o.changes())
	}
	restarted := c.post(t, "/gateways/lab/hub-gw/restart", admin, url.Values{"podUID": {"pod-1"}})
	c.expect(t, "restart", restarted, http.StatusSeeOther)
	if loc := restarted.Header.Get("Location"); loc != "/" {
		t.Errorf("restart did not return to the overview: %q", loc)
	}
	if got := o.changes(); len(got) != 1 || got[0] != `/v1/tailnets/lab/gateways/hub-gw/restart {"cluster":"","podUID":"pod-1"}` {
		t.Fatalf("operator saw %v", got)
	}
	e := c.lastEntry(t, "gateway.restart")
	if e.Tailnet != "lab" || e.Details["gateway"] != "hub-gw" || e.Details["podUID"] != "pod-1" || e.Actor == nil {
		t.Fatalf("audit entry %+v", e)
	}

	// A gateway of a spoke carries its cluster through both the page and the change. It has the
	// hub gateway's name here: a gateway is one of a cluster. The change above made the console
	// forget what it had read, so the next page sees the operator's new answer at once.
	o.mu.Lock()
	o.gws[1].Name = "hub-gw"
	o.gws[1].Workload = apiCondition{Status: "False", Reason: "PodTemplateStale", Message: "Routes not yet advertised: 172.16.12.0/24."}
	o.gws[1].PodUID, o.gws[1].Restartable = "pod-2", true
	o.mu.Unlock()
	c.expect(t, "spoke restart", c.post(t, "/gateways/lab/hub-gw/restart?cluster=alpha", admin, url.Values{"podUID": {"pod-2"}}), http.StatusSeeOther)
	if got := o.changes(); len(got) != 2 || got[1] != `/v1/tailnets/lab/gateways/hub-gw/restart {"cluster":"alpha","podUID":"pod-2"}` {
		t.Fatalf("operator saw %v", got)
	}
	// A refused restart is in the log twice, as the attempt and as its failure. The failure keeps
	// the gateway and its cluster, so it stays with that gateway.
	o.code = http.StatusConflict
	c.expect(t, "operator refuses", c.post(t, "/gateways/lab/hub-gw/restart?cluster=alpha", admin, url.Values{"podUID": {"pod-2"}}), http.StatusConflict)
	if f := c.lastEntry(t, actionFailed); f.Details["gateway"] != "hub-gw" || f.Details["cluster"] != "alpha" {
		t.Fatalf("failure entry %+v", f)
	}

	// The audit log keeps the two gateways apart: in its rows, in its links and on their pages.
	audit := c.page(t, "/audit", admin)
	for want, n := range map[string]int{`data-href="/audit?gateway=lab%2Fhub-gw"`: 1, `data-href="/audit?gateway=lab%2Fhub-gw%40alpha"`: 3,
		`href="/audit?gateway=lab%2Fhub-gw"><code>hub-gw</code>`: 1, `href="/audit?gateway=lab%2Fhub-gw%40alpha"><code>hub-gw@alpha</code>`: 3} {
		if got := strings.Count(audit, want); got != n {
			t.Errorf("audit log has %d of %s, want %d", got, want, n)
		}
	}
	hub, spoke := c.page(t, "/gateways/lab/hub-gw", admin), c.page(t, "/gateways/lab/hub-gw?cluster=alpha", admin)
	if !strings.Contains(hub, "podUID: pod-1") || strings.Contains(hub, "podUID: pod-2") {
		t.Error("the hub gateway's history is not its own")
	}
	if !strings.Contains(spoke, "podUID: pod-2") || strings.Contains(spoke, "podUID: pod-1") || !strings.Contains(spoke, actionFailed) {
		t.Error("the spoke gateway's history is not its own, or hides the refused restart")
	}
	if !strings.Contains(spoke, `href="/audit?gateway=lab%2Fhub-gw%40alpha"`) {
		t.Error("the gateway page does not lead to its entries in the audit log")
	}
}

// The audit page narrows to what the highlighting groups: one grant, one spoke or one gateway. A
// failure written before v0.29.1 names nothing and joins the attempt it follows.
func TestAuditFilter(t *testing.T) {
	c, _ := newSpokeConsole(t, true)
	admin := c.admin(t)
	entries := []auditEntry{
		{Action: "grant.create", Grant: "console-a", Tailnet: "lab"},
		{Action: "spoke.approve", Tailnet: "lab", Details: map[string]any{"spoke": "alpha", "hash": "sha256:1"}},
		{Action: actionFailed, Tailnet: "lab", Details: map[string]any{"action": "spoke.approve", "status": 409}},
		{Action: actionSpokeObserved, Tailnet: "lab", Details: map[string]any{"spoke": "beta", "change": "seen"}},
		{Action: "gateway.restart", Tailnet: "lab", Details: map[string]any{"gateway": "gw", "cluster": hubCluster}},
		{Action: "gateway.restart", Tailnet: "lab", Details: map[string]any{"gateway": "gw", "cluster": "alpha"}},
	}
	for range auditPage + 1 { // more than one page about one spoke
		entries = append(entries, auditEntry{Action: actionSpokeObserved, Tailnet: "lab", Details: map[string]any{"spoke": "gamma", "change": "fetched"}})
	}
	for _, e := range entries {
		if err := c.audit.append(context.Background(), e); err != nil {
			t.Fatal(err)
		}
	}
	seqs := func(body string) string {
		var out []string
		for _, m := range regexp.MustCompile(`<td>(\d+)</td><td>[^<]*UTC</td>`).FindAllStringSubmatch(body, -1) {
			out = append(out, m[1])
		}
		return strings.Join(out, ",")
	}
	for target, want := range map[string]string{
		auditLink("grant", "console-a"):                        "1",
		auditLink("spoke", spokeKey("lab", "alpha")):           "3,2",
		auditLink("spoke", spokeKey("lab", "beta")):            "4",
		auditLink("gateway", gatewayKey("lab", "", "gw")):      "5",
		auditLink("gateway", gatewayKey("lab", "alpha", "gw")): "6",
	} {
		page := c.page(t, target, admin)
		if got := seqs(page); got != want {
			t.Errorf("%s shows entries %s, want %s", target, got, want)
		}
		// The chain is checked over the whole log, and the way back is on the page.
		if !strings.Contains(page, fmt.Sprintf("%d entries", len(entries))) || !strings.Contains(page, `<a href="/audit">Show all</a>`) {
			t.Errorf("%s hides the chain state or the way back", target)
		}
	}
	// Only the whole log leads from a row to a history: a narrowed page is that history, so its
	// rows lead nowhere and name the grant, spoke or gateway as text. No row is marked with
	// others any more.
	gone := []string{` data-grant="`, ` data-spoke="`, ` data-gateway="`, "Point at a row"}
	for _, target := range []string{auditLink("grant", "console-a"), auditLink("spoke", spokeKey("lab", "alpha")), auditLink("gateway", gatewayKey("lab", "", "gw"))} {
		contains(t, target, c.page(t, target, admin), []string{`<span class="target__name"><code>`}, append(gone, ` data-href="`, "row-link"))
	}
	// The newest page of the whole log holds the entries about the spoke gamma. The row and the
	// name in it lead to the same history; the search keeps the rows active.
	const history = `data-href="/audit?spoke=lab%2Fgamma"`
	contains(t, "/audit", c.page(t, "/audit", admin), []string{history,
		`<a class="target__name row-link" href="/audit?spoke=lab%2Fgamma"><code>gamma</code></a>`}, gone)
	contains(t, "searched audit log", c.page(t, "/audit?q=gamma", admin), []string{history}, nil)
	// A failure that names nothing has no history to lead to.
	if failed := c.page(t, "/audit?q=spoke.approve+409", admin); strings.Contains(failed, "data-href") || !strings.Contains(failed, "status: 409") {
		t.Error("a row without a grant, spoke or gateway leads somewhere")
	}
	// The next page keeps the filter.
	first := c.page(t, auditLink("spoke", spokeKey("lab", "gamma")), admin)
	older := regexp.MustCompile(`href="(/audit\?before=[^"]+)"`).FindStringSubmatch(first)
	if n := strings.Count(seqs(first), ",") + 1; n != auditPage || older == nil {
		t.Fatalf("first page has %d entries, older link %v", n, older)
	}
	if got := seqs(c.page(t, strings.ReplaceAll(older[1], "&amp;", "&"), admin)); got != "7" {
		t.Errorf("the next page shows entries %s, want the one left about the spoke", got)
	}
}

// lastEntry is the newest audit entry of that action.
func (c *testConsole) lastEntry(t *testing.T, action string) auditEntry {
	t.Helper()
	st := c.audit.state(context.Background())
	for i := len(st.Entries) - 1; i >= 0; i-- {
		if st.Entries[i].Action == action {
			return st.Entries[i]
		}
	}
	t.Fatalf("no %s entry in %+v", action, st.Entries)
	return auditEntry{}
}

func (c *testConsole) spokeEntries(t *testing.T) []auditEntry {
	t.Helper()
	var out []auditEntry
	for _, e := range c.audit.state(context.Background()).Entries {
		if e.Action == actionSpokeObserved {
			out = append(out, e)
		}
	}
	return out
}

// The observation records every state of a spoke fragment once, however it came about: a release
// made with kubectl shows up as approved, without a console entry before it.
func TestObserveSpokes(t *testing.T) {
	c, _ := newSpokeConsole(t, true)
	ctx := context.Background()
	changes := func(t *testing.T) []string {
		t.Helper()
		var out []string
		for _, e := range c.spokeEntries(t) {
			out = append(out, e.Details["spoke"].(string)+"/"+e.Details["change"].(string))
		}
		return out
	}
	setSpokes := func(spokes ...tnv1.SpokeStatus) {
		var tn tnv1.Tailnet
		if err := c.writer.Get(ctx, client.ObjectKey{Name: "lab"}, &tn); err != nil {
			t.Fatal(err)
		}
		tn.Status.Spokes = spokes
		// The fake client keeps no status subresource for Tailnets, so the whole object is written.
		if err := c.writer.Update(ctx, &tn); err != nil {
			t.Fatal(err)
		}
	}
	c.runRound(t)
	if got := changes(t); !slices.Equal(got, []string{"alpha/seen", "zeta/seen"}) {
		t.Fatalf("starting state %v", got)
	}
	c.runRound(t)
	if got := changes(t); len(got) != 2 {
		t.Fatalf("the same state was recorded again: %v", got)
	}
	setSpokes(tnv1.SpokeStatus{Name: "alpha", FetchedHash: "sha256:2", PendingHash: "sha256:2"},
		tnv1.SpokeStatus{Name: "zeta", FetchedHash: "sha256:9", ApprovedHash: "sha256:9"})
	c.runRound(t)
	if got := changes(t); !slices.Equal(got[2:], []string{"alpha/fetched", "zeta/approved"}) {
		t.Fatalf("after the change %v", got)
	}
	// A release with kubectl: the hub adopts the hash, and only the observation records it.
	setSpokes(tnv1.SpokeStatus{Name: "alpha", FetchedHash: "sha256:2", ApprovedHash: "sha256:2"})
	c.runRound(t)
	got := changes(t)
	if !slices.Equal(got[4:], []string{"alpha/approved", "zeta/removed"}) {
		t.Fatalf("after the release %v", got)
	}
	e := c.spokeEntries(t)[len(got)-2]
	if e.Actor != nil || e.Tailnet != "lab" || e.Details["approvedHash"] != "sha256:2" {
		t.Fatalf("observation %+v", e)
	}
	if row := auditRowOf(e); row.Origin != "unknown" {
		t.Errorf("the audit page blames %q", row.Origin)
	}
	c.runRound(t)
	if n := len(changes(t)); n != 6 {
		t.Fatalf("a removed spoke was recorded again: %d entries", n)
	}
}
