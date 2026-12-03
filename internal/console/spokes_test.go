package console

import (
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
		if r.Method == http.MethodPost {
			body, _ := io.ReadAll(r.Body)
			o.posts = append(o.posts, r.URL.Path+" "+string(body))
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

	// The audit log groups the fragment's lifecycle: the release and its later failure both carry
	// the spoke, so hovering one highlights the whole history.
	audit, _ := io.ReadAll(c.do(t, http.MethodGet, "/audit", admin).Body)
	if n := strings.Count(string(audit), `data-spoke="lab/alpha"`); n < 2 {
		t.Errorf("audit log groups %d spoke rows, want the release and its failure", n)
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

	// The audit log keeps the two gateways apart: in its groups, in its links and on their pages.
	audit := c.page(t, "/audit", admin)
	for want, n := range map[string]int{`data-gateway="lab/hub-gw"`: 1, `data-gateway="lab/hub-gw@alpha"`: 3,
		`href="/gateways/lab/hub-gw"><code>hub-gw</code>`: 1, `href="/gateways/lab/hub-gw?cluster=alpha"><code>hub-gw@alpha</code>`: 3} {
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
	// Only the whole log marks the entries of one grant, spoke or gateway together: a
	// narrowed page gives the script nothing to group, and its introduction does not promise it.
	const groups, promise = ` data-grant="| data-spoke="| data-gateway="`, "Point at a row to highlight"
	for _, target := range []string{auditLink("grant", "console-a"), auditLink("spoke", spokeKey("lab", "alpha")), auditLink("gateway", gatewayKey("lab", "", "gw"))} {
		contains(t, target, c.page(t, target, admin), nil, append(strings.Split(groups, "|"), promise))
	}
	// The newest page of the whole log holds the entries about the spoke gamma.
	contains(t, "/audit", c.page(t, "/audit", admin), []string{` data-spoke="`, promise}, nil)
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
