package console

import (
	"context"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
)

func cond(t, status, reason string) metav1.Condition {
	return metav1.Condition{Type: t, Status: metav1.ConditionStatus(status), Reason: reason}
}

func sampleObjects() []client.Object {
	return []client.Object{
		&tnv1.Tailnet{ObjectMeta: metav1.ObjectMeta{Name: "lab"},
			Spec: tnv1.TailnetSpec{Server: "https://hs.example", Policy: tnv1.PolicySpec{BaseConfigMap: "base", Mode: "Apply",
				Spokes: []tnv1.SpokeRef{{Name: "zeta"}, {Name: "alpha"}}}},
			Status: tnv1.TailnetStatus{Version: "0.29.7",
				Policy:     &tnv1.PolicyStatus{Generated: tnv1.PolicyGenerated{Tags: 7, Grants: 12, Routes: 2}},
				Conditions: []metav1.Condition{cond("PolicyApplied", "True", "Applied")},
				Spokes: []tnv1.SpokeStatus{
					{Name: "zeta", Conditions: []metav1.Condition{cond("SpokeReachable", "True", "Fetched"),
						cond("SpokeFragmentValid", "True", "Valid"), cond("SpokeFragmentApproved", "True", "Approved")}},
					{Name: "alpha", PendingHash: "sha256:1", PendingDelta: &tnv1.SpokeDelta{TagsAdded: 1, RoutesAdded: 1, GrantsRemoved: 1}, Conditions: []metav1.Condition{cond("SpokeReachable", "False", "Unreachable")}},
				}}},
		&tnv1.TailnetIngress{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "wiki"},
			Spec: tnv1.TailnetIngressSpec{TailnetRef: tnv1.TailnetRef{Name: "lab"},
				AllowFrom: []string{"group:staff", "alice@", "bob@example.com", "tag:ci"},
				Exposes:   []tnv1.Expose{{Name: "web", Mode: "http", Port: 443}, {Name: "ssh", Port: 22}}},
			Status: tnv1.TailnetIngressStatus{Tag: "tag:wiki", Hosts: []string{"wiki.tail.example"},
				Conditions: []metav1.Condition{cond("Ready", "True", "Ready")}}},
		&tnv1.TailnetSite{ObjectMeta: metav1.ObjectMeta{Name: "office"},
			Spec: tnv1.TailnetSiteSpec{TailnetRef: tnv1.TailnetRef{Name: "lab"}, Prefixes: []tnv1.GatewayPrefix{"10.20.0.0/16"},
				Owner: "network team", Description: `<script>alert("x")</script>`},
			Status: tnv1.TailnetSiteStatus{Conditions: []metav1.Condition{cond("Ready", "False", "NoGateway")}}},
	}
}

func TestOverviewModel(t *testing.T) {
	c := newTestConsole(t, nil, sampleObjects()...)
	o, err := c.loadOverview(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	wantCounts := overviewCounts{
		Map:      sectionCount{Total: 5, Negative: 2, Unknown: 1, Incomplete: true},
		Tailnets: sectionCount{Total: 1}, Spokes: sectionCount{Total: 2, Negative: 1},
		Gateways: sectionCount{Incomplete: true}, Tags: sectionCount{Incomplete: true},
		Ingresses: sectionCount{Total: 1, Unknown: 1, Incomplete: true}, Sites: sectionCount{Total: 1, Negative: 1},
	}
	if o.Counts != wantCounts {
		t.Errorf("counts with no API: %+v, want %+v", o.Counts, wantCounts)
	}
	if len(o.Tailnets) != 1 || o.Tailnets[0].Mode != "Apply" || o.Tailnets[0].Generated != "7 tags, 12 grants, 2 routes" ||
		o.Tailnets[0].Policy != (state{"Applied", "ok"}) {
		t.Fatalf("tailnets %+v", o.Tailnets)
	}
	if len(o.Spokes) != 2 || o.Spokes[0].Name != "alpha" || !o.Spokes[0].Pending || o.Spokes[0].Reachable.Class != "bad" ||
		o.Spokes[0].Approved.Class != "unknown" || o.Spokes[1].Approved != (state{"Approved", "ok"}) {
		t.Fatalf("spokes %+v", o.Spokes)
	}
	in := o.Ingresses[0]
	if strings.Join(in.AllowFrom, ",") != "group:staff,tag:ci,2 user(s)" || strings.Join(in.Ports, ",") != "443/http,22/l4" {
		t.Fatalf("ingress %+v", in)
	}
	if in.Broad {
		t.Fatal("ingress without the condition BroadSource is marked broad")
	}
	if o.Sites[0].Ready != (state{"NoGateway", "bad"}) || o.Sites[0].Prefixes[0] != "10.20.0.0/16" {
		t.Fatalf("sites %+v", o.Sites)
	}
	for mode, tn := range map[string]tnv1.Tailnet{
		"off":    {},
		"DryRun": {Spec: tnv1.TailnetSpec{Policy: tnv1.PolicySpec{BaseConfigMap: "b"}}},
		"Export": {Spec: tnv1.TailnetSpec{Policy: tnv1.PolicySpec{Mode: "Export"}}},
	} {
		if got := policyMode(&tn); got != mode {
			t.Errorf("policyMode = %q, want %q", got, mode)
		}
	}
}

// Rule: the chosen mode is neutral (DryRun, PolicyModeFile, Export grey); HubPending, NoAPIKey
// and errors are red.
func TestPolicyStateColours(t *testing.T) {
	for reason, want := range map[string]struct{ status, class string }{
		"Applied": {"True", "ok"}, "InSync": {"True", "ok"}, "HubMerged": {"True", "ok"},
		"DryRun": {"False", "neutral"}, "PolicyModeFile": {"False", "neutral"}, "Export": {"False", "neutral"},
		"HubPending": {"False", "bad"}, "NoAPIKey": {"False", "bad"}, "AnyOtherFailure": {"False", "bad"},
	} {
		got := policyState([]metav1.Condition{cond("PolicyApplied", want.status, reason)})
		if got != (state{reason, want.class}) {
			t.Errorf("%s/%s: got %+v, want class %s", want.status, reason, got, want.class)
		}
	}
	if got := policyState(nil); got.Class != "unknown" {
		t.Errorf("no condition: %+v", got)
	}
	// The rule is about PolicyApplied only: another condition with a mode-like reason stays red.
	if got := condState([]metav1.Condition{cond("Ready", "False", "DryRun")}, "Ready"); got.Class != "bad" {
		t.Errorf("Ready=False/DryRun: %+v", got)
	}
}

func TestOverviewCountsMixedSignals(t *testing.T) {
	objs := sampleObjects()
	tn := objs[0].(*tnv1.Tailnet)
	tn.Status.Conditions = []metav1.Condition{cond("PolicyApplied", "False", "DryRun")}
	tn.Spec.Policy.Spokes = append(tn.Spec.Policy.Spokes, tnv1.SpokeRef{Name: "new"}) // no status yet
	objs[1].(*tnv1.TailnetIngress).Status.Conditions = []metav1.Condition{cond("Ready", "False", "NotReady")}
	c := newTestConsole(t, nil, objs...)
	op, _, _ := fakeOperator(t, `[]`, `"{\"grants\":[{\"dst\":[\"tag:unseen-zeta-1\"],\"ip\":[\"tcp:80\"]}]}"`)
	c.dir = newDirectory(op.URL, tokenFile(t, "tok"))
	o, err := c.loadOverview(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	// The ingress is both not ready and offline. The negative spoke has two missing
	// conditions. Neither contributes more than once. A live tag without nodes is unknown.
	want := overviewCounts{
		Map: sectionCount{Total: 8, Negative: 4, Unknown: 2}, Tailnets: sectionCount{Total: 1},
		Spokes: sectionCount{Total: 2, Negative: 1}, Gateways: sectionCount{Incomplete: true},
		Ingresses: sectionCount{Total: 1, Negative: 1}, Sites: sectionCount{Total: 1, Negative: 1},
		Tags: sectionCount{Total: 2, Negative: 1, Unknown: 1},
	}
	if o.Counts != want {
		t.Errorf("counts %+v, want %+v", o.Counts, want)
	}
	gw, _ := newSpokeConsole(t, false)
	o, err = gw.loadOverview(context.Background(), false)
	if err != nil || o.Counts.Gateways != (sectionCount{Total: 2, Negative: 1}) {
		t.Errorf("gateway counts %+v, err %v", o.Counts.Gateways, err)
	}
}

// The rule: the overview shows "Broad source" next to the sources of an ingress that carries
// BroadSource=True, and of no other ingress.
func TestOverviewBroadSource(t *testing.T) {
	page := func(conds ...metav1.Condition) string {
		objs := sampleObjects()
		in := objs[1].(*tnv1.TailnetIngress)
		in.Status.Conditions = append(in.Status.Conditions, conds...)
		c := newTestConsole(t, nil, objs...)
		sc := cookie(c.signIn(t, flow{returnTo: "/"}, map[string]any{"groups": []string{"users"}}), sessionCookie)
		body, _ := io.ReadAll(c.do(t, http.MethodGet, "/", []*http.Cookie{sc}).Body)
		return string(body)
	}
	if body := page(cond("BroadSource", "True", "Broad")); !strings.Contains(body, ">Broad source</span>") {
		t.Error("overview lacks the mark for BroadSource=True")
	}
	for name, body := range map[string]string{"False/None": page(cond("BroadSource", "False", "None")), "no condition": page()} {
		if strings.Contains(body, "Broad source") {
			t.Errorf("%s: overview shows the mark", name)
		}
	}
}

func TestOverviewPageMasksAndEscapes(t *testing.T) {
	c := newTestConsole(t, nil, sampleObjects()...)
	op, _, _ := fakeOperator(t, `[{"id":"1","name":"alice","email":"alice@example.com"}]`,
		`"{\"grants\":[{\"src\":[\"alice@\"],\"dst\":[\"tag:wiki\"],\"ip\":[\"tcp:443\"]}]}"`)
	c.dir = newDirectory(op.URL, tokenFile(t, "tok"))
	sc := cookie(c.signIn(t, flow{returnTo: "/"}, map[string]any{"groups": []string{"admins"}, "name": `<b>Eve</b>`}), sessionCookie)
	resp := c.do(t, http.MethodGet, "/", []*http.Cookie{sc})
	body, _ := io.ReadAll(resp.Body)
	html := string(body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	for _, want := range []string{"tag:wiki", "wiki.tail.example", "2 user(s)", "group:staff", "NoGateway", "&lt;b&gt;Eve&lt;/b&gt;",
		"&lt;script&gt;", `action="/auth/logout"`, "badge--admin",
		`id="ingress/apps/wiki" class="identity"><code>wiki</code><span class="state state--ok">Ready</span><span class="state state--bad">Nodes offline</span>`,
		`id="tag/lab/zeta/tag:db-zeta-1"`, `href="#ingress%2fapps%2fwiki"`, `href="#tag%2flab%2fzeta%2ftag%3adb-zeta-1"`} {
		if !strings.Contains(html, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	for _, leak := range []string{"alice@", "bob@example.com", "<script>", "<b>Eve"} {
		if strings.Contains(html, leak) {
			t.Errorf("page contains %q", leak)
		}
	}
	// The map: one per Tailnet inside the live parts, under the poll interval; its text names no
	// person, node, source or owner.
	start, end := strings.Index(html, `<figure class="map">`), strings.Index(html, "</figure>")
	if start < 0 || end < start || !strings.Contains(html, `<div data-poll="10000">`) || strings.Count(html, " data-live>") != 15 ||
		strings.Index(html, "<div data-live>") > start {
		t.Fatalf("no map or live part:\n%s", html)
	}
	attention := strings.Index(html, `<section id="attention"`)
	if attention < 0 || attention >= strings.Index(html, `<section id="map"`) || end >= strings.Index(html, `<h2 id="inventory">`) || strings.Contains(html, "<h2>Map") || strings.Count(html, "<details ") != 6 || strings.Contains(html, " open>") {
		t.Error("expected the attention list above the unheaded map, then six closed inventories")
	}
	for _, want := range []string{`aria-label="Tailnet topology"`, `<summary><h2>Gateways <span class="overview-count" data-live>0 known · API data incomplete`, `<summary><h2>Ingresses <span class="overview-count" data-live>1 known · <span class="overview-negative">1 to check</span></span>`} {
		if !strings.Contains(html, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	fig := html[start:end]
	for _, want := range []string{`aria-label="Map of Tailnet lab"`, "Hub · lab", "apps/wiki", "office", "Spoke · alpha", "Spoke · zeta", "map__nodes--offline"} {
		if !strings.Contains(fig, want) {
			t.Errorf("map lacks %q", want)
		}
	}
	for _, leak := range []string{"alice", "db-1", "wiki-1", "network team", "group:staff", "&lt;script&gt;"} {
		if strings.Contains(fig, leak) {
			t.Errorf("map contains %q", leak)
		}
	}
	// The legend shows each symbol of the map with the map's own classes, no sentence.
	ls, le := strings.Index(html, `<ul class="legend"`), strings.Index(html, "</ul>")
	if ls < 0 || le < ls {
		t.Fatal("no legend list")
	}
	legend := html[ls:le]
	if n := strings.Count(legend, "<li>"); n != 7 {
		t.Errorf("legend has %d entries, want 7", n)
	}
	for _, want := range []string{"map__mark--ok", "map__mark--bad", "map__nodes--online", "map__nodes--offline", "map__frame--dashed"} {
		if !strings.Contains(legend, want) {
			t.Errorf("legend lacks %s", want)
		}
	}
	writePreview(t, "overview.html", html)
}

func TestOverviewReadFailure(t *testing.T) {
	c := newTestConsole(t, nil)
	c.reader = failingReader{}
	sc := cookie(c.signIn(t, flow{returnTo: "/"}, map[string]any{"groups": []string{"users"}}), sessionCookie)
	if resp := c.do(t, http.MethodGet, "/", []*http.Cookie{sc}); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

type failingReader struct{ client.Reader }

func (failingReader) List(context.Context, client.ObjectList, ...client.ListOption) error {
	return context.DeadlineExceeded
}

// writePreview stores a page with relative asset paths when CONSOLE_PREVIEW_DIR is set, so it opens
// straight from disk.
func writePreview(t *testing.T, name, html string) {
	t.Helper()
	dir := os.Getenv("CONSOLE_PREVIEW_DIR")
	if dir == "" {
		return
	}
	static, _ := fs.Sub(assets, "assets/static")
	if err := os.CopyFS(filepath.Join(dir, "static"), static); err != nil && !os.IsExist(err) {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(strings.ReplaceAll(html, `"/static/`, `"static/`)), 0o644); err != nil {
		t.Fatal(err)
	}
}
