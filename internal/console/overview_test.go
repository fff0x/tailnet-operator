package console

import (
	"context"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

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
	if start < 0 || end < start || !strings.Contains(html, `<div data-poll="10000">`) || strings.Count(html, " data-live>") != 17 ||
		strings.Index(html, "<div data-live>") > start {
		t.Fatalf("no map or live part:\n%s", html)
	}
	attention := strings.Index(html, `<section id="attention"`)
	if attention < 0 || attention >= strings.Index(html, `<section id="map"`) || end >= strings.Index(html, `<h2 id="inventory">`) || strings.Contains(html, "<h2>Map") || strings.Count(html, "<details ") != 7 || strings.Contains(html, " open>") {
		t.Error("expected the attention list above the unheaded map, then seven closed inventories")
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

// egresses returns three TailnetEgresses of the console's own cluster: one working, one whose
// tag has no node online, and one that is not ready and whose targets each name their fault.
func egresses() []client.Object {
	target := func(name, address string, port int32) tnv1.Target {
		return tnv1.Target{Name: name, Address: address, Port: port}
	}
	return []client.Object{
		&tnv1.TailnetEgress{ObjectMeta: metav1.ObjectMeta{Namespace: "billing", Name: "oracle"},
			Spec: tnv1.TailnetEgressSpec{TailnetRef: tnv1.TailnetRef{Name: "lab"}, Targets: []tnv1.Target{target("db", "10.0.0.5", 1521)}},
			Status: tnv1.TailnetEgressStatus{Tag: "tag:db", Conditions: []metav1.Condition{cond("Ready", "True", "Ready")},
				Targets: []tnv1.TargetStatus{{Name: "db", Present: true, Reachable: true}}}},
		&tnv1.TailnetEgress{ObjectMeta: metav1.ObjectMeta{Namespace: "billing", Name: "legacy"},
			Spec:   tnv1.TailnetEgressSpec{TailnetRef: tnv1.TailnetRef{Name: "lab"}, Targets: []tnv1.Target{target("web", "<i>host</i>", 80)}},
			Status: tnv1.TailnetEgressStatus{Tag: "tag:wiki", Conditions: []metav1.Condition{cond("Ready", "True", "Ready")}}},
		&tnv1.TailnetEgress{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "broken"},
			Spec: tnv1.TailnetEgressSpec{TailnetRef: tnv1.TailnetRef{Name: "lab"},
				Targets: []tnv1.Target{target("gone", "10.0.0.6", 5432), target("quiet", "2001:db8::1", 443), target("silent", "host.example", 22)}},
			Status: tnv1.TailnetEgressStatus{Tag: "tag:db", Conditions: []metav1.Condition{cond("Ready", "False", "RoutesMissing")},
				Targets: []tnv1.TargetStatus{{Name: "gone", Reason: "NotApproved"}, {Name: "quiet", Present: true}}}},
	}
}

// The rule: an egress of this cluster is a row of its own with the states of an ingress, its
// targets say what keeps them from working, and it changes neither the map nor the attention
// list — its tag already stands there.
func TestOverviewEgresses(t *testing.T) {
	c := newTestConsole(t, nil, append(sampleObjects(), egresses()...)...)
	blind, err := c.loadOverview(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	// Without the Headscale data of a tailnet that has egresses, the section says so.
	if want := (sectionCount{Total: 3, Negative: 1, Unknown: 2, Incomplete: true}); blind.Counts.Egresses != want {
		t.Errorf("counts without API: %+v, want %+v", blind.Counts.Egresses, want)
	}
	op, _, _ := fakeOperator(t, `[]`, `"{}"`)
	c.dir = newDirectory(op.URL, tokenFile(t, "tok"))
	o, err := c.loadOverview(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	// tag:db is online, tag:wiki offline, and the row that is not ready counts once.
	if want := (sectionCount{Total: 3, Negative: 2}); o.Counts.Egresses != want {
		t.Errorf("counts: %+v, want %+v", o.Counts.Egresses, want)
	}
	rows := map[string]egressRow{}
	for _, eg := range o.Egresses {
		rows[eg.Namespace+"/"+eg.Name] = eg
	}
	if first := o.Egresses[0]; first.Name != "broken" {
		t.Errorf("not sorted by namespace and name: %+v", o.Egresses)
	}
	ok := rows["billing/oracle"]
	if ok.Tailnet != "lab" || ok.Tag != "tag:db" || ok.Ready != (state{"Ready", "ok"}) || ok.Nodes != (state{"online", "ok"}) ||
		len(ok.Targets) != 1 || ok.Targets[0] != (egressTarget{Name: "db", Address: "10.0.0.5:1521"}) {
		t.Errorf("working egress: %+v", ok)
	}
	if offline := rows["billing/legacy"]; offline.Nodes != (state{"offline", "bad"}) || offline.Ready.Class != "ok" {
		t.Errorf("offline tag: %+v", offline)
	}
	// Without a route the reason stands; with the route but no answer, "unreachable"; a target
	// the status does not mention says nothing. An IPv6 address keeps its brackets.
	want := []egressTarget{
		{Name: "gone", Address: "10.0.0.6:5432", Note: "NotApproved"},
		{Name: "quiet", Address: "[2001:db8::1]:443", Note: "unreachable"},
		{Name: "silent", Address: "host.example:22"},
	}
	if got := rows["apps/broken"].Targets; !slices.Equal(got, want) {
		t.Errorf("targets %+v, want %+v", got, want)
	}
	// The map and the attention list of the same cluster without egresses.
	plain := newTestConsole(t, nil, sampleObjects()...)
	other, _, _ := fakeOperator(t, `[]`, `"{}"`)
	plain.dir = newDirectory(other.URL, tokenFile(t, "tok"))
	bare, err := plain.loadOverview(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	if o.Counts.Map != bare.Counts.Map || o.Needs.Count() != bare.Needs.Count() {
		t.Errorf("egresses changed map or attention: %+v / %+v", o.Counts, bare.Counts)
	}
	// A user sees the table, with the address of a target escaped.
	sc := cookie(c.signIn(t, flow{returnTo: "/"}, map[string]any{"groups": []string{"users"}}), sessionCookie)
	body, _ := io.ReadAll(c.do(t, http.MethodGet, "/", []*http.Cookie{sc}).Body)
	html := string(body)
	for _, wanted := range []string{
		`<summary><h2>Egresses <span class="overview-count" data-live>3 known · <span class="overview-negative">2 to check</span></span>`,
		`id="egress/billing/oracle" class="identity"><code>oracle</code><span class="state state--ok">Ready</span><span class="state state--ok">Nodes online</span>`,
		"gone <code>10.0.0.6:5432</code> <span class=\"state state--bad\">NotApproved</span>",
		`<span class="state state--bad">unreachable</span>`, "&lt;i&gt;host&lt;/i&gt;:80",
	} {
		if !strings.Contains(html, wanted) {
			t.Errorf("overview lacks %q", wanted)
		}
	}
	if strings.Contains(html, "<i>host") || strings.Contains(html, "No TailnetEgress.") {
		t.Error("egress table missing or unescaped")
	}
	attention := html[strings.Index(html, `<section id="attention"`):strings.Index(html, `<section id="map"`)]
	if strings.Contains(attention, "broken") {
		t.Error("a not ready egress stands in the attention list")
	}
}

// The rule for a Tailnet's conditions: True is in order, False wants a look, Unknown is missing
// information — except for UnexpectedAdvertiser, where the finding is True. A reason that only
// names the chosen way of working, a state a hub passes on, and a condition this console does
// not know are neutral and count for nothing.
func TestTailnetConditionStates(t *testing.T) {
	for _, typ := range tailnetConditions {
		yes, no := "ok", "bad"
		if typ == "UnexpectedAdvertiser" {
			yes, no = "bad", "ok"
		}
		for status, want := range map[string]string{"True": yes, "False": no, "Unknown": "unknown"} {
			got := tailnetStates([]metav1.Condition{cond(typ, status, "Observed")})
			if len(got) != 1 || got[0] != (tailnetCondition{typ, "Observed", want}) {
				t.Errorf("%s/%s = %+v, want class %s", typ, status, got, want)
			}
		}
	}
	for _, c := range []metav1.Condition{
		cond("PolicyApplied", "False", "DryRun"), cond("PolicyApplied", "False", "PolicyModeFile"),
		cond("PolicyApplied", "False", "Export"), cond("PolicyMode", "False", "File"),
		cond("UnexpectedAdvertiser", "False", "TagBinding"),
		cond("SpokesReady", "Unknown", "ViaHub"), cond("ApiReachable", "Unknown", "ViaHub"),
		cond("SignalFromALaterRelease", "False", "Whatever"),
	} {
		if got := tailnetStates([]metav1.Condition{c}); got[0].Class != "neutral" {
			t.Errorf("%s/%s/%s = %q, want neutral", c.Type, c.Status, c.Reason, got[0].Class)
		}
	}
	// A reason of the neutral list counts as any other as long as the status is not False.
	if got := tailnetStates([]metav1.Condition{cond("PolicyMode", "Unknown", "File")}); got[0].Class != "unknown" {
		t.Errorf("Unknown/File = %q", got[0].Class)
	}
	// The order is the one of the list; what is not in it comes last.
	var types []string
	for _, c := range tailnetStates([]metav1.Condition{cond("SpokesReady", "True", "r"), cond("Later", "True", "r"),
		cond("PolicyApplied", "True", "r"), cond("ApiReachable", "True", "r")}) {
		types = append(types, c.Type)
	}
	if strings.Join(types, ",") != "ApiReachable,PolicyApplied,SpokesReady,Later" {
		t.Errorf("order %v", types)
	}
}

// A tailnet counts once over all its conditions, and without any it is missing information.
func TestOverviewCountsTailnetOnce(t *testing.T) {
	count := func(conds ...metav1.Condition) sectionCount {
		objs := sampleObjects()
		objs[0].(*tnv1.Tailnet).Status.Conditions = conds
		c := newTestConsole(t, nil, objs...)
		o, err := c.loadOverview(context.Background(), false)
		if err != nil {
			t.Fatal(err)
		}
		return o.Counts.Tailnets
	}
	for name, tc := range map[string]struct {
		conds []metav1.Condition
		want  sectionCount
	}{
		"none":            {nil, sectionCount{Total: 1, Unknown: 1}},
		"two faults once": {[]metav1.Condition{cond("ApiReachable", "False", "Refused"), cond("SpokesReady", "False", "Behind")}, sectionCount{Total: 1, Negative: 1}},
		"fault wins":      {[]metav1.Condition{cond("ApiKeyValid", "Unknown", "Pending"), cond("ApiReachable", "False", "Refused")}, sectionCount{Total: 1, Negative: 1}},
		"passed on":       {[]metav1.Condition{cond("SpokesReady", "Unknown", "ViaHub"), cond("PolicyApplied", "True", "Applied")}, sectionCount{Total: 1}},
		"unknown signal":  {[]metav1.Condition{cond("NodeExpiry", "Unknown", "Pending")}, sectionCount{Total: 1, Unknown: 1}},
	} {
		if got := count(tc.conds...); got != tc.want {
			t.Errorf("%s: %+v, want %+v", name, got, tc.want)
		}
	}
}

// The row shows every condition as "Type: Reason" and the expiry of the API key, never the
// message of a condition.
func TestOverviewTailnetRow(t *testing.T) {
	objs := sampleObjects()
	tn := objs[0].(*tnv1.Tailnet)
	soon := metav1.NewTime(time.Now().Add(72*time.Hour + time.Minute))
	tn.Status.APIKeyExpiresAt = &soon
	tn.Status.Conditions = []metav1.Condition{
		{Type: "ApiReachable", Status: metav1.ConditionTrue, Reason: "Fetched", Message: "never shown to anybody"},
		cond("PolicyApplied", "False", "DryRun"),
		cond("UnexpectedAdvertiser", "True", "NodeAdvertises"),
	}
	c := newTestConsole(t, nil, objs...)
	sc := cookie(c.signIn(t, flow{returnTo: "/"}, map[string]any{"groups": []string{"users"}}), sessionCookie)
	body, _ := io.ReadAll(c.do(t, http.MethodGet, "/", []*http.Cookie{sc}).Body)
	html := string(body)
	for _, want := range []string{
		`<span class="state state--ok">ApiReachable: Fetched</span>`,
		`<span class="state state--neutral">PolicyApplied: DryRun</span>`,
		`<span class="state state--bad">UnexpectedAdvertiser: NodeAdvertises</span>`,
		"<th>Tailnet / Conditions</th>", "<th>API key expires</th>", "3 days",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("tailnet row lacks %q", want)
		}
	}
	if strings.Contains(html, "never shown") {
		t.Error("a condition message reached the page")
	}
}

// Every kind of the operator's API group is either shown in the overview or stands here with
// the reason why it is not. A new kind fails this test until somebody decides where it belongs.
func TestOverviewCoversKinds(t *testing.T) {
	shown := map[string]string{
		"Tailnet":        "tailnet/",
		"TailnetIngress": "ingress/",
		"TailnetEgress":  "egress/",
		"TailnetSite":    "site/",
		"TailnetGateway": "gateway/",
	}
	excused := map[string]string{
		"TailnetGrant":         "the page Grants shows them; a grant names the people it is for",
		"TailnetAccessRequest": "the page Requests shows them, each to its requester and to admins",
	}
	objects := map[string]client.Object{
		"Tailnet":        &tnv1.Tailnet{ObjectMeta: metav1.ObjectMeta{Name: "lab"}},
		"TailnetIngress": &tnv1.TailnetIngress{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "wiki"}},
		"TailnetEgress":  &tnv1.TailnetEgress{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "oracle"}},
		"TailnetSite":    &tnv1.TailnetSite{ObjectMeta: metav1.ObjectMeta{Name: "office"}},
	}
	kinds := map[string]bool{}
	for gvk := range testScheme(t).AllKnownTypes() {
		if gvk.Group == tnv1.GroupVersion.Group && strings.HasPrefix(gvk.Kind, "Tailnet") && !strings.HasSuffix(gvk.Kind, "List") {
			kinds[gvk.Kind] = true
		}
	}
	if len(kinds) < len(shown)+len(excused) {
		t.Fatalf("the scheme knows only %v", kinds)
	}
	overviewOf := func(t *testing.T, c *testConsole) string {
		t.Helper()
		sc := cookie(c.signIn(t, flow{returnTo: "/"}, map[string]any{"groups": []string{"users"}}), sessionCookie)
		body, _ := io.ReadAll(c.do(t, http.MethodGet, "/", []*http.Cookie{sc}).Body)
		return string(body)
	}
	for kind := range kinds {
		prefix, isShown := shown[kind]
		if _, ok := excused[kind]; ok == isShown {
			t.Errorf("%s is neither shown in the overview nor excused with a reason", kind)
			continue
		}
		if !isShown {
			continue
		}
		t.Run(kind, func(t *testing.T) {
			// A gateway is no object of the console's cluster: the operator reports it.
			c, _ := newSpokeConsole(t, false)
			if obj := objects[kind]; obj != nil {
				c = newTestConsole(t, nil, obj)
			}
			if html := overviewOf(t, c); !strings.Contains(html, `id="`+prefix) {
				t.Errorf("the overview shows no row with the id %q", prefix)
			}
		})
	}
}
