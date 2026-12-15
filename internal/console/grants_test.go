package console

import (
	"context"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
)

const (
	aliceRef     = "https://id.example/alice@"
	testNS       = "tsunaro-system"
	testAnchorCM = "console-audit"
)

var grantNow = time.Date(2026, 11, 27, 13, 0, 0, 0, time.UTC)

// newGrantConsole runs the console with access management on, the sample objects, a grant from
// Git and a fake operator with one OIDC user, one local user and a group.
func newGrantConsole(t *testing.T) *testConsole {
	t.Helper()
	objs := append(sampleObjects(),
		&tnv1.Tailnet{ObjectMeta: metav1.ObjectMeta{Name: "plain"}, Spec: tnv1.TailnetSpec{Server: "https://hs2.example"}},
		&tnv1.TailnetGrant{ObjectMeta: metav1.ObjectMeta{Name: "from-git"}, Spec: tnv1.TailnetGrantSpec{TailnetRef: tnv1.TailnetRef{Name: "lab"},
			Sources: []string{"group:staff"}, Target: tnv1.GrantTarget{Tag: "tag:wiki"}, Ports: []int32{443}}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: testNS, Name: testAnchorCM}})
	dir := t.TempDir()
	c := newTestConsole(t, func(cfg *Config) { cfg.AuditDir, cfg.AuditAnchor, cfg.Namespace = dir, testAnchorCM, testNS }, objs...)
	op, _, _ := fakeOperator(t,
		`[{"id":"1","name":"alice","displayName":"Alice A","email":"alice@example.com","providerId":"https://id.example/alice"},{"id":"2","name":"carol"}]`,
		`"{\"groups\":{\"group:staff\":[\"https://id.example/alice@\"]},\"grants\":[{\"src\":[\"group:staff\"],\"dst\":[\"tag:db-zeta-1\"],\"ip\":[\"tcp:5432\"]}]}"`)
	c.dir = newDirectory(op.URL, tokenFile(t, "tok"))
	c.now = func() time.Time { return grantNow }
	c.audit.now = c.now
	return c
}

func (c *testConsole) post(t *testing.T, target string, cookies []*http.Cookie, form url.Values, headers ...string) *http.Response {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "https://console.example"+target, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, ck := range cookies {
		req.AddCookie(ck)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, req)
	return rec.Result()
}

func (c *testConsole) admin(t *testing.T) []*http.Cookie {
	t.Helper()
	return []*http.Cookie{cookie(c.signIn(t, flow{returnTo: "/"}, map[string]any{"groups": []string{"admins"}}), sessionCookie)}
}

func (c *testConsole) grant(t *testing.T, name string) *tnv1.TailnetGrant {
	t.Helper()
	var g tnv1.TailnetGrant
	if err := c.writer.Get(context.Background(), client.ObjectKey{Name: name}, &g); err != nil {
		t.Fatal(err)
	}
	return &g
}

func (c *testConsole) consoleGrants(t *testing.T) []tnv1.TailnetGrant {
	t.Helper()
	var list tnv1.TailnetGrantList
	if err := c.writer.List(context.Background(), &list, client.MatchingLabels{managedByLabel: managedBy}); err != nil {
		t.Fatal(err)
	}
	return list.Items
}

func actions(st auditState) []string {
	var out []string
	for _, e := range st.Entries {
		out = append(out, e.Action)
	}
	return out
}

// Targets of policy-owning Tailnets only, the hub's own tags not as spoke tags,
// recipients only with a provider identifier, and the live policy's groups.
func TestGrantOptions(t *testing.T) {
	c := newGrantConsole(t)
	opts, err := c.grantOptions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(opts) != 1 || opts[0].Name != "lab" || opts[0].Problem {
		t.Fatalf("tailnets %+v", opts)
	}
	byKey := map[string]grantTarget{}
	for _, tg := range opts[0].Targets {
		byKey[tg.Key] = tg
	}
	if in := byKey["lab/ingress/apps/wiki"]; in.Tag != "tag:wiki" || !slices.Equal(in.Ports, []int32{22, 443}) || !in.Simple() ||
		in.Kind != "Ingress" || in.Name != "apps/wiki" || !slices.Equal(in.Address, []string{"wiki.tail.example"}) || in.Exposes[443] != "web" {
		t.Errorf("ingress target %+v", in)
	}
	if sp := byKey["lab/spoke/tag:db-zeta-1"]; sp.Tag != "tag:db-zeta-1" || !slices.Equal(sp.Ports, []int32{5432}) || !sp.Simple() || !slices.Equal(sp.Address, []string{"tag:db-zeta-1"}) {
		t.Errorf("spoke target %+v", sp)
	}
	if st := byKey["lab/site/office"]; st.Tag != "" || !slices.Equal(st.Site, []string{"10.20.0.0/16"}) || st.Ports != nil || st.Simple() {
		t.Errorf("site target %+v", st)
	}
	if len(byKey) != 3 {
		t.Errorf("targets %v", opts[0].Targets)
	}
	if want := []grantRecipient{{aliceRef, "Alice A · alice@example.com", "person"}, {"group:staff", "group:staff", "group"}}; !slices.Equal(opts[0].Recipients, want) || !opts[0].EveryoneOff {
		t.Errorf("recipients %+v", opts[0].Recipients)
	}
	// The label is the text of a heading: a long site names its first three prefixes. The
	// target table names all of them, so the filter finds the site by its last prefix too.
	hosts := &tnv1.TailnetSite{ObjectMeta: metav1.ObjectMeta{Name: "hosts"}, Spec: tnv1.TailnetSiteSpec{TailnetRef: tnv1.TailnetRef{Name: "lab"},
		Prefixes: []tnv1.GatewayPrefix{"10.9.0.1/32", "10.9.0.2/32", "10.9.0.3/32", "10.9.0.4/32", "10.9.0.5/32"}}}
	if err := c.reader.(client.Client).Create(context.Background(), hosts); err != nil {
		t.Fatal(err)
	}
	if opts, err = c.grantOptions(context.Background()); err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(opts[0].Targets, func(tg grantTarget) bool { return tg.Key == "lab/site/hosts" })
	if i < 0 || opts[0].Targets[i].Label != "site hosts (10.9.0.1/32, 10.9.0.2/32, 10.9.0.3/32 and 2 more)" || len(opts[0].Targets[i].Site) != 5 {
		t.Errorf("long site target %+v", opts[0].Targets)
	}
	if got := opts[0].Targets[i].Address; !slices.Equal(got, opts[0].Targets[i].Site) {
		t.Errorf("the target table names %v of the site's prefixes %v", got, opts[0].Targets[i].Site)
	}
	contains(t, "target table", c.page(t, "/grants/new", c.admin(t)), []string{"<code>10.9.0.5/32</code>"}, nil)
}

// The server checks every field against the options.
func TestBuildGrantSpec(t *testing.T) {
	c := newGrantConsole(t)
	opts, err := c.grantOptions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ok := grantForm{Target: "lab/ingress/apps/wiki", Ports: "443, 22 443", Sources: []string{"group:staff", aliceRef, aliceRef}, Duration: "7d", Description: " Wiki for Q4 "}
	spec, errs := buildGrantSpec(ok, opts, grantNow)
	if len(errs) > 0 || spec.TailnetRef.Name != "lab" || spec.Target.Tag != "tag:wiki" || spec.Target.Prefixes != nil ||
		!slices.Equal(spec.Ports, []int32{22, 443}) || !slices.Equal(spec.Sources, []string{"group:staff", aliceRef}) ||
		!spec.ExpiresAt.Equal(&metav1.Time{Time: grantNow.Add(7 * 24 * time.Hour)}) || spec.Description != "Wiki for Q4" {
		t.Fatalf("spec %+v, errors %q", spec, errs)
	}
	site := grantForm{Target: "lab/site/office", Prefixes: "10.20.30.5, 10.20.64.0/18", Ports: "3389", Sources: []string{aliceRef}, Duration: "permanent"}
	spec, errs = buildGrantSpec(site, opts, grantNow)
	if len(errs) > 0 || spec.Target.Tag != "" || !slices.Equal(spec.Target.Prefixes, []tnv1.GatewayPrefix{"10.20.30.5/32", "10.20.64.0/18"}) || spec.ExpiresAt != nil {
		t.Fatalf("site spec %+v, errors %q", spec, errs)
	}
	for name, tc := range map[string]struct {
		mutate func(*grantForm)
		want   string
	}{
		"unknown target":         {func(f *grantForm) { f.Target = "lab/ingress/apps/other" }, "target"},
		"tailnet without policy": {func(f *grantForm) { f.Target = "plain/ingress/apps/wiki" }, "target"},
		"no port":                {func(f *grantForm) { f.Ports = " " }, "1 to 16 TCP ports"},
		"port zero":              {func(f *grantForm) { f.Ports = "0" }, "not a TCP port"},
		"port too high":          {func(f *grantForm) { f.Ports = "65536" }, "not a TCP port"},
		"port range":             {func(f *grantForm) { f.Ports = "8000-8080" }, "not a TCP port"},
		"17 ports":               {func(f *grantForm) { f.Ports = "1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17" }, "1 to 16 TCP ports"},
		"no recipient":           {func(f *grantForm) { f.Sources = nil }, "1 to 16 recipients"},
		"local user":             {func(f *grantForm) { f.Sources = []string{"carol@"} }, "recipients from the list"},
		"tag as recipient":       {func(f *grantForm) { f.Sources = []string{"tag:ci"} }, "recipients from the list"},
		"free duration":          {func(f *grantForm) { f.Duration = "2h" }, "duration"},
		"long description":       {func(f *grantForm) { f.Description = strings.Repeat("ä", 254) }, "253 characters"},
		"multi-line":             {func(f *grantForm) { f.Description = "a\nb" }, "one line"},
		"prefix outside":         {func(f *grantForm) { f.Target, f.Prefixes = "lab/site/office", "10.30.0.0/24" }, "outside the site"},
		"prefix wider":           {func(f *grantForm) { f.Target, f.Prefixes = "lab/site/office", "10.0.0.0/8" }, "outside the site"},
		"unmasked prefix":        {func(f *grantForm) { f.Target, f.Prefixes = "lab/site/office", "10.20.0.1/16" }, "masked prefix"},
		"hostname":               {func(f *grantForm) { f.Target, f.Prefixes = "lab/site/office", "db.office" }, "masked prefix"},
		"site without prefix":    {func(f *grantForm) { f.Target, f.Prefixes = "lab/site/office", "" }, "inside the site"},
	} {
		f := ok
		f.Sources = slices.Clone(ok.Sources)
		tc.mutate(&f)
		if _, errs := buildGrantSpec(f, opts, grantNow); !slices.ContainsFunc(errs, func(e string) bool { return strings.Contains(e, tc.want) }) {
			t.Errorf("%s: errors %q, want %q", name, errs, tc.want)
		}
	}
	// A spoke tag keeps its tag; the form's prefixes are ignored.
	sp := grantForm{Target: "lab/spoke/tag:db-zeta-1", Ports: "5432", Prefixes: "10.0.0.0/8", Sources: []string{"group:staff"}, Duration: "1h"}
	if spec, errs := buildGrantSpec(sp, opts, grantNow); len(errs) > 0 || spec.Target.Tag != "tag:db-zeta-1" || spec.Target.Prefixes != nil {
		t.Errorf("spoke spec %+v, errors %q", spec, errs)
	}
}

// Create, extend and revoke through the HTTP routes: only console grants change, and each change
// has its audit entry.
func TestGrantLifecycle(t *testing.T) {
	c := newGrantConsole(t)
	admin := c.admin(t)
	form := url.Values{"target": {"lab/ingress/apps/wiki"}, "ports": {"443"}, "sources": {aliceRef}, "duration": {"8h"}, "description": {"on call"}}
	if resp := c.post(t, "/grants", admin, form); resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/grants" {
		t.Fatalf("create: %d", resp.StatusCode)
	}
	gs := c.consoleGrants(t)
	if len(gs) != 1 || !strings.HasPrefix(gs[0].Name, "console-") || len(gs[0].Name) != len("console-")+10 {
		t.Fatalf("grants %+v", gs)
	}
	name := gs[0].Name
	if g := gs[0]; g.Spec.Target.Tag != "tag:wiki" || !g.Spec.ExpiresAt.Time.Equal(grantNow.Add(8*time.Hour)) || g.Spec.Description != "on call" {
		t.Fatalf("spec %+v", g.Spec)
	}
	if resp := c.post(t, "/grants/"+name+"/extend", admin, url.Values{"duration": {"30d"}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("extend: %d", resp.StatusCode)
	}
	if g := c.grant(t, name); !g.Spec.ExpiresAt.Time.Equal(grantNow.Add(30 * 24 * time.Hour)) {
		t.Fatalf("extended to %v", g.Spec.ExpiresAt)
	}
	if resp := c.post(t, "/grants/"+name+"/extend", admin, url.Values{"duration": {"permanent"}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("extend permanent: %d", resp.StatusCode)
	}
	if g := c.grant(t, name); g.Spec.ExpiresAt != nil {
		t.Fatalf("permanent grant expires %v", g.Spec.ExpiresAt)
	}
	// A grant without an expiry: "Expires" says never, the duration to choose says Permanent,
	// and the audit log keeps "permanent".
	contains(t, "expiry of a permanent grant", c.page(t, "/grants", admin),
		[]string{`<dt>Expires</dt><dd><span data-clock>never</span>`, `<option value="permanent">Permanent</option>`},
		[]string{`<span data-clock>permanent</span>`})
	if e := c.lastEntry(t, "grant.extend"); e.Details["to"] != "permanent" {
		t.Errorf("audit entry of the extension: %v", e.Details)
	}
	if resp := c.post(t, "/grants/"+name+"/revoke", admin, nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("revoke: %d", resp.StatusCode)
	}
	if g := c.grant(t, name); !g.Spec.ExpiresAt.Time.Equal(grantNow) {
		t.Fatalf("revoked to %v", g.Spec.ExpiresAt)
	}
	// A grant from Git stays as it is, and nothing is recorded for it.
	for _, path := range []string{"/grants/from-git/extend", "/grants/from-git/revoke"} {
		if resp := c.post(t, path, admin, url.Values{"duration": {"1h"}}); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: %d", path, resp.StatusCode)
		}
	}
	if g := c.grant(t, "from-git"); g.Spec.ExpiresAt != nil {
		t.Error("grant from Git changed")
	}
	if resp := c.post(t, "/grants/missing/revoke", admin, nil); resp.StatusCode != http.StatusNotFound {
		t.Errorf("missing grant: %d", resp.StatusCode)
	}
	if resp := c.post(t, "/grants/"+name+"/extend", admin, url.Values{"duration": {"2h"}}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("free duration: %d", resp.StatusCode)
	}
	// An invalid form shows the form again and changes nothing.
	bad := url.Values{"target": {"lab/ingress/apps/wiki"}, "ports": {"0"}, "sources": {"carol@"}, "duration": {"8h"}}
	if resp := c.post(t, "/grants", admin, bad); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("invalid form: %d", resp.StatusCode)
	}
	st := c.audit.state(context.Background())
	if got := actions(st); !slices.Equal(got, []string{"grant.create", "grant.extend", "grant.extend", "grant.revoke"}) || len(st.Breaks) > 0 {
		t.Fatalf("audit %q, breaks %q", got, st.Breaks)
	}
	create := st.Entries[0]
	if create.Grant != name || create.Tailnet != "lab" || create.Actor.Subject != testSubject || create.Actor.Name != testName ||
		create.Details["tag"] != "tag:wiki" || create.Details["expiresAt"] != "2026-11-27T21:00:00Z" {
		t.Errorf("create entry %+v", create)
	}
	if rv := st.Entries[3].Details; rv["from"] != "permanent" || rv["to"] != "2026-11-27T13:00:00Z" {
		t.Errorf("revoke details %v", rv)
	}
}

// Without the audit anchor the console refuses and creates nothing.
func TestGrantRefusedWithoutAudit(t *testing.T) {
	c := newGrantConsole(t)
	admin := c.admin(t)
	if err := c.writer.Delete(context.Background(), &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: testNS, Name: testAnchorCM}}); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"target": {"lab/ingress/apps/wiki"}, "ports": {"443"}, "sources": {aliceRef}, "duration": {"8h"}}
	if resp := c.post(t, "/grants", admin, form); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if gs := c.consoleGrants(t); len(gs) != 0 {
		t.Fatalf("grant created without audit: %+v", gs)
	}
	if raw, _ := os.ReadFile(c.audit.path); len(raw) > 0 {
		t.Fatalf("log written without anchor: %s", raw)
	}
	resp := c.do(t, http.MethodGet, "/audit", admin)
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "refuses every change") {
		t.Errorf("audit page does not show the problem:\n%s", body)
	}
}

type conflictWriter struct{ client.Client }

func (conflictWriter) Create(context.Context, client.Object, ...client.CreateOption) error {
	return apierrors.NewConflict(schema.GroupResource{Group: "tsunaro.io", Resource: "tailnetgrants"}, "x", nil)
}

// A refused write follows its entry with a "failed" entry carrying the status code; a conflict
// answers 409.
func TestGrantWriteFailure(t *testing.T) {
	c := newGrantConsole(t)
	admin := c.admin(t)
	c.writer = conflictWriter{c.writer}
	form := url.Values{"target": {"lab/ingress/apps/wiki"}, "ports": {"443"}, "sources": {aliceRef}, "duration": {"8h"}}
	if resp := c.post(t, "/grants", admin, form); resp.StatusCode != http.StatusConflict {
		t.Fatalf("status %d", resp.StatusCode)
	}
	st := c.audit.state(context.Background())
	if got := actions(st); !slices.Equal(got, []string{"grant.create", actionFailed}) {
		t.Fatalf("audit %q", got)
	}
	if f := st.Entries[1]; f.Grant != st.Entries[0].Grant || f.Details["action"] != "grant.create" || f.Details["status"] != float64(http.StatusConflict) {
		t.Errorf("failed entry %+v", f)
	}
}

// livePart is what the page module compares on Grants and Requests: the live part without the
// elements that follow the clock.
func livePart(t *testing.T, html string) string {
	t.Helper()
	start, end := strings.Index(html, `<div data-live="notify"`), strings.Index(html, "</main>")
	if start < 0 || end < start {
		t.Fatalf("no notify live part:\n%s", html)
	}
	return regexp.MustCompile(`<span data-clock>[^<]*</span>`).ReplaceAllString(html[start:end], "")
}

// A minute later the time left differs and nothing else, so no notice; an extension is a change.
func TestLiveNoticeIgnoresClock(t *testing.T) {
	c := newGrantConsole(t)
	admin := c.admin(t)
	form := url.Values{"target": {"lab/ingress/apps/wiki"}, "ports": {"443"}, "sources": {aliceRef}, "duration": {"24h"}}
	if resp := c.post(t, "/grants", admin, form); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("create: %d", resp.StatusCode)
	}
	page := func() string {
		body, _ := io.ReadAll(c.do(t, http.MethodGet, "/grants", admin).Body)
		return string(body)
	}
	before := page()
	c.now = func() time.Time { return grantNow.Add(time.Minute) }
	later := page()
	if before == later || !strings.Contains(later, "<span data-clock>23h 59m</span>") {
		t.Fatalf("the time left did not move:\n%s", later)
	}
	if livePart(t, before) != livePart(t, later) {
		t.Errorf("only the clock moved, but the live parts differ")
	}
	name := c.consoleGrants(t)[0].Name
	if resp := c.post(t, "/grants/"+name+"/extend", admin, url.Values{"duration": {"7d"}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("extend: %d", resp.StatusCode)
	}
	if livePart(t, later) == livePart(t, page()) {
		t.Errorf("an extension left the live part unchanged")
	}
}

// permitEveryone sets whether the Tailnet lab permits a grant for everyone.
func (c *testConsole) permitEveryone(t *testing.T, on bool) {
	t.Helper()
	var tn tnv1.Tailnet
	if err := c.writer.Get(context.Background(), client.ObjectKey{Name: "lab"}, &tn); err != nil {
		t.Fatal(err)
	}
	tn.Spec.Policy.GrantSourceAllowlist = nil
	if on {
		tn.Spec.Policy.GrantSourceAllowlist = []string{everyone}
	}
	if err := c.writer.Update(context.Background(), &tn); err != nil {
		t.Fatal(err)
	}
}

// contains reports what of wants html lacks and what of absent it shows.
func contains(t *testing.T, what, html string, wants, absent []string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(html, w) {
			t.Errorf("%s lacks %q", what, w)
		}
	}
	for _, a := range absent {
		if strings.Contains(html, a) {
			t.Errorf("%s shows %q", what, a)
		}
	}
}

// A target lists every TCP port once and ascending, whatever names it.
func TestGrantTargetPorts(t *testing.T) {
	c := newGrantConsole(t)
	tools := &tnv1.TailnetIngress{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "tools"},
		Spec: tnv1.TailnetIngressSpec{TailnetRef: tnv1.TailnetRef{Name: "lab"},
			Exposes: []tnv1.Expose{{Name: "app", Mode: "http", Port: 443}, {Name: "ssh", Port: 22}, {Name: "pgweb", Mode: "http", Port: 443}}},
		Status: tnv1.TailnetIngressStatus{Tag: "tag:tools"}}
	if err := c.writer.Create(context.Background(), tools); err != nil {
		t.Fatal(err)
	}
	// Two rules name the port of the spoke tag, one with and one without the protocol.
	op, _, _ := fakeOperator(t, `[]`, `"{\"grants\":[{\"src\":[\"group:staff\"],\"dst\":[\"tag:db-zeta-1\"],\"ip\":[\"tcp:5432\",\"80\"]},`+
		`{\"src\":[\"group:staff\"],\"dst\":[\"tag:db-zeta-1\"],\"ip\":[\"5432\"]}]}"`)
	c.dir = newDirectory(op.URL, tokenFile(t, "tok"))
	opts, err := c.grantOptions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_, in := findTarget(opts, "lab/ingress/apps/tools")
	if in == nil || !slices.Equal(in.Ports, []int32{22, 443}) || in.Exposes[443] != "app, pgweb" || in.PortText() != "22, 443" {
		t.Errorf("ingress target %+v", in)
	}
	if _, sp := findTarget(opts, "lab/spoke/tag:db-zeta-1"); sp == nil || !slices.Equal(sp.Ports, []int32{80, 5432}) {
		t.Errorf("spoke target %+v", sp)
	}
	html := c.page(t, "/grants/new?target=lab/ingress/apps/tools", c.admin(t))
	if strings.Count(html, `name="ports" value="443"`) != 1 || !strings.Contains(html, "443 · app, pgweb") {
		t.Errorf("form does not list port 443 once with its exposes")
	}
}

// A grant for everyone: offered only where the Tailnet permits it, alone, and written only after
// a confirmation.
func TestGrantForEveryone(t *testing.T) {
	c := newGrantConsole(t)
	admin := c.admin(t)
	const wiki = "/grants/new?target=lab/ingress/apps/wiki"
	form := url.Values{"target": {"lab/ingress/apps/wiki"}, "ports": {"22", "443"}, "sources": {everyone}, "duration": {"8h"}}
	// Without the permission the form names the field, and the server refuses the recipient.
	contains(t, "form without permission", c.page(t, wiki, admin),
		[]string{"Grants for everyone are off for this tailnet.", "<code>policy.grantSourceAllowlist</code>"}, []string{`value="autogroup:member"`})
	resp := c.post(t, "/grants", admin, form)
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "Choose recipients from the list.") {
		t.Fatalf("without permission: %d", resp.StatusCode)
	}

	c.permitEveryone(t, true)
	opts, err := c.grantOptions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if want := (grantRecipient{everyone, "Everyone signed in to the tailnet", "everyone"}); opts[0].Recipients[0] != want || opts[0].EveryoneOff {
		t.Fatalf("recipients %+v", opts[0].Recipients)
	}
	for _, target := range []string{"lab/ingress/apps/wiki", "lab/spoke/tag:db-zeta-1", "lab/site/office"} {
		contains(t, target, c.page(t, "/grants/new?target="+target, admin),
			[]string{`name="sources" value="autogroup:member"> Everyone signed in to the tailnet`}, []string{"Grants for everyone are off"})
	}
	// Everyone stands alone.
	mixed := url.Values{"target": form["target"], "ports": form["ports"], "sources": {everyone, aliceRef}, "duration": form["duration"]}
	resp = c.post(t, "/grants", admin, mixed)
	body, _ = io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "choose it alone") {
		t.Errorf("everyone with another recipient: %d", resp.StatusCode)
	}

	// The first POST only asks; nothing is recorded and nothing is written.
	resp = c.post(t, "/grants", admin, form)
	body, _ = io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("confirmation page: %d", resp.StatusCode)
	}
	contains(t, "confirmation page", string(body), []string{"Confirm the grant for everyone", "This grant applies to every person who is signed in to the tailnet, now and later.",
		`Everyone signed in<span class="target__name">autogroup:member</span>`, "<code>tag:wiki</code>", "<code>tcp:22</code>", "<code>tcp:443</code>", "8 hours",
		`name="confirm" value="yes"`, `name="ports" value="22"`, `name="sources" value="autogroup:member"`, "Create grant for everyone"},
		[]string{"No agent stands in front of a site host."})
	writePreview(t, "grant-confirm.html", string(body))
	if st := c.audit.state(context.Background()); len(c.consoleGrants(t)) != 0 || len(st.Entries) != 0 {
		t.Fatalf("unconfirmed: %d grants, audit %q", len(c.consoleGrants(t)), actions(st))
	}
	form.Set("confirm", "yes")
	if resp := c.post(t, "/grants", admin, form); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("confirmed: %d", resp.StatusCode)
	}
	gs := c.consoleGrants(t)
	if len(gs) != 1 || !slices.Equal(gs[0].Spec.Sources, []string{everyone}) || !slices.Equal(gs[0].Spec.Ports, []int32{22, 443}) {
		t.Fatalf("grants %+v", gs)
	}
	if got := actions(c.audit.state(context.Background())); !slices.Equal(got, []string{"grant.create"}) {
		t.Errorf("audit %q", got)
	}
	contains(t, "grant list", c.page(t, "/grants", admin), []string{`Everyone signed in<span class="target__name">autogroup:member</span>`}, nil)

	// A site target: the confirmation page carries the note on open connections.
	site := url.Values{"target": {"lab/site/office"}, "prefixes": {"10.20.30.5"}, "ports": {"3389"}, "sources": {everyone}, "duration": {"1h"}}
	body, _ = io.ReadAll(c.post(t, "/grants", admin, site).Body)
	contains(t, "confirmation page of a site", string(body), []string{"No agent stands in front of a site host.", "<code>10.20.30.5/32</code>"}, nil)
	if len(c.consoleGrants(t)) != 1 {
		t.Error("unconfirmed site grant written")
	}
}

// manyPorts is the live policy of TestGrantForms: tag:api-zeta-2 has one port, tag:many-zeta-3
// has 17, and tag:db-zeta-1 (a node's tag) has no rule.
func manyPorts() string {
	var many []string
	for p := range 17 {
		many = append(many, `\"tcp:`+strconv.Itoa(9000+p)+`\"`)
	}
	return `"{\"grants\":[{\"src\":[\"group:staff\"],\"dst\":[\"tag:api-zeta-2\"],\"ip\":[\"tcp:8443\"]},` +
		`{\"src\":[\"group:staff\"],\"dst\":[\"tag:many-zeta-3\"],\"ip\":[` + strings.Join(many, ",") + `]}]}"`
}

func TestAccessSearchToRequest(t *testing.T) {
	c := newRequestConsole(t, false)
	uma := c.as(t, "uma", false)
	const query = `wiki &target=lab/ingress/apps/wiki <tag>`
	page := c.page(t, "/access?q="+url.QueryEscape(query), uma)
	_, results, _ := strings.Cut(page, `id="access-results"`)
	link := regexp.MustCompile(`No matching destination[^<]*<a href="([^"]+)">Request access</a>`).FindStringSubmatch(results)
	if link == nil || strings.Count(page, ">Request access</a>") != 1 {
		t.Fatal("expected one request link in the no-match message")
	}
	u, err := url.Parse(html.UnescapeString(link[1]))
	if err != nil || u.Path != "/requests/new" || len(u.Query()) != 1 || u.Query().Get("q") != query {
		t.Fatalf("no-match request link: %q", link[1])
	}
	picker := c.page(t, u.RequestURI(), uma)
	filter := `id="target-filter" type="search" value="` + html.EscapeString(query) + `"`
	contains(t, "simple picker", picker, []string{filter, `<noscript><p>You searched for <strong>` + html.EscapeString(query), `>apps/wiki</code>`}, []string{"2. Access to"})
	switchLink := regexp.MustCompile(`data-target-switch href="([^"]+)"`).FindStringSubmatch(picker)
	if switchLink == nil {
		t.Fatal("missing request mode switch")
	}
	advanced := c.page(t, html.UnescapeString(switchLink[1]), uma)
	contains(t, "advanced picker", advanced, []string{filter, `>office</code>`, `>Simple request</a>`}, []string{"2. Access to", `>apps/wiki</code>`})
}

// The forms: known ports stand in a list to tick, a target stands in one mode of the request
// form, and only the advanced request offers a site.
func TestGrantForms(t *testing.T) {
	c := newRequestConsole(t, false)
	op, _, _ := fakeOperator(t, `[{"id":"1","name":"uma","displayName":"Uma Example","providerId":"`+c.id("uma")+`"}]`, manyPorts())
	c.dir = newDirectory(op.URL, tokenFile(t, "tok"))
	uma, ada := c.as(t, "uma", false), c.as(t, "ada", true)
	const siteNote = "No agent stands in front of a site host."
	const keeps = "A grant has at most 16 ports; it keeps this list and does not follow the target."
	const module = `<script type="module" src="/static/console.js"></script>`
	for _, tc := range []struct {
		name, path    string
		who           []*http.Cookie
		wants, absent []string
	}{
		{"simple targets", "/requests/new", uma,
			[]string{`<td><a href="/requests/new?target=lab%2Fingress%2Fapps%2Fwiki"><code>apps/wiki</code></a>`, "<code>tag:api-zeta-2</code>", "<code>tag:many-zeta-3</code>",
				`href="/requests/new?mode=advanced">Advanced request</a>`},
			[]string{"office", "tag:db-zeta-1", "2. Access to", ">Choose<"}},
		{"simple form", "/requests/new?target=lab/ingress/apps/wiki", uma,
			[]string{`type="checkbox" name="ports" value="22"> 22 · ssh`, `type="checkbox" name="ports" value="443"> 443 · web`,
				"Your request stays pending until an admin approves it.", "The duration starts at the last approval.", "Description (optional)",
				`name="mode" value=""`, `href="/requests/new?mode=advanced">Advanced request</a>`, "Recipient: Uma Example (you)"},
			[]string{`type="hidden" name="ports"`, `id="ports"`, "more_ports", `name="prefixes"`, siteNote, "Tick at most", keeps, "people-filter"}},
		{"simple form, single port", "/requests/new?target=lab/spoke/tag:api-zeta-2", uma,
			[]string{`type="checkbox" name="ports" value="8443" checked> 8443`}, nil},
		{"simple form, 17 ports", "/requests/new?target=lab/spoke/tag:many-zeta-3", uma,
			[]string{`type="checkbox" name="ports" value="9000"> 9000`, `value="9016"> 9016`, "Tick at most 16 ports."}, []string{" checked", `id="ports"`}},
		// A target of the other mode is not chosen, without an error.
		{"simple form, site", "/requests/new?target=lab/site/office", uma, []string{"Advanced request"}, []string{"2. Access to", "Choose a target from the list.", "office"}},
		{"simple form, no port", "/requests/new?target=lab/spoke/tag:db-zeta-1", uma, nil, []string{"2. Access to"}},
		{"advanced targets", "/requests/new?mode=advanced", uma,
			[]string{"<code>office</code>", "<code>tag:db-zeta-1</code>", "not known", `<td><a href="/requests/new?mode=advanced&amp;target=lab%2Fsite%2Foffice"><code>office</code></a>`,
				`href="/requests/new">Simple request</a>`},
			[]string{"apps/wiki", "tag:api-zeta-2", "tag:many-zeta-3"}},
		{"advanced form, known ports", "/requests/new?mode=advanced&target=lab/ingress/apps/wiki", uma, nil, []string{"2. Access to", "Choose a target from the list."}},
		{"advanced form, site", "/requests/new?mode=advanced&target=lab/site/office", uma,
			[]string{`name="prefixes" rows="4" required></textarea>`, `Allowed prefixes: <code>10.20.0.0/16</code>`, `id="ports" name="ports" value=""`, siteNote, `name="mode" value="advanced"`}, []string{`type="checkbox"`}},
		{"advanced form, no port", "/requests/new?mode=advanced&target=lab/spoke/tag:db-zeta-1", uma,
			[]string{`id="ports" name="ports" value=""`, "The target has no known port."}, []string{`type="checkbox"`}},
		{"admin form", "/grants/new?target=lab/ingress/apps/wiki&people=um", ada,
			[]string{`type="checkbox" name="ports" value="443" checked> 443 · web`, `id="more_ports" name="more_ports" value=""`,
				"Comma-separated. Ports that the target does not list. " + keeps, ">Everyone</h3>", ">Groups</h3>", ">People</h3>",
				`<div class="filter" data-filter="people" hidden>`, `<input id="people-filter" name="people" type="search" autocomplete="off" value="um">`, `<div class="choices" id="people">`},
			[]string{siteNote, `name="mode"`, "Advanced request", "Tick at most", "At most 16. The grant keeps"}},
		{"admin form, site", "/grants/new?target=lab/site/office", ada, []string{siteNote, `name="prefixes" rows="4" required>10.20.0.0/16</textarea>`}, nil},
		{"admin form, 17 ports", "/grants/new?target=lab/spoke/tag:many-zeta-3", ada,
			[]string{`value="9000"> 9000`, "more_ports", "Tick at most 16 ports."}, []string{`value="9000" checked`}},
	} {
		html := c.page(t, tc.path, tc.who)
		contains(t, tc.name, html, tc.wants, tc.absent)
		if tc.path == "/requests/new" || tc.path == "/requests/new?mode=advanced" {
			beforeTable, _, _ := strings.Cut(html, "<table>")
			if !strings.Contains(beforeTable, ">Advanced request</a>") && !strings.Contains(beforeTable, ">Simple request</a>") {
				t.Errorf("%s: mode switch must precede the target table", tc.name)
			}
		}
		// The page module is the only script; without it the forms work as they are sent.
		if strings.Count(html, "<script") != 1 || !strings.Contains(html, module) {
			t.Errorf("%s: scripts other than the page module", tc.name)
		}
		writePreview(t, "form-"+strings.NewReplacer(" ", "-", ",", "").Replace(tc.name)+".html", html)
	}
	// An error shows the form of the mode that was sent.
	resp := c.post(t, "/requests", uma, url.Values{"target": {"lab/ingress/apps/wiki"}, "ports": {"0"}, "duration": {"8h"}})
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("simple request with a wrong port: %d", resp.StatusCode)
	}
	contains(t, "error in the simple form", string(body), []string{`type="checkbox" name="ports" value="22"> 22 · ssh`, "is not a TCP port", `name="mode" value=""`}, nil)
	resp = c.post(t, "/requests", uma, url.Values{"target": {"lab/site/office"}, "mode": {"advanced"}, "prefixes": {"10.99.0.1"}, "ports": {"22"}, "duration": {"8h"}})
	body, _ = io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("advanced request outside the site: %d", resp.StatusCode)
	}
	contains(t, "error in the advanced form", string(body), []string{"outside the site", `name="mode" value="advanced"`, `name="prefixes" rows="4" required>10.99.0.1</textarea>`, `value="22"`}, nil)
	// A port that is not ticked is not in the request.
	c.expect(t, "request without port 22", c.post(t, "/requests", uma,
		url.Values{"target": {"lab/ingress/apps/wiki"}, "ports": {"443"}, "duration": {"8h"}}), http.StatusSeeOther)
	if req := c.latest(t); !slices.Equal(req.Spec.Ports, []int32{443}) {
		t.Errorf("request %+v", req.Spec)
	}
	// The mode decides what the form shows, not what the server accepts: a site request passes
	// without the mode.
	c.expect(t, "site request", c.post(t, "/requests", uma,
		url.Values{"target": {"lab/site/office"}, "prefixes": {"10.20.30.5"}, "ports": {"3389"}, "duration": {"1h"}}), http.StatusSeeOther)
	// The admin's form merges the ticked ports and the other ports.
	c.expect(t, "admin grant", c.post(t, "/grants", ada, url.Values{"target": {"lab/ingress/apps/wiki"}, "ports": {"443"}, "more_ports": {"8080, 22"},
		"sources": {c.id("uma") + "@"}, "duration": {"8h"}}), http.StatusSeeOther)
	if gs := c.consoleGrants(t); len(gs) != 1 || !slices.Equal(gs[0].Spec.Ports, []int32{22, 443, 8080}) {
		t.Errorf("admin grant %+v", gs)
	}
}

// The grant form carries 5,000 people: every person is in the page to tick, with the filter
// above them.
func TestGrantFormManyPeople(t *testing.T) {
	c := newGrantConsole(t)
	op, _, _ := fakeOperator(t, manyPeople(5000), `"{}"`)
	c.dir = newDirectory(op.URL, tokenFile(t, "tok"))
	html := c.page(t, "/grants/new?target=lab/ingress/apps/wiki", c.admin(t))
	if n := strings.Count(html, `name="sources" value="https://id.example/`); n != 5000 {
		t.Errorf("%d people in the form", n)
	}
	if !strings.Contains(html, `data-filter="people" hidden>`) || len(html) > 2<<20 {
		t.Errorf("no filter, or a page of %d bytes", len(html))
	}
}

// manyPeople is the user list of a Headscale with n people who signed in with the identity
// provider; person 4321 of 5000 is "Zoë Müller-4321".
func manyPeople(n int) string {
	var b strings.Builder
	b.WriteString("[")
	for i := range n {
		if i > 0 {
			b.WriteString(",")
		}
		name := "Staff " + strconv.Itoa(i)
		if i == 4321 {
			name = "Zoë Müller-4321"
		}
		b.WriteString(`{"id":"` + strconv.Itoa(i+1) + `","name":"u` + strconv.Itoa(i) + `","displayName":"` + name + `","email":"u` + strconv.Itoa(i) +
			`@example.com","providerId":"https://id.example/` + strconv.Itoa(100000+i) + `"}`)
	}
	b.WriteString("]")
	return b.String()
}

func hosts(n int, sep string) string {
	var hs []string
	for i := range n {
		hs = append(hs, fmt.Sprintf("10.20.%d.%d", i/250, i%250+1))
	}
	return strings.Join(hs, sep)
}

// A site grant takes up to 512 addresses, separated by commas or line breaks. One with 339 hosts
// for everyone goes through the form, its confirmation and the four-eyes request, and the lists
// fold it.
func TestGrantManyPrefixes(t *testing.T) {
	site := []string{"10.20.0.0/16"}
	if ps, msg := parsePrefixes(hosts(512, "\r\n"), site); len(ps) != 512 || msg != "" {
		t.Fatalf("512 addresses: %d, %q", len(ps), msg)
	}
	if _, msg := parsePrefixes(hosts(513, ","), site); !strings.Contains(msg, "1 to 512") {
		t.Fatalf("513 addresses: %q", msg)
	}
	if ps, _ := parsePrefixes("10.20.0.1,\n10.20.0.2\t10.20.0.0/30 ", site); len(ps) != 3 {
		t.Fatalf("mixed separators: %v", ps)
	}

	c := newRequestConsole(t, true)
	c.permitEveryone(t, true)
	uma, ada, bea := c.as(t, "uma", false), c.as(t, "ada", true), c.as(t, "bea", true)
	form := url.Values{"target": {"lab/site/office"}, "prefixes": {hosts(339, "\r\n")}, "ports": {"5432"}, "sources": {everyone}, "duration": {"8h"}}
	resp := c.post(t, "/grants", ada, form)
	body, _ := io.ReadAll(resp.Body)
	contains(t, "confirmation page", string(body), []string{"<details><summary>339 entries</summary>", "<code>10.20.1.89/32</code>"}, nil)
	hidden := regexp.MustCompile(`name="prefixes" value="([^"]*)"`).FindStringSubmatch(string(body))
	if resp.StatusCode != http.StatusOK || hidden == nil || len(c.requests(t)) != 0 {
		t.Fatalf("confirmation page: %d, %d requests", resp.StatusCode, len(c.requests(t)))
	}
	form.Set("prefixes", html.UnescapeString(hidden[1]))
	form.Set("confirm", "yes")
	c.expect(t, "confirmed", c.post(t, "/grants", ada, form), http.StatusSeeOther)
	req := c.latest(t)
	if len(req.Spec.Target.Prefixes) != 339 {
		t.Fatalf("request names %d prefixes", len(req.Spec.Target.Prefixes))
	}
	contains(t, "requests", c.page(t, "/requests", bea), []string{"<details><summary>339 entries</summary>"}, nil)
	c.expect(t, "approval", c.post(t, "/requests/"+req.Name+"/approve", bea, nil), http.StatusSeeOther)
	if gs := c.consoleGrants(t); len(gs) != 1 || len(gs[0].Spec.Target.Prefixes) != 339 {
		t.Fatalf("grants %+v", gs)
	}
	contains(t, "grants", c.page(t, "/grants", ada), []string{"<details><summary>339 entries</summary>"}, nil)
	c.page(t, "/access", uma)
}
