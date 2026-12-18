package console

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	"tsunaro.io/tailnet-operator/internal/headscale"
)

// newRequestConsole is the grant console whose Headscale knows the user uma and the admins ada,
// bea and cy by the identifiers their sign-ins produce; ulf signs in but is unknown to it.
func newRequestConsole(t *testing.T, fourEyes bool) *testConsole {
	t.Helper()
	c := newGrantConsole(t)
	c.fourEyes = fourEyes
	var users []headscale.User
	for i, sub := range []string{"uma", "ada", "bea", "cy"} {
		users = append(users, headscale.User{ID: string(rune('1' + i)), Name: sub, DisplayName: strings.ToUpper(sub[:1]) + sub[1:] + " Example",
			ProviderID: c.id(sub)})
	}
	raw, _ := json.Marshal(users)
	op, _, _ := fakeOperator(t, string(raw), `"{\"grants\":[{\"src\":[\"autogroup:member\"],\"dst\":[\"tag:db-zeta-1\"],\"ip\":[\"tcp:5432\"]}]}"`)
	c.dir = newDirectory(op.URL, tokenFile(t, "tok"))
	return c
}

func (c *testConsole) id(sub string) string { return providerID(c.idp.srv.URL, sub) }

func (c *testConsole) as(t *testing.T, sub string, admin bool) []*http.Cookie {
	t.Helper()
	group := "users"
	if admin {
		group = "admins"
	}
	resp := c.signIn(t, flow{returnTo: "/"}, map[string]any{"sub": sub, "name": sub, "groups": []string{group}})
	return []*http.Cookie{cookie(resp, sessionCookie)}
}

func (c *testConsole) requests(t *testing.T) []tnv1.TailnetAccessRequest {
	t.Helper()
	var list tnv1.TailnetAccessRequestList
	if err := c.writer.List(context.Background(), &list); err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(list.Items, func(a, b tnv1.TailnetAccessRequest) int { return strings.Compare(a.Name, b.Name) })
	return list.Items
}

// latest is the one request not in seen.
func (c *testConsole) latest(t *testing.T, seen ...string) tnv1.TailnetAccessRequest {
	t.Helper()
	var fresh []tnv1.TailnetAccessRequest
	for _, r := range c.requests(t) {
		if !slices.Contains(seen, r.Name) {
			fresh = append(fresh, r)
		}
	}
	if len(fresh) != 1 {
		t.Fatalf("new requests %+v", fresh)
	}
	return fresh[0]
}

func (c *testConsole) request(t *testing.T, name string) tnv1.TailnetAccessRequest {
	t.Helper()
	var r tnv1.TailnetAccessRequest
	if err := c.writer.Get(context.Background(), client.ObjectKey{Name: name}, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func (c *testConsole) expect(t *testing.T, what string, resp *http.Response, status int) {
	t.Helper()
	if resp.StatusCode != status {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("%s: status %d, want %d\n%s", what, resp.StatusCode, status, body)
	}
}

var wikiForm = url.Values{"target": {"lab/ingress/apps/wiki"}, "ports": {"443"}, "duration": {"8h"}, "description": {"on call"}}

// The approvals a request needs, who may decide it, its history from the audit log and what a
// user may ask for, as pure functions.
func TestRequestRules(t *testing.T) {
	user := tnv1.TailnetAccessRequestSpec{RequestedAs: requestedAsUser, Requester: "u"}
	admin := tnv1.TailnetAccessRequestSpec{RequestedAs: requestedAsAdmin, Requester: "a"}
	for _, tc := range []struct {
		spec     tnv1.TailnetAccessRequestSpec
		fourEyes bool
		want     int
	}{{user, false, 1}, {user, true, 2}, {admin, false, 1}, {admin, true, 1}} {
		if got := approvalsNeeded(tc.spec, tc.fourEyes); got != tc.want {
			t.Errorf("%s, four-eyes %v: %d approvals, want %d", tc.spec.RequestedAs, tc.fourEyes, got, tc.want)
		}
	}
	approved := &tnv1.TailnetAccessRequest{Spec: user}
	for _, tc := range []struct {
		req                 *tnv1.TailnetAccessRequest
		decision, who, role string
		allowed             bool
	}{
		{approved, "approve", "c", roleAdmin, true},
		{approved, "approve", "b", roleAdmin, false}, // approved already
		{approved, "reject", "b", roleAdmin, true},   // an approver may still veto
		{approved, "approve", "u", roleAdmin, false}, // the requester, even as admin
		{approved, "reject", "u", roleAdmin, false},
		{approved, "approve", "c", roleUser, false},
		{approved, "withdraw", "u", roleUser, true},
		{approved, "withdraw", "c", roleAdmin, false}, // only the requester withdraws
		{&tnv1.TailnetAccessRequest{Spec: user, Status: tnv1.TailnetAccessRequestStatus{Phase: phaseRejected}}, "approve", "c", roleAdmin, false},
		{&tnv1.TailnetAccessRequest{Spec: user, Status: tnv1.TailnetAccessRequestStatus{Phase: phaseApproved}}, "withdraw", "u", roleUser, false},
	} {
		if got := refusal(tc.req, tc.decision, tc.who, tc.role, []string{"b"}) == ""; got != tc.allowed {
			t.Errorf("%s by %s (%s) on %s: allowed %v", tc.decision, tc.who, tc.role, phaseOf(tc.req), got)
		}
	}
	// Approvals and decisions come from the audit log, per request and person.
	entry := func(action, req, sub string, min int) auditEntry {
		return auditEntry{Action: action, Actor: &auditActor{Issuer: "https://id", Subject: sub, Name: strings.ToUpper(sub)}, Time: grantNow.Add(time.Duration(min) * time.Minute), Details: map[string]any{"request": req}}
	}
	h := histories([]auditEntry{
		entry("request.create", "r1", "u", 0), entry("request.approve", "r1", "a", 1), entry("request.approve", "r1", "a", 2),
		entry("request.approve", "r2", "c", 3), entry("grant.revoke", "r1", "c", 4), entry("request.approve", "r1", "b", 5),
		entry("grant.create", "r1", "b", 6), {Action: actionBroken, Details: map[string]any{"break": "x"}},
		entry("request.reject", "r2", "d", 7),
		// A rejection that failed, the last approval, then somebody closes the request.
		entry("request.reject", "r3", "d", 8), entry("request.approve", "r3", "a", 9), entry("grant.create", "r3", "b", 10),
		entry("request.close", "r3", "a", 11),
	})
	if got := h["r1"]; !slices.Equal(got.approvers(), []string{"https://id/a", "https://id/b"}) || got.Approvals[0].At != grantNow.Add(time.Minute) ||
		got.Granted == nil || got.Granted.ID != "https://id/b" || got.Granted.Name != "B" || got.Decided != nil {
		t.Errorf("history r1 %+v", got)
	}
	if got := h["r2"]; !slices.Equal(got.approvers(), []string{"https://id/c"}) || got.Granted != nil || got.Decided == nil || got.Decided.ID != "https://id/d" {
		t.Errorf("history r2 %+v", got)
	}
	// Closing does not hide the last approver, and does not count as an approval.
	if got := h["r3"]; !slices.Equal(got.approvers(), []string{"https://id/a"}) || got.Granted == nil || got.Granted.ID != "https://id/b" ||
		got.Decided == nil || got.Decided.ID != "https://id/a" || got.Decided.At != grantNow.Add(11*time.Minute) {
		t.Errorf("history r3 %+v", got)
	}
	// A grant carries the change of the request it names.
	create := &tnv1.TailnetAccessRequest{ObjectMeta: metav1.ObjectMeta{Name: "request-abc"}, Spec: tnv1.TailnetAccessRequestSpec{Action: "Create"}}
	extend := &tnv1.TailnetAccessRequest{ObjectMeta: metav1.ObjectMeta{Name: "request-def"}, Spec: tnv1.TailnetAccessRequestSpec{Action: "Extend", GrantName: "console-abc"}}
	grant := func(name string, ann ...string) *tnv1.TailnetGrant {
		g := &tnv1.TailnetGrant{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{managedByLabel: managedBy}, Annotations: map[string]string{}}}
		for i := 0; i < len(ann); i += 2 {
			g.Annotations[ann[i]] = ann[i+1]
		}
		return g
	}
	for _, tc := range []struct {
		req  *tnv1.TailnetAccessRequest
		g    *tnv1.TailnetGrant
		want bool
	}{
		{create, nil, false},
		{create, grant("console-abc", requestAnnotation, "request-abc"), true},
		{create, grant("console-abc", requestAnnotation, "request-xyz"), false},
		{create, grant("console-xyz", requestAnnotation, "request-abc"), false},
		{create, &tnv1.TailnetGrant{ObjectMeta: metav1.ObjectMeta{Name: "console-abc", Annotations: map[string]string{requestAnnotation: "request-abc"}}}, false},
		{extend, grant("console-abc", requestAnnotation, "request-abc"), false},
		{extend, grant("console-abc", requestAnnotation, "request-abc", extendedByAnnotation, "request-def"), true},
		{extend, grant("console-abc", extendedByAnnotation, "request-later"), false},
	} {
		if got := applied(tc.req, tc.g); got != tc.want {
			t.Errorf("%s on %+v: applied %v", tc.req.Name, tc.g, got)
		}
	}
	opts := []grantTailnet{{Name: "a", Recipients: []grantRecipient{{"u@", "U", "person"}, {"group:x", "group:x", "group"}}}, {Name: "b", Recipients: []grantRecipient{{"v@", "V", "person"}}}}
	if got := userOptions(opts, "u@"); len(got) != 1 || got[0].Name != "a" || !slices.Equal(got[0].Recipients, []grantRecipient{{"u@", "U", "person"}}) {
		t.Errorf("user options %+v", got)
	}
	g := &tnv1.TailnetGrant{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{managedByLabel: managedBy}},
		Spec: tnv1.TailnetGrantSpec{TailnetRef: tnv1.TailnetRef{Name: "a"}, Sources: []string{"u@", "w@"}}}
	if extendable(g, "a", "u", true) || !extendable(g, "a", "u", false) || extendable(g, "b", "u", false) {
		t.Error("a user extends only a grant naming them alone")
	}
	g.Spec.Sources = []string{"u@"}
	if !extendable(g, "a", "u", true) {
		t.Error("own grant not extendable")
	}
	g.Labels = nil
	if extendable(g, "a", "u", false) {
		t.Error("grant from Git extendable")
	}
}

// A user's request with four-eyes approval off: one admin decides it.
func TestUserRequestLifecycle(t *testing.T) {
	c := newRequestConsole(t, false)
	uma, ada, bea := c.as(t, "uma", false), c.as(t, "ada", true), c.as(t, "bea", true)
	// The recipient is the requester whatever the form says.
	forged := url.Values{}
	for k, v := range wikiForm {
		forged[k] = v
	}
	forged["sources"] = []string{"group:staff"}
	resp := c.post(t, "/requests", uma, forged)
	c.expect(t, "request", resp, http.StatusSeeOther)
	req := c.latest(t)
	if got := resp.Header.Get("Location"); got != "/requests#"+req.Name {
		t.Errorf("new request location = %q", got)
	}
	if page := c.page(t, "/requests", uma); !strings.Contains(page, `id="`+req.Name+`"`) || strings.Contains(page, `class="record__details" open`) || strings.Contains(page, `/approve"`) {
		t.Error("simple requester view lacks the selected request, expands details or offers approval")
	}
	if page := c.page(t, "/requests?view=advanced", ada); !strings.Contains(page, `class="record__details" open`) || !strings.Contains(page, `/approve?view=advanced"`) {
		t.Error("advanced review does not expand details or keep the view on approval")
	}
	if req.Spec.Action != "Create" || req.Spec.Requester != c.id("uma") || req.Spec.RequestedAs != requestedAsUser ||
		!slices.Equal(req.Spec.Sources, []string{c.id("uma") + "@"}) || req.Spec.Target.Tag != "tag:wiki" || req.Spec.Duration != "8h" ||
		phaseOf(&req) != phasePending || !strings.HasPrefix(req.Name, "request-") || len(req.Name) != len("request-")+10 {
		t.Fatalf("request %+v", req)
	}
	if len(c.consoleGrants(t)) != 0 {
		t.Fatal("grant before approval")
	}
	// A user does not decide; nobody decides their own request.
	c.expect(t, "user approves", c.post(t, "/requests/"+req.Name+"/approve", uma, nil), http.StatusForbidden)
	// The duration counts from the approval.
	approvedAt := grantNow.Add(time.Hour)
	c.now = func() time.Time { return approvedAt }
	c.audit.now = c.now
	approved := c.post(t, "/requests/"+req.Name+"/approve?view=advanced", ada, nil)
	c.expect(t, "approve", approved, http.StatusSeeOther)
	if got := approved.Header.Get("Location"); got != "/requests?view=advanced#"+req.Name {
		t.Errorf("decision location = %q", got)
	}
	grantName := "console-" + strings.TrimPrefix(req.Name, "request-")
	g := c.grant(t, grantName)
	if !g.Spec.ExpiresAt.Time.Equal(approvedAt.Add(8*time.Hour)) || !slices.Equal(g.Spec.Sources, []string{c.id("uma") + "@"}) ||
		g.Labels[managedByLabel] != managedBy || g.Annotations[requestAnnotation] != req.Name || g.Spec.Description != "on call" {
		t.Fatalf("grant %+v", g)
	}
	req = c.request(t, req.Name)
	if req.Status.Phase != phaseApproved || req.Status.GrantName != grantName || !req.Status.DecidedAt.Time.Equal(approvedAt) {
		t.Fatalf("status %+v", req.Status)
	}
	c.namesNobody(t, req, "ada")
	c.expect(t, "approve again", c.post(t, "/requests/"+req.Name+"/approve", bea, nil), http.StatusConflict)

	// uma asks to extend her own grant; one rejection ends it.
	c.expect(t, "extend request", c.post(t, "/grants/"+grantName+"/request", uma, url.Values{"duration": {"7d"}}), http.StatusSeeOther)
	ext := c.latest(t, req.Name)
	if ext.Spec.Action != "Extend" || ext.Spec.GrantName != grantName || ext.Spec.Target != nil {
		t.Fatalf("extension %+v", ext.Spec)
	}
	c.expect(t, "reject", c.post(t, "/requests/"+ext.Name+"/reject", bea, nil), http.StatusSeeOther)
	if r := c.request(t, ext.Name); r.Status.Phase != phaseRejected || r.Status.DecidedAt == nil {
		t.Fatalf("rejected %+v", r.Status)
	} else {
		c.namesNobody(t, r, "bea")
	}
	c.expect(t, "approve rejected", c.post(t, "/requests/"+ext.Name+"/approve", ada, nil), http.StatusConflict)
	// uma withdraws, which nobody else may.
	c.expect(t, "extend request", c.post(t, "/grants/"+grantName+"/request", uma, url.Values{"duration": {"7d"}}), http.StatusSeeOther)
	wd := c.latest(t, req.Name, ext.Name)
	ulf := c.as(t, "ulf", false)
	c.expect(t, "foreign withdraw", c.post(t, "/requests/"+wd.Name+"/withdraw", ulf, nil), http.StatusNotFound)
	c.expect(t, "admin withdraws", c.post(t, "/requests/"+wd.Name+"/withdraw", ada, nil), http.StatusConflict)
	c.expect(t, "withdraw", c.post(t, "/requests/"+wd.Name+"/withdraw", uma, nil), http.StatusSeeOther)
	if r := c.request(t, wd.Name); r.Status.Phase != phaseWithdrawn {
		t.Fatalf("withdrawn %+v", r.Status)
	}
	c.expect(t, "extend request", c.post(t, "/grants/"+grantName+"/request", uma, url.Values{"duration": {"7d"}}), http.StatusSeeOther)
	ok := c.latest(t, req.Name, ext.Name, wd.Name)
	c.expect(t, "approve extension", c.post(t, "/requests/"+ok.Name+"/approve", ada, nil), http.StatusSeeOther)
	if g := c.grant(t, grantName); !g.Spec.ExpiresAt.Time.Equal(approvedAt.Add(7*24*time.Hour)) || g.Annotations[extendedByAnnotation] != ok.Name ||
		g.Annotations[requestAnnotation] != req.Name {
		t.Fatalf("extended %+v", g.ObjectMeta.Annotations)
	}
	// No extension of a grant from Git or of a grant naming somebody else.
	c.expect(t, "extend from-git", c.post(t, "/grants/from-git/request", uma, url.Values{"duration": {"7d"}}), http.StatusForbidden)
	c.expect(t, "extend foreign", c.post(t, "/grants/"+grantName+"/request", ulf, url.Values{"duration": {"7d"}}), http.StatusForbidden)
	// A person the tailnet's Headscale does not know is offered nothing.
	c.expect(t, "unknown user", c.post(t, "/requests", ulf, wikiForm), http.StatusBadRequest)
	// A user sees only their own requests.
	body := func(cookies []*http.Cookie) string {
		resp := c.do(t, http.MethodGet, "/requests", cookies)
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	if page := body(ulf); strings.Contains(page, req.Name) || !strings.Contains(page, "No request yet") {
		t.Errorf("ulf sees uma's request:\n%s", page)
	}
	if page := body(uma); !strings.Contains(page, req.Name) || !strings.Contains(page, grantName) || !strings.Contains(page, "Ask to extend") {
		t.Errorf("uma's page lacks her request or grant:\n%s", page)
	}
	if page := body(ada); !strings.Contains(page, req.Name) || !strings.Contains(page, "Uma Example") {
		t.Errorf("admin page lacks the request:\n%s", page)
	}
	st := c.audit.state(context.Background())
	want := []string{"request.create", "grant.create", "request.create", "request.reject", "request.create", "request.withdraw", "request.create", "grant.extend"}
	if got := actions(st); !slices.Equal(got, want) || len(st.Breaks) > 0 {
		t.Fatalf("audit %q, breaks %q", got, st.Breaks)
	}
	create := st.Entries[1]
	if create.Grant != grantName || create.Actor.Subject != "ada" || create.Details["requester"] != c.id("uma") ||
		!slices.Equal(anyStrings(create.Details["approvers"]), []string{c.id("ada")}) || create.Details["request"] != req.Name ||
		create.Details["expiresAt"] != "2026-11-27T22:00:00Z" {
		t.Errorf("grant.create entry %+v", create)
	}
	if e := st.Entries[0]; e.Actor.Subject != "uma" || e.Grant != grantName || e.Details["requestedAs"] != requestedAsUser || e.Details["duration"] != "8h" {
		t.Errorf("request.create entry %+v", e)
	}
}

// namesNobody fails when the stored request carries the identifier of one of subs.
func (c *testConsole) namesNobody(t *testing.T, req tnv1.TailnetAccessRequest, subs ...string) {
	t.Helper()
	raw, _ := json.Marshal(req)
	for _, sub := range subs {
		if strings.Contains(string(raw), c.id(sub)) {
			t.Errorf("request %s names %s:\n%s", req.Name, sub, raw)
		}
	}
}

func anyStrings(v any) []string {
	var out []string
	if list, ok := v.([]any); ok {
		for _, s := range list {
			out = append(out, s.(string))
		}
	}
	return out
}

// Four-eyes approval on: two different admins approve a user's request, and the pages say so.
func TestFourEyes(t *testing.T) {
	c := newRequestConsole(t, true)
	uma, ada, bea := c.as(t, "uma", false), c.as(t, "ada", true), c.as(t, "bea", true)
	c.expect(t, "request", c.post(t, "/requests", uma, wikiForm), http.StatusSeeOther)
	req := c.latest(t)
	c.expect(t, "first approval", c.post(t, "/requests/"+req.Name+"/approve", ada, nil), http.StatusSeeOther)
	// A partial approval is in the audit log alone.
	if r := c.request(t, req.Name); r.Status != (tnv1.TailnetAccessRequestStatus{}) || r.ResourceVersion != req.ResourceVersion || len(c.consoleGrants(t)) != 0 {
		t.Fatalf("after one approval: %+v", r.Status)
	}
	c.expect(t, "same admin again", c.post(t, "/requests/"+req.Name+"/approve", ada, nil), http.StatusConflict)
	c.expect(t, "second approval", c.post(t, "/requests/"+req.Name+"/approve", bea, nil), http.StatusSeeOther)
	if r := c.request(t, req.Name); r.Status.Phase != phaseApproved || len(c.consoleGrants(t)) != 1 {
		t.Fatalf("after two approvals: %+v", r.Status)
	} else {
		c.namesNobody(t, r, "ada", "bea")
	}
	// An admin's new grant and extension become requests another admin approves.
	admin := url.Values{"sources": {c.id("bea") + "@"}}
	for k, v := range wikiForm {
		admin[k] = v
	}
	c.expect(t, "admin grant", c.post(t, "/grants", ada, admin), http.StatusSeeOther)
	own := c.latest(t, req.Name)
	if own.Spec.RequestedAs != requestedAsAdmin || !slices.Equal(own.Spec.Sources, []string{c.id("bea") + "@"}) || len(c.consoleGrants(t)) != 1 {
		t.Fatalf("admin request %+v", own.Spec)
	}
	c.expect(t, "own approval", c.post(t, "/requests/"+own.Name+"/approve", ada, nil), http.StatusConflict)
	c.expect(t, "other admin", c.post(t, "/requests/"+own.Name+"/approve", bea, nil), http.StatusSeeOther)
	grantName := "console-" + strings.TrimPrefix(own.Name, "request-")
	if g := c.grant(t, grantName); !slices.Equal(g.Spec.Sources, []string{c.id("bea") + "@"}) {
		t.Fatalf("admin grant %+v", g.Spec)
	}
	c.expect(t, "admin extend", c.post(t, "/grants/"+grantName+"/extend", ada, url.Values{"duration": {"30d"}}), http.StatusSeeOther)
	ext := c.latest(t, req.Name, own.Name)
	if ext.Spec.Action != "Extend" || ext.Spec.RequestedAs != requestedAsAdmin || !c.grant(t, grantName).Spec.ExpiresAt.Time.Equal(grantNow.Add(8*time.Hour)) {
		t.Fatalf("extension %+v", ext.Spec)
	}
	// Revoking acts at once.
	c.expect(t, "revoke", c.post(t, "/grants/"+grantName+"/revoke", ada, nil), http.StatusSeeOther)
	if g := c.grant(t, grantName); !g.Spec.ExpiresAt.Time.Equal(grantNow) {
		t.Fatalf("revoked to %v", g.Spec.ExpiresAt)
	}
	// The setting at decision time counts.
	c.fourEyes = false
	c.expect(t, "request", c.post(t, "/requests", uma, wikiForm), http.StatusSeeOther)
	late := c.latest(t, req.Name, own.Name, ext.Name)
	c.fourEyes = true
	c.expect(t, "approval", c.post(t, "/requests/"+late.Name+"/approve", ada, nil), http.StatusSeeOther)
	if r := c.request(t, late.Name); phaseOf(&r) != phasePending {
		t.Fatalf("switched on later: %+v", r.Status)
	}
	// The notice on the request and grant pages, and who must approve a request.
	get := func(path string, who []*http.Cookie) string {
		b, _ := io.ReadAll(c.do(t, http.MethodGet, path, who).Body)
		return string(b)
	}
	for _, path := range []string{"/requests", "/grants", "/grants/new", "/requests/new"} {
		if !strings.Contains(get(path, ada), "With only one admin, nothing can be approved.") {
			t.Errorf("%s lacks the four-eyes notice", path)
		}
	}
	for _, tc := range []struct {
		who      []*http.Cookie
		fourEyes bool
		want     string
	}{{uma, true, "pending until two admins approve it."}, {ada, true, "pending until another admin approves it."},
		{uma, false, "pending until an admin approves it."}, {ada, false, "pending until another admin approves it."}} {
		c.fourEyes = tc.fourEyes
		if page := get("/requests/new", tc.who); !strings.Contains(page, tc.want) ||
			strings.Contains(page, "With only one admin") != tc.fourEyes {
			t.Errorf("request form, four-eyes %v, lacks %q or shows the notice wrongly", tc.fourEyes, tc.want)
		}
	}
	c.fourEyes = true
	st := c.audit.state(context.Background())
	want := []string{"request.create", "request.approve", "grant.create", "request.create", "grant.create", "request.create", "grant.revoke", "request.create", "request.approve"}
	if got := actions(st); !slices.Equal(got, want) {
		t.Fatalf("audit %q", got)
	}
	if e := st.Entries[2]; !slices.Equal(anyStrings(e.Details["approvers"]), []string{c.id("ada"), c.id("bea")}) || e.Actor.Subject != "bea" {
		t.Errorf("grant.create entry %+v", e)
	}
}

// Review order and counts belong to the signed-in admin, not to the Tailnet.
func TestRequestTriage(t *testing.T) {
	c := newRequestConsole(t, true)
	uma, ada, bea := c.as(t, "uma", false), c.as(t, "ada", true), c.as(t, "bea", true)
	for _, name := range []string{"a-decided", "b-own", "c-veto", "d-review"} {
		req := &tnv1.TailnetAccessRequest{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: tnv1.TailnetAccessRequestSpec{
			Action: "Create", TailnetRef: tnv1.TailnetRef{Name: "lab"}, Requester: c.id("uma"), RequestedAs: requestedAsUser,
		}}
		if name == "b-own" {
			req.Spec.Requester, req.Spec.RequestedAs = c.id("ada"), requestedAsAdmin
		}
		if err := c.writer.Create(context.Background(), req); err != nil {
			t.Fatal(err)
		}
	}
	c.expect(t, "reject", c.post(t, "/requests/a-decided/reject", ada, nil), http.StatusSeeOther)
	c.expect(t, "partial approval", c.post(t, "/requests/c-veto/approve", ada, nil), http.StatusSeeOther)
	all := c.page(t, "/requests", ada)
	contains(t, "all requests", all, []string{"Needs my decision (1)", "You already approved.", "This is your request.",
		`action="/requests/c-veto/reject"`, `action="/requests/b-own/withdraw"`}, []string{`action="/requests/c-veto/approve"`, `action="/requests/b-own/reject"`})
	last := -1
	for _, name := range []string{"d-review", "c-veto", "b-own", "a-decided"} {
		i := strings.Index(all, `id="`+name+`"`)
		if i <= last {
			t.Fatalf("%s missing or out of triage order", name)
		}
		last = i
	}
	const queue = "/requests?view=advanced&filter=decision"
	contains(t, "advanced queue", c.page(t, queue, ada), []string{`id="d-review"`, `href="/requests?filter=decision">Simple`,
		`href="/requests?view=advanced">All requests`, `class="record__details" open`, `data-live="notify"`,
		`href="/requests?view=advanced&amp;filter=decision">Reload the page`, `action="/requests/d-review/approve?view=advanced&amp;filter=decision"`}, []string{`id="c-veto"`, `id="b-own"`, `id="a-decided"`})
	contains(t, "other admin", c.page(t, queue, bea), []string{"Needs my decision (3)", `id="b-own"`, `id="c-veto"`}, nil)
	contains(t, "user ignores admin filter", c.page(t, queue, uma), []string{`id="c-veto"`, "Waiting for another admin."},
		[]string{"Needs my decision", `id="b-own"`, "Ada Example", c.id("ada")})
	reply := c.post(t, "/requests/d-review/approve?view=advanced&filter=decision", ada, nil)
	c.expect(t, "approve remaining", reply, http.StatusSeeOther)
	if got := reply.Header.Get("Location"); got != "/requests?view=advanced&filter=decision" {
		t.Fatalf("left decision queue: %s", got)
	}
	contains(t, "empty queue", c.page(t, queue, ada), []string{"Needs my decision (0)", "No request needs your decision."}, nil)
}

// The last approval checks the current state, and a retry finds its own grant.
func TestApprovalRecheck(t *testing.T) {
	c := newRequestConsole(t, false)
	uma, ada := c.as(t, "uma", false), c.as(t, "ada", true)
	c.expect(t, "request", c.post(t, "/requests", uma, wikiForm), http.StatusSeeOther)
	req := c.latest(t)
	var in tnv1.TailnetIngress
	if err := c.writer.Get(context.Background(), client.ObjectKey{Namespace: "apps", Name: "wiki"}, &in); err != nil {
		t.Fatal(err)
	}
	if err := c.writer.Delete(context.Background(), &in); err != nil {
		t.Fatal(err)
	}
	c.expect(t, "target gone", c.post(t, "/requests/"+req.Name+"/approve", ada, nil), http.StatusConflict)
	if r := c.request(t, req.Name); r.Status.Phase != "" || len(c.consoleGrants(t)) != 0 {
		t.Fatalf("changed although stale: %+v", r.Status)
	}
	// A site request whose grant was written, the request not closed (half a success).
	site := url.Values{"target": {"lab/site/office"}, "prefixes": {"10.20.30.5"}, "ports": {"3389"}, "duration": {"1h"}}
	c.expect(t, "site request", c.post(t, "/requests", uma, site), http.StatusSeeOther)
	sr := c.latest(t, req.Name)
	name := "console-" + strings.TrimPrefix(sr.Name, "request-")
	pre := &tnv1.TailnetGrant{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{managedByLabel: managedBy},
		Annotations: map[string]string{requestAnnotation: sr.Name}}, Spec: tnv1.TailnetGrantSpec{TailnetRef: tnv1.TailnetRef{Name: "lab"},
		Sources: []string{c.id("uma") + "@"}, Target: tnv1.GrantTarget{Prefixes: []tnv1.GatewayPrefix{"10.20.30.5/32"}}, Ports: []int32{3389}}}
	if err := c.writer.Create(context.Background(), pre); err != nil {
		t.Fatal(err)
	}
	page := func() string {
		b, _ := io.ReadAll(c.do(t, http.MethodGet, "/requests", ada).Body)
		return string(b)
	}
	if p := page(); !strings.Contains(p, "Approve to close this request") || strings.Contains(p, "/requests/"+sr.Name+"/reject") {
		t.Errorf("written request offers a rejection:\n%s", p)
	}
	c.expect(t, "reject written", c.post(t, "/requests/"+sr.Name+"/reject", ada, nil), http.StatusConflict)
	c.expect(t, "withdraw written", c.post(t, "/requests/"+sr.Name+"/withdraw", uma, nil), http.StatusConflict)
	before := c.grant(t, name).ResourceVersion
	c.expect(t, "close", c.post(t, "/requests/"+sr.Name+"/approve", ada, nil), http.StatusSeeOther)
	if r := c.request(t, sr.Name); r.Status.Phase != phaseApproved || r.Status.GrantName != name || c.grant(t, name).ResourceVersion != before {
		t.Fatalf("close %+v", r.Status)
	}
	// The same for an extension; a later extension makes it an open request again.
	extendOf := func(seen ...string) tnv1.TailnetAccessRequest {
		c.expect(t, "extend request", c.post(t, "/grants/"+name+"/request", uma, url.Values{"duration": {"7d"}}), http.StatusSeeOther)
		return c.latest(t, seen...)
	}
	half := extendOf(req.Name, sr.Name)
	g := c.grant(t, name)
	g.Annotations[extendedByAnnotation] = half.Name
	if err := c.writer.Update(context.Background(), g); err != nil {
		t.Fatal(err)
	}
	c.expect(t, "reject written extension", c.post(t, "/requests/"+half.Name+"/reject", ada, nil), http.StatusConflict)
	later := extendOf(req.Name, sr.Name, half.Name)
	c.expect(t, "approve later", c.post(t, "/requests/"+later.Name+"/approve", ada, nil), http.StatusSeeOther)
	c.expect(t, "reject overtaken", c.post(t, "/requests/"+half.Name+"/reject", ada, nil), http.StatusSeeOther)
	st := c.audit.state(context.Background())
	if got := actions(st); !slices.Equal(got, []string{"request.create", "request.create", "request.close", "request.create", "request.create",
		"grant.extend", "request.reject"}) {
		t.Errorf("audit %q", got)
	}
	// A grant of that name from somebody else is not taken over.
	c.expect(t, "site request", c.post(t, "/requests", uma, site), http.StatusSeeOther)
	other := c.latest(t, req.Name, sr.Name, half.Name, later.Name)
	if err := c.writer.Create(context.Background(), &tnv1.TailnetGrant{ObjectMeta: metav1.ObjectMeta{Name: "console-" + strings.TrimPrefix(other.Name, "request-")},
		Spec: pre.Spec}); err != nil {
		t.Fatal(err)
	}
	c.expect(t, "foreign grant", c.post(t, "/requests/"+other.Name+"/approve", ada, nil), http.StatusBadGateway)
	if r := c.request(t, other.Name); r.Status.Phase != "" {
		t.Fatalf("closed over a foreign grant: %+v", r.Status)
	}
	// An extension of a grant that is gone.
	c.expect(t, "extend request", c.post(t, "/grants/"+name+"/request", uma, url.Values{"duration": {"7d"}}), http.StatusSeeOther)
	ext := c.latest(t, req.Name, sr.Name, half.Name, later.Name, other.Name)
	if err := c.writer.Delete(context.Background(), pre); err != nil {
		t.Fatal(err)
	}
	c.expect(t, "grant gone", c.post(t, "/requests/"+ext.Name+"/approve", ada, nil), http.StatusConflict)
}

// A real half success: the last approval writes the grant, its status write fails once. The
// request then only closes, and admins still see every approver.
func TestHalfSuccess(t *testing.T) {
	c := newRequestConsole(t, true)
	fail := true
	c.writer = interceptor.NewClient(c.writer.(client.WithWatch), interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, cl client.Client, _ string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			if _, ok := obj.(*tnv1.TailnetAccessRequest); ok && fail {
				fail = false
				return errors.New("status write lost")
			}
			return cl.Status().Update(ctx, obj, opts...)
		}})
	uma, ada, bea, cy := c.as(t, "uma", false), c.as(t, "ada", true), c.as(t, "bea", true), c.as(t, "cy", true)
	c.expect(t, "request", c.post(t, "/requests", uma, wikiForm), http.StatusSeeOther)
	req := c.latest(t)
	path := "/requests/" + req.Name
	c.expect(t, "first approval", c.post(t, path+"/approve", ada, nil), http.StatusSeeOther)
	c.expect(t, "last approval", c.post(t, path+"/approve", bea, nil), http.StatusBadGateway)
	if r := c.request(t, req.Name); phaseOf(&r) != phasePending || len(c.consoleGrants(t)) != 1 {
		t.Fatalf("half success: %+v, %d grants", r.Status, len(c.consoleGrants(t)))
	}
	page := func() string {
		b, _ := io.ReadAll(c.do(t, http.MethodGet, "/requests", cy).Body)
		return string(b)
	}
	contains(t, "previous approver may close", c.page(t, "/requests?filter=decision", ada),
		[]string{"Needs my decision (1)", "Approve to close this request", path + "/approve"}, []string{path + "/reject"})
	contains(t, "requester waits for closure", c.page(t, "/requests?view=advanced", uma),
		[]string{"Another admin must close this request."}, []string{"Approve to close", path + "/withdraw", "Ada Example", "Bea Example"})
	for _, want := range []string{"Approve to close this request", "approved by Ada Example", "approved by Bea Example"} {
		if p := page(); !strings.Contains(p, want) {
			t.Errorf("half done page lacks %q:\n%s", want, p)
		}
	}
	c.expect(t, "reject", c.post(t, path+"/reject", cy, nil), http.StatusConflict)
	c.expect(t, "withdraw", c.post(t, path+"/withdraw", uma, nil), http.StatusConflict)
	grant := c.consoleGrants(t)[0]
	c.expect(t, "close", c.post(t, path+"/approve", ada, nil), http.StatusSeeOther)
	if r := c.request(t, req.Name); r.Status.Phase != phaseApproved || r.Status.GrantName != grant.Name ||
		c.grant(t, grant.Name).ResourceVersion != grant.ResourceVersion {
		t.Fatalf("closed: %+v", r.Status)
	}
	for _, want := range []string{"approved by Ada Example", "approved by Bea Example", "closed by Ada Example"} {
		if p := page(); !strings.Contains(p, want) {
			t.Errorf("closed page lacks %q:\n%s", want, p)
		}
	}
	if got := actions(c.audit.state(context.Background())); !slices.Equal(got, []string{"request.create", "request.approve", "grant.create", actionFailed, "request.close"}) {
		t.Errorf("audit %q", got)
	}
}

// A sign-in without issuer and subject decides nothing.
func TestDecisionWithoutIdentity(t *testing.T) {
	c := newRequestConsole(t, false)
	c.expect(t, "request", c.post(t, "/requests", c.as(t, "uma", false), wikiForm), http.StatusSeeOther)
	req := c.latest(t)
	anon := c.as(t, "", true)
	contains(t, "no identity", c.page(t, "/requests", anon), []string{"Needs my decision (0)"},
		[]string{"action=\"/requests/" + req.Name + "/approve", "action=\"/requests/" + req.Name + "/reject"})
	entries := len(c.audit.state(context.Background()).Entries)
	c.expect(t, "approve", c.post(t, "/requests/"+req.Name+"/approve", anon, nil), http.StatusForbidden)
	if r := c.request(t, req.Name); r.Status != (tnv1.TailnetAccessRequestStatus{}) || len(c.audit.state(context.Background()).Entries) != entries {
		t.Fatalf("decided without identity: %+v", r.Status)
	}
}

// The metrics name Tailnets, never persons, and the break count follows the check.
func TestConsoleMetrics(t *testing.T) {
	if newTestConsole(t, nil).MetricsHandler() != nil {
		t.Fatal("metrics without access management")
	}
	c := newRequestConsole(t, false)
	c.expect(t, "request", c.post(t, "/requests", c.as(t, "uma", false), wikiForm), http.StatusSeeOther)
	scrape := func() string {
		rec := httptest.NewRecorder()
		c.MetricsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		return rec.Body.String()
	}
	c.CheckAudit(context.Background())
	out := scrape()
	if !strings.Contains(out, `tailnet_console_access_requests_pending{tailnet="lab"} 1`) || !strings.Contains(out, "tailnet_console_audit_chain_breaks 0") ||
		strings.Contains(out, "uma") || strings.Contains(out, c.idp.srv.URL) {
		t.Fatalf("metrics:\n%s", out)
	}
	raw, err := os.ReadFile(c.audit.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.audit.path, []byte(strings.Replace(string(raw), "8h", "9h", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	c.audit.ready = false
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.WatchAudit(ctx, time.Millisecond); close(done) }()
	for deadline := time.Now().Add(5 * time.Second); c.breaks.Load() == 0 && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if out := scrape(); !strings.Contains(out, "tailnet_console_audit_chain_breaks 1") {
		t.Fatalf("break not counted:\n%s", out)
	}
}

// A grant for everyone and the requests: a user's request names the user alone, a user's request
// for everyone is not approved, and under four-eyes approval the confirmed grant of an admin is a
// request that needs the Tailnet's permission when it is approved.
func TestRequestsForEveryone(t *testing.T) {
	c := newRequestConsole(t, false)
	c.permitEveryone(t, true)
	uma, ada, bea := c.as(t, "uma", false), c.as(t, "ada", true), c.as(t, "bea", true)
	form := url.Values{"target": wikiForm["target"], "ports": wikiForm["ports"], "duration": wikiForm["duration"], "sources": {everyone}}
	c.expect(t, "user request", c.post(t, "/requests", uma, form), http.StatusSeeOther)
	own := c.latest(t)
	if !slices.Equal(own.Spec.Sources, []string{c.id("uma") + "@"}) {
		t.Fatalf("user request names %q", own.Spec.Sources)
	}
	// The request form offers everyone to nobody, not to an admin either.
	for _, who := range [][]*http.Cookie{uma, ada} {
		if strings.Contains(c.page(t, "/requests/new?mode=advanced&target=lab/ingress/apps/wiki", who), everyone) {
			t.Error("request form offers everyone")
		}
	}
	// A user's request for everyone, as kubectl could write it, is not approved.
	forged := own.Spec
	forged.Sources = []string{everyone}
	if err := c.writer.Create(context.Background(), &tnv1.TailnetAccessRequest{ObjectMeta: metav1.ObjectMeta{Name: "request-forged"}, Spec: forged}); err != nil {
		t.Fatal(err)
	}
	c.expect(t, "user request for everyone", c.post(t, "/requests/request-forged/approve", ada, nil), http.StatusConflict)
	if len(c.consoleGrants(t)) != 0 {
		t.Fatal("grant for everyone from a user's request")
	}

	// Four-eyes approval: the first POST asks, the confirmed one makes a request, another admin approves it.
	c.fourEyes = true
	resp := c.post(t, "/grants", ada, form)
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Request grant for everyone") || len(c.requests(t)) != 2 {
		t.Fatalf("confirmation page: %d, %d requests", resp.StatusCode, len(c.requests(t)))
	}
	form.Set("confirm", "yes")
	c.expect(t, "confirmed", c.post(t, "/grants", ada, form), http.StatusSeeOther)
	req := c.latest(t, own.Name, "request-forged")
	if req.Spec.RequestedAs != requestedAsAdmin || !slices.Equal(req.Spec.Sources, []string{everyone}) || len(c.consoleGrants(t)) != 0 {
		t.Fatalf("admin request %+v", req.Spec)
	}
	contains(t, "request list", c.page(t, "/requests", bea), []string{`Everyone signed in<span class="target__name">autogroup:member</span>`}, nil)
	c.expect(t, "approval", c.post(t, "/requests/"+req.Name+"/approve", bea, nil), http.StatusSeeOther)
	if gs := c.consoleGrants(t); len(gs) != 1 || !slices.Equal(gs[0].Spec.Sources, []string{everyone}) {
		t.Fatalf("grants %+v", gs)
	}
	// The permission taken back before the approval: the request is no longer valid.
	c.expect(t, "second request", c.post(t, "/grants", ada, form), http.StatusSeeOther)
	late := c.latest(t, own.Name, "request-forged", req.Name)
	c.permitEveryone(t, false)
	c.expect(t, "approval without permission", c.post(t, "/requests/"+late.Name+"/approve", bea, nil), http.StatusConflict)
	if r := c.request(t, late.Name); r.Status.Phase != "" || len(c.consoleGrants(t)) != 1 {
		t.Fatalf("approved without permission: %+v", r.Status)
	}
}

// limitedConsole is the request console with the limits of one person set. Its writer stamps a
// new request with the console's time, as the API server does; forward moves that time on.
func limitedConsole(t *testing.T, fourEyes bool, open, rate int) (c *testConsole, forward func(time.Duration)) {
	t.Helper()
	c = newRequestConsole(t, fourEyes)
	c.limitOpen, c.limitRate = open, rate
	now := grantNow
	c.now = func() time.Time { return now }
	c.audit.now = c.now
	c.writer = interceptor.NewClient(c.writer.(client.WithWatch), interceptor.Funcs{
		Create: func(ctx context.Context, w client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, ok := obj.(*tnv1.TailnetAccessRequest); ok {
				obj.SetCreationTimestamp(metav1.NewTime(now))
			}
			return w.Create(ctx, obj, opts...)
		}})
	return c, func(d time.Duration) { now = now.Add(d) }
}

// refusedAtLimit posts a request that must come back with 429 and leave neither an object nor
// an audit entry.
func (c *testConsole) refusedAtLimit(t *testing.T, what, target string, cookies []*http.Cookie, form url.Values) {
	t.Helper()
	objects, entries := len(c.requests(t)), len(c.audit.state(context.Background()).Entries)
	c.expect(t, what, c.post(t, target, cookies, form), http.StatusTooManyRequests)
	if got := len(c.requests(t)); got != objects {
		t.Errorf("%s: %d requests, %d before the refusal", what, got, objects)
	}
	if got := len(c.audit.state(context.Background()).Entries); got != entries {
		t.Errorf("%s: %d audit entries, %d before the refusal", what, got, entries)
	}
}

// One person may have 15 requests waiting and may make three requests in 15 minutes: the
// values the chart sets. The limits hold together, each on its own count.
func TestRequestLimits(t *testing.T) {
	c, forward := limitedConsole(t, false, 15, 3)
	uma, cy, ada := c.as(t, "uma", false), c.as(t, "cy", false), c.as(t, "ada", true)
	for range 5 {
		for range 3 {
			c.expect(t, "request within both limits", c.post(t, "/requests", uma, wikiForm), http.StatusSeeOther)
		}
		c.refusedAtLimit(t, "fourth request in 15 minutes", "/requests", uma, wikiForm)
		forward(requestWindow - time.Second)
		c.refusedAtLimit(t, "fourth request one second before the 15 minutes end", "/requests", uma, wikiForm)
		forward(time.Second)
	}
	if got := len(c.requests(t)); got != 15 {
		t.Fatalf("%d requests wait, want 15", got)
	}
	// The 15 minutes are over, so only the open requests refuse the sixteenth.
	c.refusedAtLimit(t, "sixteenth open request", "/requests", uma, wikiForm)
	// Another person has their own counts, and an admin has none.
	c.expect(t, "another person", c.post(t, "/requests", cy, wikiForm), http.StatusSeeOther)
	for range 4 {
		c.expect(t, "admin", c.post(t, "/requests", ada, wikiForm), http.StatusSeeOther)
	}
	rec := httptest.NewRecorder()
	c.MetricsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	// In the fifth round both limits refuse, and the console names the open requests.
	if out := rec.Body.String(); !strings.Contains(out, `tailnet_console_access_requests_refused_total{limit="open"} 3`) ||
		!strings.Contains(out, `tailnet_console_access_requests_refused_total{limit="rate"} 8`) || strings.Contains(out, "uma") {
		t.Errorf("metrics:\n%s", out)
	}
	// A decision makes room among the open requests: a withdrawal by the person, a rejection or
	// an approval by an admin.
	mine := func() (names []string) {
		for _, r := range c.requests(t) {
			if r.Spec.Requester == c.id("uma") && phaseOf(&r) == phasePending {
				names = append(names, r.Name)
			}
		}
		return names
	}
	for i, decision := range []string{"withdraw", "reject", "approve"} {
		who := map[string][]*http.Cookie{"withdraw": uma, "reject": ada, "approve": ada}[decision]
		c.expect(t, decision, c.post(t, "/requests/"+mine()[0]+"/"+decision, who, nil), http.StatusSeeOther)
		c.expect(t, "request after a "+decision, c.post(t, "/requests", uma, wikiForm), http.StatusSeeOther)
		c.refusedAtLimit(t, "sixteenth open request after a "+decision, "/requests", uma, wikiForm)
		if i < 2 {
			forward(requestWindow)
		}
	}
}

// A request counts for the 15 minutes whatever became of it, and a request to extend counts
// like a request for a new grant.
func TestRequestLimitCountsEveryRequest(t *testing.T) {
	c, forward := limitedConsole(t, false, 0, 3)
	uma, ada := c.as(t, "uma", false), c.as(t, "ada", true)
	c.expect(t, "first request", c.post(t, "/requests", uma, wikiForm), http.StatusSeeOther)
	first := c.latest(t)
	c.expect(t, "approve", c.post(t, "/requests/"+first.Name+"/approve", ada, nil), http.StatusSeeOther)
	grant := "console-" + strings.TrimPrefix(first.Name, "request-")
	extend := url.Values{"duration": {"7d"}}
	c.expect(t, "request to extend", c.post(t, "/grants/"+grant+"/request", uma, extend), http.StatusSeeOther)
	second := c.latest(t, first.Name)
	c.expect(t, "withdraw", c.post(t, "/requests/"+second.Name+"/withdraw", uma, nil), http.StatusSeeOther)
	c.expect(t, "third request", c.post(t, "/requests", uma, wikiForm), http.StatusSeeOther)
	third := c.latest(t, first.Name, second.Name)
	c.expect(t, "reject", c.post(t, "/requests/"+third.Name+"/reject", ada, nil), http.StatusSeeOther)
	// Approved, withdrawn, rejected: none waits, and all three count.
	c.refusedAtLimit(t, "fourth request, to extend", "/grants/"+grant+"/request", uma, extend)
	c.refusedAtLimit(t, "fourth request, for a new grant", "/requests", uma, wikiForm)
	forward(requestWindow)
	c.expect(t, "request after 15 minutes", c.post(t, "/grants/"+grant+"/request", uma, extend), http.StatusSeeOther)
}

// With four-eyes approval every grant and extension of an admin is a request. The limits leave
// them alone, and 0 switches a limit off for users too.
func TestRequestLimitsLeaveAdminsAlone(t *testing.T) {
	c, _ := limitedConsole(t, true, 1, 1)
	ada := c.as(t, "ada", true)
	form := url.Values{"tailnet": {"lab"}, "sources": {"alice@"}, "target": {"lab/ingress/apps/wiki"}, "ports": {"443"}, "duration": {"8h"}, "confirmed": {"yes"}}
	for range 3 {
		resp := c.post(t, "/grants", ada, form)
		if resp.StatusCode == http.StatusTooManyRequests {
			t.Fatal("an admin's grant under four-eyes approval was refused at a limit")
		}
		c.expect(t, "admin's request to themselves", c.post(t, "/requests", ada, wikiForm), http.StatusSeeOther)
	}
	off, _ := limitedConsole(t, false, 0, 0)
	uma := off.as(t, "uma", false)
	for range 20 {
		off.expect(t, "request without limits", off.post(t, "/requests", uma, wikiForm), http.StatusSeeOther)
	}
}

// The limits over everybody hold where a limit of one person cannot: several accounts with one
// request each. They leave an admin alone, a decision makes room again, and whoever stands at
// their own limit reads their own message.
func TestRequestLimitsTotal(t *testing.T) {
	refusal := func(c *testConsole, cookies []*http.Cookie) string {
		t.Helper()
		resp := c.post(t, "/requests", cookies, wikiForm)
		c.expect(t, "refusal", resp, http.StatusTooManyRequests)
		body, _ := io.ReadAll(resp.Body)
		return string(body)
	}

	c, _ := limitedConsole(t, false, 0, 0)
	c.limitOpenTotal = 2
	ada := c.as(t, "ada", true)
	for _, who := range []string{"uma", "cy"} {
		c.expect(t, "request of "+who, c.post(t, "/requests", c.as(t, who, false), wikiForm), http.StatusSeeOther)
	}
	bea := c.as(t, "bea", false)
	c.refusedAtLimit(t, "request of a third person", "/requests", bea, wikiForm)
	// The requests of an admin are neither counted nor refused.
	for range 3 {
		c.expect(t, "admin", c.post(t, "/requests", ada, wikiForm), http.StatusSeeOther)
	}
	c.refusedAtLimit(t, "request of a third person after the admin's", "/requests", bea, wikiForm)
	rec := httptest.NewRecorder()
	c.MetricsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if out := rec.Body.String(); !strings.Contains(out, `tailnet_console_access_requests_refused_total{limit="open_total"} 2`) ||
		!strings.Contains(out, `tailnet_console_access_requests_refused_total{limit="open"} 0`) || strings.Contains(out, "bea") {
		t.Errorf("metrics:\n%s", out)
	}
	var pending string
	for _, r := range c.requests(t) {
		if r.Spec.RequestedAs == requestedAsUser && phaseOf(&r) == phasePending && pending == "" {
			pending = r.Name
		}
	}
	c.expect(t, "rejection", c.post(t, "/requests/"+pending+"/reject", ada, nil), http.StatusSeeOther)
	c.expect(t, "request after a decision", c.post(t, "/requests", bea, wikiForm), http.StatusSeeOther)

	// The second limit counts every request of the last 15 minutes, whoever made it.
	r, forward := limitedConsole(t, false, 0, 0)
	r.limitRateTotal = 2
	r.expect(t, "first request", r.post(t, "/requests", r.as(t, "uma", false), wikiForm), http.StatusSeeOther)
	r.expect(t, "second request", r.post(t, "/requests", r.as(t, "cy", false), wikiForm), http.StatusSeeOther)
	free := grantNow.Add(requestWindow).Truncate(time.Minute).Add(time.Minute).UTC().Format("15:04 UTC")
	if body := refusal(r, r.as(t, "bea", false)); !strings.Contains(body,
		"All persons together made 2 requests in the last 15 minutes, and 2 is the limit. Try again after "+free) {
		t.Errorf("refusal names neither the count nor the time:\n%s", body)
	}
	forward(requestWindow)
	r.expect(t, "request after 15 minutes", r.post(t, "/requests", r.as(t, "bea", false), wikiForm), http.StatusSeeOther)

	// At both limits at once, a person reads about their own requests, anybody else about all.
	both, _ := limitedConsole(t, false, 1, 0)
	both.limitOpenTotal = 1
	uma := both.as(t, "uma", false)
	both.expect(t, "first request", both.post(t, "/requests", uma, wikiForm), http.StatusSeeOther)
	if body := refusal(both, uma); !strings.Contains(body, "1 of your requests wait for a decision") {
		t.Errorf("the person's own limit must come first:\n%s", body)
	}
	if body := refusal(both, both.as(t, "cy", false)); !strings.Contains(body, "1 requests of all persons wait for a decision") {
		t.Errorf("another person must read about everybody's requests:\n%s", body)
	}
}

// approvedGrant makes uma's request for the wiki and approves it; it returns the grant's name.
func (c *testConsole) approvedGrant(t *testing.T, uma []*http.Cookie, admins ...[]*http.Cookie) string {
	t.Helper()
	var seen []string
	for _, r := range c.requests(t) {
		seen = append(seen, r.Name)
	}
	c.expect(t, "request", c.post(t, "/requests", uma, wikiForm), http.StatusSeeOther)
	c.approveLatest(t, seen, admins...)
	return "console-" + strings.TrimPrefix(c.latest(t, seen...).Name, "request-")
}

// approveLatest lets each of admins approve the one request not in seen.
func (c *testConsole) approveLatest(t *testing.T, seen []string, admins ...[]*http.Cookie) {
	t.Helper()
	req := c.latest(t, seen...)
	for _, admin := range admins {
		c.expect(t, "approve", c.post(t, "/requests/"+req.Name+"/approve", admin, nil), http.StatusSeeOther)
	}
}

// A revoked grant is not extended, on any of the ways to extend one; an expired grant is, on
// each of them. The ways: an admin on Grants (with four-eyes approval a request), a user's
// request, and the last approval of a request to extend that was made before.
func TestRevokedGrantIsNotExtended(t *testing.T) {
	extend := url.Values{"duration": {"7d"}}
	for _, fourEyes := range []bool{false, true} {
		c := newRequestConsole(t, fourEyes)
		now := grantNow
		c.now = func() time.Time { return now }
		c.audit.now = c.now
		uma, ada, bea, cy := c.as(t, "uma", false), c.as(t, "ada", true), c.as(t, "bea", true), c.as(t, "cy", true)
		forUser := [][]*http.Cookie{ada} // who approves a user's request
		if fourEyes {
			forUser = [][]*http.Cookie{ada, bea}
		}
		names := func() (out []string) {
			for _, r := range c.requests(t) {
				out = append(out, r.Name)
			}
			return out
		}

		// Revoked.
		grant := c.approvedGrant(t, uma, forUser...)
		c.expect(t, "request to extend before the revocation", c.post(t, "/grants/"+grant+"/request", uma, extend), http.StatusSeeOther)
		waiting := c.latest(t, "request-"+strings.TrimPrefix(grant, "console-"))
		now = now.Add(time.Hour)
		c.expect(t, "revoke", c.post(t, "/grants/"+grant+"/revoke", cy, nil), http.StatusSeeOther)
		revokedAt := now
		if g := c.grant(t, grant); !g.Spec.ExpiresAt.Time.Equal(revokedAt) || g.Annotations[revokedAnnotation] != revokedAt.UTC().Format(time.RFC3339) {
			t.Fatalf("four-eyes %v: revoked grant expires %v, annotations %v", fourEyes, g.Spec.ExpiresAt, g.Annotations)
		}
		before, entries := names(), len(c.audit.state(context.Background()).Entries)
		now = now.Add(time.Hour)
		c.expect(t, "admin extends a revoked grant", c.post(t, "/grants/"+grant+"/extend", ada, extend), http.StatusConflict)
		c.expect(t, "user asks to extend a revoked grant", c.post(t, "/grants/"+grant+"/request", uma, extend), http.StatusConflict)
		if got := names(); !slices.Equal(got, before) || len(c.audit.state(context.Background()).Entries) != entries {
			t.Errorf("four-eyes %v: a refused extension left a request or an audit entry: %v", fourEyes, got)
		}
		// The request from before the revocation: every approval but the last is only recorded.
		for _, admin := range forUser[:len(forUser)-1] {
			c.expect(t, "first approval", c.post(t, "/requests/"+waiting.Name+"/approve", admin, nil), http.StatusSeeOther)
		}
		c.expect(t, "last approval of a request to extend a revoked grant",
			c.post(t, "/requests/"+waiting.Name+"/approve", forUser[len(forUser)-1], nil), http.StatusConflict)
		if g := c.grant(t, grant); !g.Spec.ExpiresAt.Time.Equal(revokedAt) || g.Annotations[extendedByAnnotation] != "" {
			t.Errorf("four-eyes %v: revoked grant now expires %v, annotations %v", fourEyes, g.Spec.ExpiresAt, g.Annotations)
		}
		if r := c.request(t, waiting.Name); phaseOf(&r) != phasePending {
			t.Errorf("four-eyes %v: the refused request is %s", fourEyes, phaseOf(&r))
		}
		if got := actions(c.audit.state(context.Background())); slices.Contains(got, "grant.extend") {
			t.Errorf("four-eyes %v: audit %q", fourEyes, got)
		}
		contains(t, "admin's page of a revoked grant", c.page(t, "/grants", ada), []string{"Revoked. Create a new grant"}, []string{"/grants/" + grant + "/extend", "/grants/" + grant + "/revoke"})
		contains(t, "user's page of a revoked grant", c.page(t, "/requests", uma), []string{"Revoked. Ask for a new grant"}, []string{"/grants/" + grant + "/request"})
		// The mark is the console's own change: the observer has nothing to record.
		c.runRound(t)
		for _, e := range c.observed(t) {
			if e.Grant == grant {
				t.Errorf("four-eyes %v: observed %+v", fourEyes, e)
			}
		}
		c.expect(t, "reject", c.post(t, "/requests/"+waiting.Name+"/reject", ada, nil), http.StatusSeeOther)

		// Expired. A revocation of an expired grant is refused and leaves no mark.
		grant = c.approvedGrant(t, uma, forUser...)
		c.expect(t, "request to extend before the expiry", c.post(t, "/grants/"+grant+"/request", uma, extend), http.StatusSeeOther)
		waiting = c.latest(t, append(before, "request-"+strings.TrimPrefix(grant, "console-"))...)
		now = now.Add(9 * time.Hour)
		c.expect(t, "revoke an expired grant", c.post(t, "/grants/"+grant+"/revoke", ada, nil), http.StatusConflict)
		if g := c.grant(t, grant); revoked(g) || now.Before(g.Spec.ExpiresAt.Time) {
			t.Fatalf("four-eyes %v: expired grant expires %v, annotations %v", fourEyes, g.Spec.ExpiresAt, g.Annotations)
		}
		contains(t, "admin's page of an expired grant", c.page(t, "/grants", ada), []string{"/grants/" + grant + "/extend", "Renew"}, nil)
		contains(t, "user's page of an expired grant", c.page(t, "/requests", uma), []string{"/grants/" + grant + "/request", "Ask to renew"}, nil)
		expires := func(what string, want time.Time) {
			t.Helper()
			if g := c.grant(t, grant); !g.Spec.ExpiresAt.Time.Equal(want) {
				t.Errorf("four-eyes %v, %s: expires %v, want %v", fourEyes, what, g.Spec.ExpiresAt, want)
			}
		}
		for _, admin := range forUser {
			c.expect(t, "approval of a request to extend an expired grant", c.post(t, "/requests/"+waiting.Name+"/approve", admin, nil), http.StatusSeeOther)
		}
		expires("request from before the expiry", now.Add(7*24*time.Hour))
		now = now.Add(8 * 24 * time.Hour)
		seen := names()
		c.expect(t, "user asks to renew", c.post(t, "/grants/"+grant+"/request", uma, extend), http.StatusSeeOther)
		c.approveLatest(t, seen, forUser...)
		expires("user's request", now.Add(7*24*time.Hour))
		now = now.Add(8 * 24 * time.Hour)
		seen = names()
		c.expect(t, "admin renews", c.post(t, "/grants/"+grant+"/extend", ada, extend), http.StatusSeeOther)
		if fourEyes {
			c.approveLatest(t, seen, bea)
		}
		expires("admin on Grants", now.Add(7*24*time.Hour))
	}
}

// An extension is written against the grant as it was read. A revocation between the read and
// the write fails the extension, for an admin on Grants and for the last approval of a request.
func TestExtensionLosesToRevocation(t *testing.T) {
	c := newRequestConsole(t, false)
	uma, ada := c.as(t, "uma", false), c.as(t, "ada", true)
	grant := c.approvedGrant(t, uma, ada)
	revokedAt := grantNow.Add(-time.Minute)
	race := false
	c.writer = interceptor.NewClient(c.writer.(client.WithWatch), interceptor.Funcs{
		Patch: func(ctx context.Context, w client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			if _, ok := obj.(*tnv1.TailnetGrant); ok && race {
				// Another admin, or the console's second request, revokes now.
				var g tnv1.TailnetGrant
				if err := w.Get(ctx, client.ObjectKeyFromObject(obj), &g); err != nil {
					return err
				}
				g.Spec.ExpiresAt = &metav1.Time{Time: revokedAt}
				metav1.SetMetaDataAnnotation(&g.ObjectMeta, revokedAnnotation, revokedAt.Format(time.RFC3339))
				if err := w.Update(ctx, &g); err != nil {
					return err
				}
			}
			return w.Patch(ctx, obj, patch, opts...)
		}})
	check := func(what string) {
		t.Helper()
		g := c.grant(t, grant)
		if !g.Spec.ExpiresAt.Time.Equal(revokedAt) || !revoked(g) || g.Annotations[extendedByAnnotation] != "" {
			t.Fatalf("%s: the grant expires %v, annotations %v", what, g.Spec.ExpiresAt, g.Annotations)
		}
		// Take the revocation back for the next way.
		g.Spec.ExpiresAt = &metav1.Time{Time: grantNow.Add(8 * time.Hour)}
		delete(g.Annotations, revokedAnnotation)
		race = false
		if err := c.writer.Update(context.Background(), g); err != nil {
			t.Fatal(err)
		}
	}
	race = true
	c.expect(t, "admin extends while the grant is revoked", c.post(t, "/grants/"+grant+"/extend", ada, url.Values{"duration": {"7d"}}), http.StatusConflict)
	check("admin on Grants")
	seen := []string{"request-" + strings.TrimPrefix(grant, "console-")}
	c.expect(t, "request to extend", c.post(t, "/grants/"+grant+"/request", uma, url.Values{"duration": {"7d"}}), http.StatusSeeOther)
	req := c.latest(t, seen...)
	race = true
	c.expect(t, "approval while the grant is revoked", c.post(t, "/requests/"+req.Name+"/approve", ada, nil), http.StatusConflict)
	check("last approval")
	if r := c.request(t, req.Name); phaseOf(&r) != phasePending {
		t.Errorf("the request is %s after a failed extension", phaseOf(&r))
	}
	// Without a revocation in between, both ways extend.
	c.expect(t, "approval", c.post(t, "/requests/"+req.Name+"/approve", ada, nil), http.StatusSeeOther)
	c.expect(t, "admin extends", c.post(t, "/grants/"+grant+"/extend", ada, url.Values{"duration": {"30d"}}), http.StatusSeeOther)
	if g := c.grant(t, grant); !g.Spec.ExpiresAt.Time.Equal(grantNow.Add(30 * 24 * time.Hour)) {
		t.Errorf("extended to %v", g.Spec.ExpiresAt)
	}
}

// The lifetimes a person may ask for: a user up to one year, an admin also "Permanent", in every
// form and on every path that writes a request or a grant.
func TestRequestDurations(t *testing.T) {
	c := newRequestConsole(t, false)
	uma, ada := c.as(t, "uma", false), c.as(t, "ada", true)
	// The whole list, ascending, "Permanent" last.
	var labels []string
	for _, d := range grantDurations {
		labels = append(labels, d.Label)
	}
	if !slices.Equal(labels, []string{"30 minutes", "1 hour", "4 hours", "8 hours", "24 hours", "7 days", "30 days", "1 year", "Permanent"}) {
		t.Fatalf("durations %q", labels)
	}
	option := func(page, value string) bool { return strings.Contains(page, `<option value="`+value+`"`) }
	// The request form offers a user every lifetime but "Permanent", an admin all of them.
	const wiki = "?target=lab/ingress/apps/wiki"
	for _, d := range grantDurations {
		if option(c.page(t, "/requests/new"+wiki, uma), d.Value) != (d.Value != "permanent") {
			t.Errorf("the request form offers a user %q wrongly", d.Value)
		}
		if !option(c.page(t, "/requests/new"+wiki, ada), d.Value) {
			t.Errorf("the request form lacks %q for an admin", d.Value)
		}
	}
	// The grant forms of an admin keep the whole list.
	if page := c.page(t, "/grants/new"+wiki, ada); !option(page, "permanent") || !option(page, "365d") {
		t.Error("the grant form lacks a lifetime")
	}
	// Every lifetime but "Permanent" becomes a request whose approval ends it that much later.
	seen := []string{}
	for _, d := range grantDurations {
		if d.Value == "permanent" {
			continue
		}
		t.Run(d.Value, func(t *testing.T) {
			form := url.Values{"target": {"lab/ingress/apps/wiki"}, "ports": {"443"}, "duration": {d.Value}}
			c.expect(t, "request", c.post(t, "/requests", uma, form), http.StatusSeeOther)
			req := c.latest(t, seen...)
			seen = append(seen, req.Name)
			at := grantNow.Add(time.Duration(len(seen)) * time.Minute)
			c.now, c.audit.now = func() time.Time { return at }, func() time.Time { return at }
			c.expect(t, "approve", c.post(t, "/requests/"+req.Name+"/approve", ada, nil), http.StatusSeeOther)
			g := c.grant(t, "console-"+strings.TrimPrefix(req.Name, "request-"))
			if g.Spec.ExpiresAt == nil || !g.Spec.ExpiresAt.Time.Equal(at.Add(d.D)) {
				t.Fatalf("%s expires at %v, want %v", d.Value, g.Spec.ExpiresAt, at.Add(d.D))
			}
			// The same lifetime extends the grant.
			c.expect(t, "extend request", c.post(t, "/grants/"+g.Name+"/request", uma, url.Values{"duration": {d.Value}}), http.StatusSeeOther)
			ext := c.latest(t, seen...)
			seen = append(seen, ext.Name)
			c.expect(t, "approve extension", c.post(t, "/requests/"+ext.Name+"/approve", ada, nil), http.StatusSeeOther)
			if g := c.grant(t, g.Name); !g.Spec.ExpiresAt.Time.Equal(at.Add(d.D)) {
				t.Fatalf("extension to %s: %v", d.Value, g.Spec.ExpiresAt)
			}
		})
	}
	// "Ask to extend" on the Requests page follows the same rule: the user now has grants. An
	// admin extends on the Grants page, which keeps the whole list.
	for _, d := range grantDurations {
		if option(c.page(t, "/requests", uma), d.Value) != (d.Value != "permanent") {
			t.Errorf("Ask to extend offers a user %q wrongly", d.Value)
		}
	}
	if page := c.page(t, "/grants", ada); !option(page, "permanent") || !option(page, "365d") {
		t.Error("the grants page lacks a lifetime")
	}

	// A user's permanent request is refused before any object or audit entry is written.
	before := len(c.audit.state(context.Background()).Entries)
	grantName := "console-" + strings.TrimPrefix(seen[0], "request-")
	for name, path := range map[string]string{"new request": "/requests", "extension": "/grants/" + grantName + "/request"} {
		form := url.Values{"target": {"lab/ingress/apps/wiki"}, "ports": {"443"}, "duration": {"permanent"}}
		c.expect(t, name, c.post(t, path, uma, form), http.StatusBadRequest)
	}
	if got := c.latestOrNone(t, seen...); got != "" {
		t.Errorf("a permanent user request was written: %s", got)
	}
	if now := len(c.audit.state(context.Background()).Entries); now != before {
		t.Errorf("%d audit entries written for a refused request", now-before)
	}
	// A permanent request written before the rule may be rejected and withdrawn, never approved.
	old := &tnv1.TailnetAccessRequest{ObjectMeta: metav1.ObjectMeta{Name: "request-permanent"},
		Spec: tnv1.TailnetAccessRequestSpec{TailnetRef: tnv1.TailnetRef{Name: "lab"}, Action: "Extend", GrantName: grantName,
			Requester: c.id("uma"), RequestedAs: requestedAsUser, Duration: "permanent"}}
	if err := c.writer.Create(context.Background(), old); err != nil {
		t.Fatal(err)
	}
	c.expect(t, "approve old", c.post(t, "/requests/"+old.Name+"/approve", ada, nil), http.StatusConflict)
	if page := c.page(t, "/requests", ada); !strings.Contains(page, `action="/requests/`+old.Name+`/reject"`) ||
		strings.Contains(page, `action="/requests/`+old.Name+`/approve"`) {
		t.Error("the old request offers approval, or no rejection")
	}
	c.expect(t, "withdraw old", c.post(t, "/requests/"+old.Name+"/withdraw", uma, nil), http.StatusSeeOther)
	c.expect(t, "reject withdrawn", c.post(t, "/requests/"+old.Name+"/reject", ada, nil), http.StatusConflict)

	// An admin writes a permanent grant, extends a user's grant to "Permanent", and under
	// four-eyes asks for one themselves.
	admin := url.Values{"target": {"lab/ingress/apps/wiki"}, "ports": {"443"}, "sources": {c.id("uma") + "@"}, "duration": {"permanent"}}
	c.expect(t, "admin grant", c.post(t, "/grants", ada, admin), http.StatusSeeOther)
	for _, g := range c.consoleGrants(t) {
		if g.Name != grantName && g.Spec.ExpiresAt != nil && g.Annotations[requestAnnotation] == "" {
			t.Fatalf("permanent grant %s expires at %v", g.Name, g.Spec.ExpiresAt)
		}
	}
	c.expect(t, "extend to permanent", c.post(t, "/grants/"+grantName+"/extend", ada, url.Values{"duration": {"permanent"}}), http.StatusSeeOther)
	if g := c.grant(t, grantName); g.Spec.ExpiresAt != nil {
		t.Fatalf("extended grant still expires at %v", g.Spec.ExpiresAt)
	}
	c.fourEyes = true
	c.expect(t, "admin asks", c.post(t, "/requests", ada, admin), http.StatusSeeOther)
	if req := c.latest(t, append(seen, old.Name)...); req.Spec.Duration != "permanent" || req.Spec.RequestedAs != requestedAsAdmin {
		t.Fatalf("admin request %+v", req.Spec)
	}
}

// latestOrNone names the one request not in seen, or "" when there is none.
func (c *testConsole) latestOrNone(t *testing.T, seen ...string) string {
	t.Helper()
	for _, r := range c.requests(t) {
		if !slices.Contains(seen, r.Name) {
			return r.Name
		}
	}
	return ""
}
