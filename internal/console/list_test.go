package console

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
)

// order returns the names in html in the order the page shows them.
func order(html string, re *regexp.Regexp) []string {
	var out []string
	for _, m := range re.FindAllStringSubmatch(html, -1) {
		out = append(out, m[1])
	}
	return out
}

var (
	grantShown   = regexp.MustCompile(`Grant: <code>([^<]+)</code>`)
	requestShown = regexp.MustCompile(`<article class="record" id="([^"]+)"`)
)

func listGrant(name string, ends time.Duration, tag string) *tnv1.TailnetGrant {
	g := &tnv1.TailnetGrant{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{managedByLabel: managedBy}},
		Spec: tnv1.TailnetGrantSpec{TailnetRef: tnv1.TailnetRef{Name: "lab"}, Sources: []string{"group:staff"},
			Target: tnv1.GrantTarget{Tag: tag}, Ports: []int32{443}}}
	if ends != 0 {
		g.Spec.ExpiresAt = &metav1.Time{Time: grantNow.Add(ends)}
	}
	return g
}

// Grants in effect come first, the next to expire at the top and those without an expiry last.
// The ended grants follow, the latest end first.
func TestGrantOrder(t *testing.T) {
	c := newGrantConsole(t)
	admin := c.admin(t)
	for _, g := range []*tnv1.TailnetGrant{
		listGrant("a-ended-long-ago", -30*24*time.Hour, "tag:wiki"), listGrant("b-never", 0, "tag:wiki"),
		listGrant("c-ends-in-a-week", 7*24*time.Hour, "tag:wiki"), listGrant("d-ended-an-hour-ago", -time.Hour, "tag:wiki"),
		listGrant("e-ends-in-an-hour", time.Hour, "tag:wiki"), listGrant("f-ends-now", 0, "tag:wiki"),
	} {
		if g.Name == "f-ends-now" {
			g.Spec.ExpiresAt = &metav1.Time{Time: grantNow}
		}
		if err := c.writer.Create(context.Background(), g); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"e-ends-in-an-hour", "c-ends-in-a-week", "b-never", "from-git", "f-ends-now", "d-ended-an-hour-ago", "a-ended-long-ago"}
	if got := order(c.page(t, "/grants", admin), grantShown); !slices.Equal(got, want) {
		t.Errorf("order of the grants:\n got %v\nwant %v", got, want)
	}
}

// The page shows 25 grants and says how many there are; "Show 25 more" adds 25 without a script.
// The search reads every grant, also those the page does not show, and the forms and links of
// the page keep the search and the number of rows.
func TestGrantWindowAndSearch(t *testing.T) {
	c := newGrantConsole(t)
	admin := c.admin(t)
	for i := range 60 {
		tag := "tag:wiki"
		if i == 57 {
			tag = "tag:db-zeta-1"
		}
		if err := c.writer.Create(context.Background(), listGrant(fmt.Sprintf("g-%02d", i), time.Duration(i+1)*time.Hour, tag)); err != nil {
			t.Fatal(err)
		}
	}
	first := c.page(t, "/grants", admin)
	if got := order(first, grantShown); len(got) != 25 || got[0] != "g-00" || got[24] != "g-24" {
		t.Errorf("first page shows %v", got)
	}
	contains(t, "first page", first, []string{`25 of 61 shown. <a href="/grants?n=50#more-grants">Show 25 more</a>`, `<a href="/grants">Reload the page</a>`,
		`action="/grants/g-00/revoke"`}, []string{`id="more-grants"`, "g-25", ">Clear<"})
	second := c.page(t, "/grants?n=50", admin)
	if got := order(second, grantShown); len(got) != 50 || got[49] != "g-49" {
		t.Errorf("second page shows %v", got)
	}
	// The mark stands before the first added row, so the link leads there.
	contains(t, "second page", second, []string{`50 of 61 shown. <a href="/grants?n=75#more-grants">Show 25 more</a>`,
		`<a href="/grants?n=50">Reload the page</a>`, `action="/grants/g-00/revoke?n=50"`, `action="/grants/g-00/extend?n=50"`}, nil)
	if mark, row := strings.Index(second, `id="more-grants"`), strings.Index(second, "Grant: <code>g-25</code>"); mark < 0 || mark > row ||
		mark < strings.Index(second, "Grant: <code>g-24</code>") {
		t.Error("the mark does not stand before the first added row")
	}
	contains(t, "last page", c.page(t, "/grants?n=75", admin), []string{"g-59", "from-git"}, []string{"Show 25 more", "shown."})
	for _, n := range []string{"0", "-5", "x", "99999999999999999999"} {
		if got := order(c.page(t, "/grants?n="+n, admin), grantShown); len(got) != 25 {
			t.Errorf("n=%s shows %d grants", n, len(got))
		}
	}

	// g-57 is not among the first 25. Every word must match; case does not count.
	found := c.page(t, "/grants?q="+url.QueryEscape("  ZETA g-5 "), admin)
	if got := order(found, grantShown); !slices.Equal(got, []string{"g-57"}) {
		t.Errorf("search shows %v", got)
	}
	contains(t, "search", found, []string{`name="q" maxlength="100" value="ZETA g-5"`, `<a href="/grants">Clear</a>`,
		`<a href="/grants?q=ZETA%20g-5">Reload the page</a>`, `action="/grants/g-57/revoke?q=ZETA%20g-5"`}, []string{"Show 25 more"})
	contains(t, "search without a hit", c.page(t, "/grants?q=zeta+nothing", admin), []string{"No grant matches the search."}, []string{"Grant: <code>"})
	wide := c.page(t, "/grants?q=g-&n=50", admin)
	contains(t, "search with a window", wide, []string{`50 of 60 shown. <a href="/grants?q=g-&amp;n=75#more-grants">Show 25 more</a>`}, []string{"from-git"})
	// The search is cut at 100 characters and never reaches the page as markup.
	long := c.page(t, "/grants?q="+url.QueryEscape(strings.Repeat("a", 150)+`"><script>`), admin)
	contains(t, "long search", long, []string{`value="` + strings.Repeat("a", 100) + `"`}, []string{strings.Repeat("a", 101), "<script>"})

	// A change from a searched list leads back to it.
	resp := c.post(t, "/grants/g-57/revoke?q=ZETA%20g-5&n=50", admin, nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/grants?q=ZETA%20g-5&n=50" {
		t.Errorf("revoke from a searched list: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp = c.post(t, "/grants/g-56/extend?q=x&view=evil&filter=%2F%2Fevil.example&n=abc", admin, url.Values{"duration": {"1h"}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/grants?q=x" {
		t.Errorf("extend with a foreign query: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

// Requests keep their order, show 25 at a time and are searched over all rows. The count of
// "Needs my decision" does not follow the search. A user's page cuts and searches "Your grants"
// too, with its own number of rows.
func TestRequestWindowAndSearch(t *testing.T) {
	c := newRequestConsole(t, false)
	uma, ada := c.as(t, "uma", false), c.as(t, "ada", true)
	ctx := context.Background()
	for i := range 40 {
		req := &tnv1.TailnetAccessRequest{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("r-%02d", i),
			CreationTimestamp: metav1.Time{Time: grantNow.Add(-time.Duration(i) * time.Minute)}},
			Spec: tnv1.TailnetAccessRequestSpec{Action: "Create", TailnetRef: tnv1.TailnetRef{Name: "lab"}, Requester: c.id("uma"),
				RequestedAs: requestedAsUser, Description: "weekly report", Target: &tnv1.GrantTarget{Tag: "tag:wiki"}, Ports: []int32{443}}}
		if i == 33 {
			req.Spec.Description = "Quarterly AUDIT of the ledger"
		}
		if err := c.writer.Create(ctx, req); err != nil {
			t.Fatal(err)
		}
		g := listGrant(fmt.Sprintf("u-%02d", i), time.Duration(i+1)*time.Hour, "tag:wiki")
		if g.Spec.Sources = []string{c.id("uma") + "@"}; i == 31 {
			g.Spec.Description = "ledger access"
		}
		if err := c.writer.Create(ctx, g); err != nil {
			t.Fatal(err)
		}
	}
	first := c.page(t, "/requests", ada)
	if got := order(first, requestShown); len(got) != 25 || got[0] != "r-00" || got[24] != "r-24" {
		t.Errorf("first page shows %v", got)
	}
	contains(t, "first page", first, []string{"Needs my decision (40)", `25 of 40 shown. <a href="/requests?n=50#more">Show 25 more</a>`,
		`<label for="list-search">Find requests</label>`}, []string{`id="more"`})
	queue := c.page(t, "/requests?view=advanced&filter=decision&n=50", ada)
	if got := order(queue, requestShown); len(got) != 40 {
		t.Errorf("second page shows %d requests", len(got))
	}
	contains(t, "second page", queue, []string{`<span id="more"></span>`, `href="/requests?filter=decision&amp;n=50"`,
		`<a href="/requests?view=advanced&amp;filter=decision&amp;n=50">Reload the page</a>`,
		`action="/requests/r-30/approve?view=advanced&amp;filter=decision&amp;n=50"`,
		// Another filter starts with its first rows.
		`<a href="/requests?view=advanced">All requests</a>`}, []string{"Show 25 more"})

	found := c.page(t, "/requests?filter=decision&q=ledger+audit", ada)
	if got := order(found, requestShown); !slices.Equal(got, []string{"r-33"}) {
		t.Errorf("search shows %v", got)
	}
	contains(t, "search", found, []string{"Needs my decision (40)", `<input type="hidden" name="filter" value="decision">`,
		`<a href="/requests?filter=decision">Clear</a>`, `action="/requests/r-33/approve?filter=decision&amp;q=ledger%20audit"`,
		`<a href="/requests?q=ledger%20audit">All requests</a>`}, []string{`name="view"`})
	contains(t, "search without a hit", c.page(t, "/requests?q=nothing", ada), []string{"No request matches the search.", "Needs my decision (40)"}, nil)

	// The decision leads back to the searched list.
	resp := c.post(t, "/requests/r-33/reject?q=ledger%20audit&n=50", ada, nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/requests?q=ledger%20audit&n=50#r-33" {
		t.Errorf("reject from a searched list: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp = c.post(t, "/requests/r-32/reject?filter=decision&q=report", ada, nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/requests?filter=decision&q=report" {
		t.Errorf("reject from the searched queue: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// The user: both lists, each with its own number of rows, and one search over both.
	mine := c.page(t, "/requests", uma)
	if reqs, grants := order(mine, requestShown), order(mine, regexp.MustCompile(`<summary>Grant details</summary><code>([^<]+)</code>`)); len(reqs) != 25 ||
		len(grants) != 25 || grants[0] != "u-00" {
		t.Errorf("the user's page shows %d requests and %d grants", len(reqs), len(grants))
	}
	contains(t, "user's page", mine, []string{`25 of 40 shown. <a href="/requests?n=50#more">Show 25 more</a>`,
		`25 of 40 shown. <a href="/requests?gn=50#more-grants">Show 25 more</a>`, "Find requests and grants"}, []string{"Needs my decision"})
	more := c.page(t, "/requests?gn=50&n=50", uma)
	contains(t, "user's page with more grants", more, []string{"u-39", "r-39", `<span id="more-grants"></span>`, `<span id="more"></span>`,
		`action="/grants/u-39/revoke?n=50&amp;gn=50"`}, []string{"Show 25 more"})
	both := c.page(t, "/requests?q=LEDGER", uma)
	contains(t, "user's search", both, []string{`id="r-33"`, "<code>u-31</code>"}, []string{`id="r-00"`, "<code>u-00</code>", "Show 25 more"})
	resp = c.post(t, "/grants/u-31/revoke?q=LEDGER&gn=50", uma, nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/requests?q=LEDGER&gn=50" {
		t.Errorf("user's revoke from a searched list: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

// The audit log keeps its pages of 200. The search reads every entry, and "Older entries"
// keeps the search and the narrowing.
func TestAuditSearch(t *testing.T) {
	c := newGrantConsole(t)
	admin := c.admin(t)
	for i := range 450 {
		e := auditEntry{Action: "grant.create", Grant: fmt.Sprintf("console-%03d", i), Tailnet: "lab", Details: map[string]any{"tag": "tag:wiki"}}
		if i%2 == 0 {
			e.Details["tag"] = "tag:db-zeta-1"
		}
		if i == 3 {
			e.Details["note"] = "Needle In The Log"
		}
		if err := c.audit.append(context.Background(), e); err != nil {
			t.Fatal(err)
		}
	}
	seqs := regexp.MustCompile(`</td><td>(\d+)</td><td>`)
	first := c.page(t, "/audit", admin)
	if got := order(first, seqs); len(got) != 200 {
		t.Fatalf("first page shows %d entries", len(got))
	}
	contains(t, "first page", first, []string{`<label for="list-search">Find entries</label>`, "Older entries"}, []string{"Needle", ">Clear<"})
	// Entry 3 is on the third page; the search finds it from the first.
	found := c.page(t, "/audit?q=needle+LOG+console-003", admin)
	if got := order(found, seqs); len(got) != 1 {
		t.Errorf("search shows %v", got)
	}
	contains(t, "search", found, []string{"note: Needle In The Log", `<a href="/audit">Clear</a>`}, []string{"Older entries"})
	contains(t, "search without a hit", c.page(t, "/audit?q=needle+console-004", admin), []string{"No entry matches the search."}, []string{"<tbody>"})
	// 225 entries name tag:db-zeta-1: two pages, and the second keeps the search.
	zeta := c.page(t, "/audit?q=zeta", admin)
	got := order(zeta, seqs)
	if len(got) != 200 {
		t.Fatalf("search shows %d entries", len(got))
	}
	older := `/audit?before=` + got[199] + `&amp;q=zeta`
	contains(t, "searched page", zeta, []string{`<a href="` + older + `">Older entries</a>`}, []string{"tag: tag:wiki"})
	if rest := order(c.page(t, strings.ReplaceAll(older, "&amp;", "&"), admin), seqs); len(rest) != 25 {
		t.Errorf("second searched page shows %d entries", len(rest))
	}
	// A narrowed page keeps the narrowing in the search form and in "Clear".
	narrowed := c.page(t, "/audit?grant=console-004&q=zeta", admin)
	contains(t, "narrowed search", narrowed, []string{`<input type="hidden" name="grant" value="console-004">`,
		`<a href="/audit?grant=console-004">Clear</a>`, `<a href="/audit?q=zeta">Show all</a>`}, nil)
	if got := order(narrowed, seqs); len(got) != 1 {
		t.Errorf("narrowed search shows %v", got)
	}
}
