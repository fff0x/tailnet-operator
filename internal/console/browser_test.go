package console

import (
	"context"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
)

// TestBrowserLive runs the page module in a real browser under the console's CSP. The overview
// picks up a change after its first load and keeps its sections open, an ended session replaces
// the map by a notice, and a table wider than a narrow window gets the sticky bar. A focused
// entry keeps its focus: its part waits for the next round while the others are swapped.
// Grants stays quiet while only the time left moves; Requests shows the notice and the new count
// but keeps its rows. The grant form filters 5,000 people by the words in its filter field and
// keeps a ticked person in view. A click on a row of the audit log opens the history of its grant.
// Set CONSOLE_BROWSER to a Chromium binary to run it.
func TestBrowserLive(t *testing.T) {
	browser := os.Getenv("CONSOLE_BROWSER")
	if browser == "" {
		t.Skip("CONSOLE_BROWSER not set")
	}
	type check struct {
		path        string
		query       string     // after the path
		post        url.Values // the page is the answer to this form sent to /grants, not to a GET
		still       bool       // the page does not fetch itself again
		keepSession bool
		window      string // --window-size, default the browser's
		// act is a module the test server adds to the page, to do what a person does. It is
		// served from the console's origin, so the console's CSP holds for it too.
		act string
		// stays says that act does not leave the page, so the browser may run on virtual time.
		stays bool
		setup func(t *testing.T) (*testConsole, []*http.Cookie)
		// change runs once, after the first page load.
		change func(t *testing.T, c *testConsole)
		verify func(t *testing.T, c *testConsole, dom string)
	}
	overview := func(t *testing.T) (*testConsole, []*http.Cookie) {
		c := newTestConsole(t, nil, sampleObjects()...)
		return c, []*http.Cookie{cookie(c.signIn(t, flow{returnTo: "/"}, map[string]any{"groups": []string{"users"}}), sessionCookie)}
	}
	addSite := func(t *testing.T, c *testConsole) {
		added := &tnv1.TailnetSite{ObjectMeta: metav1.ObjectMeta{Name: "added-after-load"},
			Spec: tnv1.TailnetSiteSpec{TailnetRef: tnv1.TailnetRef{Name: "lab"}, Prefixes: []tnv1.GatewayPrefix{"10.30.0.0/16"}}}
		if err := c.reader.(interface {
			Create(context.Context, client.Object, ...client.CreateOption) error
		}).Create(context.Background(), added); err != nil {
			t.Error(err)
		}
	}
	const shownNotice, hiddenNotice = `role="status">The list changed`, `role="status" hidden="">The list changed`
	checks := map[string]check{
		"overview defaults": {path: "/", keepSession: true, setup: overview, verify: func(t *testing.T, _ *testConsole, dom string) {
			if strings.Count(dom, `<details `) != 7 || strings.Contains(dom, ` open=""`) || !strings.Contains(dom, `<section id="map"`) {
				t.Error("the map must remain visible and inventories closed after polling")
			}
		}},
		"overview map fragment": {path: "/", query: "#map", keepSession: true, setup: overview, verify: func(t *testing.T, _ *testConsole, dom string) {
			if strings.Contains(dom, ` open=""`) || !strings.Contains(dom, `<section id="map" class="panel overview-section overview-map" aria-label="Tailnet topology">`) {
				t.Error("#map should target the permanent map without opening an inventory")
			}
		}},
		"update": {path: "/", query: "#site/office", keepSession: true, setup: overview, change: addSite, verify: func(t *testing.T, _ *testConsole, dom string) {
			for _, want := range []string{"added-after-load", "Live: updated", "data-tip=",
				`<summary><h2>Sites <span class="overview-count" data-live="">2 known · <span class="overview-negative">1 to check</span> · 1 unknown</span>`,
				`<a href="#inventory">Jump to inventory</a><span class="overview-count" data-live="">6 known · <span class="overview-negative">2 to check</span> · 2 unknown · API data incomplete</span>`} {
				if !strings.Contains(dom, want) {
					t.Errorf("DOM lacks %q", want)
				}
			}
			if strings.Count(dom, ` open=""`) != 1 || !strings.Contains(dom, "open=\"\">\n  <summary><h2>Sites ") {
				t.Error("updating the rows and counts must leave only the targeted inventory open")
			}
			if strings.Contains(dom, "<title>ingress") {
				t.Error("native tooltips not replaced")
			}
		}},
		"spoke tag deep link": {path: "/", query: "#tag%2flab%2fzeta%2ftag%3adb-zeta-1", keepSession: true, setup: func(t *testing.T) (*testConsole, []*http.Cookie) {
			c, cookies := overview(t)
			op, _, _ := fakeOperator(t, `[]`, `"{}"`)
			c.dir = newDirectory(op.URL, tokenFile(t, "tok"))
			return c, cookies
		}, verify: func(t *testing.T, _ *testConsole, dom string) {
			if strings.Count(dom, ` open=""`) != 1 || !strings.Contains(dom, "open=\"\">\n  <summary><h2>Spoke tags ") || !strings.Contains(dom, `id="tag/lab/zeta/tag:db-zeta-1"`) {
				t.Error("fragment did not reveal the spoke tag inventory")
			}
		}},
		// A focused entry keeps its focus: the part that holds it waits, the others are swapped.
		"focus holds the swap": {path: "/", keepSession: true, setup: overview, change: addSite, stays: true,
			act: `document.querySelector("a.map__node")?.focus();`, verify: func(t *testing.T, _ *testConsole, dom string) {
				if !strings.Contains(dom, "Live: a change waits while an entry has the focus.") {
					t.Errorf("no waiting status line:\n%s", dom)
				}
				if !strings.Contains(dom, `id="site/added-after-load"`) {
					t.Error("the table outside the focus was not swapped")
				}
				map_, _, _ := strings.Cut(strings.SplitN(dom, `<section id="map"`, 2)[1], "</section>")
				if strings.Contains(map_, "added-after-load") {
					t.Error("the map with the focused entry was swapped")
				}
			}},
		"session expired": {path: "/", setup: overview, change: addSite, verify: func(t *testing.T, _ *testConsole, dom string) {
			if !strings.Contains(dom, "Session expired.") || !strings.Contains(dom, `href="/auth/login?return=%2F"`) ||
				strings.Contains(dom, `<figure class="map">`) {
				t.Errorf("no session notice:\n%s", dom)
			}
		}},
		"scrollbar": {path: "/", query: "#ingress/apps/wiki", keepSession: true, window: "480,800", setup: overview, verify: func(t *testing.T, _ *testConsole, dom string) {
			// The table stands at its left edge: a handle in the bar and a fade on the right only.
			if !strings.Contains(dom, `class="scroll scroll--bar scroll--right"`) || strings.Contains(dom, "scroll--left") ||
				!regexp.MustCompile(`<div class="hbar" aria-hidden="true"><div class="hbar__thumb" style="width: [1-9][0-9]*px; transform: translateX\(0px\);">`).MatchString(dom) {
				t.Errorf("no bar under a wide table:\n%s", dom)
			}
		}},
		"grants quiet": {path: "/grants", keepSession: true, setup: func(t *testing.T) (*testConsole, []*http.Cookie) {
			c := newGrantConsole(t)
			admin := c.admin(t)
			form := url.Values{"target": {"lab/ingress/apps/wiki"}, "ports": {"443"}, "sources": {aliceRef}, "duration": {"24h"}}
			if resp := c.post(t, "/grants", admin, form); resp.StatusCode != http.StatusSeeOther {
				t.Fatalf("create: %d", resp.StatusCode)
			}
			var minutes atomic.Int64
			c.now = func() time.Time { return grantNow.Add(time.Duration(minutes.Add(1)) * time.Minute) }
			return c, admin
		}, verify: func(t *testing.T, _ *testConsole, dom string) {
			if !strings.Contains(dom, hiddenNotice) || !strings.Contains(dom, "Live: no change at") {
				t.Errorf("the clock alone raised the notice:\n%s", dom)
			}
		}},
		"requests notice": {path: "/requests", keepSession: true, setup: func(t *testing.T) (*testConsole, []*http.Cookie) {
			c := newRequestConsole(t, false)
			return c, c.as(t, "ada", true)
		}, change: func(t *testing.T, c *testConsole) {
			if resp := c.post(t, "/requests", c.as(t, "uma", false), wikiForm); resp.StatusCode != http.StatusSeeOther {
				t.Errorf("request: %d", resp.StatusCode)
			}
		}, verify: func(t *testing.T, c *testConsole, dom string) {
			if !strings.Contains(dom, shownNotice) || !strings.Contains(dom, "Live: the list changed") ||
				!strings.Contains(dom, `<span class="count" title="1 undecided">1</span>`) {
				t.Errorf("no notice or count:\n%s", dom)
			}
			if reqs := c.requests(t); len(reqs) != 1 || strings.Contains(dom, reqs[0].Name) {
				t.Errorf("the rows moved: %d requests\n%s", len(reqs), dom)
			}
		}},
	}
	requester := func(t *testing.T) (*testConsole, []*http.Cookie) {
		c := newRequestConsole(t, false)
		return c, c.as(t, "uma", false)
	}
	checks["request filter"] = check{path: "/requests/new", query: "?q=apps%2Fwiki", still: true, setup: requester,
		verify: func(t *testing.T, _ *testConsole, dom string) {
			contains(t, "prefilled picker", dom, []string{">1 of 2 targets shown<", `<tr hidden="">`}, []string{"2. Access to"})
		}}
	checks["request filter advanced"] = check{path: "/requests/new", query: "?mode=advanced&q=apps%2Fwiki", still: true, setup: requester,
		verify: func(t *testing.T, _ *testConsole, dom string) {
			contains(t, "prefilled advanced picker", dom, []string{"No matching target.", `<tr hidden="">`}, []string{"2. Access to"})
		}}
	// A site is found by any of its prefixes, also by one the table folds away.
	checks["request filter by a late prefix"] = check{path: "/requests/new", query: "?mode=advanced&q=10.9.0.10", still: true,
		setup: func(t *testing.T) (*testConsole, []*http.Cookie) {
			c, cookies := requester(t)
			site := &tnv1.TailnetSite{ObjectMeta: metav1.ObjectMeta{Name: "hosts"}, Spec: tnv1.TailnetSiteSpec{TailnetRef: tnv1.TailnetRef{Name: "lab"}}}
			for i := range 10 {
				site.Spec.Prefixes = append(site.Spec.Prefixes, tnv1.GatewayPrefix("10.9.0."+strconv.Itoa(i+1)+"/32"))
			}
			if err := c.reader.(client.Client).Create(context.Background(), site); err != nil {
				t.Fatal(err)
			}
			return c, cookies
		},
		verify: func(t *testing.T, _ *testConsole, dom string) {
			if !regexp.MustCompile(`>1 of [2-9] targets shown<`).MatchString(dom) || !strings.Contains(dom, "<summary>10 entries</summary>") {
				t.Errorf("the site is not found by its tenth prefix:\n%s", dom)
			}
		}}
	// The filter: words in any case and without accents, and the ticked person whatever the words.
	people := func(t *testing.T) (*testConsole, []*http.Cookie) {
		c := newGrantConsole(t)
		op, _, _ := fakeOperator(t, manyPeople(5000), `"{}"`)
		c.dir = newDirectory(op.URL, tokenFile(t, "tok"))
		return c, c.admin(t)
	}
	const hiddenPerson = `<label class="check" hidden=""><input type="checkbox" name="sources"`
	checks["people filter"] = check{path: "/grants/new", query: "?target=lab/ingress/apps/wiki&people=MULLER+zoe", still: true, setup: people,
		verify: func(t *testing.T, _ *testConsole, dom string) {
			if !strings.Contains(dom, `<div class="filter" data-filter="people">`) || !strings.Contains(dom, ">1 of 5000 shown</p>") ||
				strings.Count(dom, hiddenPerson) != 4999 || !strings.Contains(dom, `<label class="check"><input type="checkbox" name="sources" value="https://id.example/104321@"> Zoë Müller-4321`) {
				t.Errorf("filter: %d people hidden", strings.Count(dom, hiddenPerson))
			}
		}}
	checks["people filter keeps the ticked"] = check{path: "/grants/new", still: true, setup: people,
		post: url.Values{"target": {"lab/ingress/apps/wiki"}, "ports": {"0"}, "sources": {"https://id.example/100007@"}, "duration": {"8h"}, "people": {"müller"}},
		verify: func(t *testing.T, _ *testConsole, dom string) {
			if !strings.Contains(dom, ">2 of 5000 shown</p>") || strings.Count(dom, hiddenPerson) != 4998 ||
				!strings.Contains(dom, `<label class="check"><input type="checkbox" name="sources" value="https://id.example/100007@" checked=""> Staff 7 `) {
				t.Errorf("ticked person: %d people hidden", strings.Count(dom, hiddenPerson))
			}
		}}
	checks["audit row"] = check{path: "/audit", still: true, keepSession: true, setup: func(t *testing.T) (*testConsole, []*http.Cookie) {
		c := newGrantConsole(t)
		for _, e := range []auditEntry{{Action: "grant.create", Grant: "console-a", Tailnet: "lab"}, {Action: "grant.create", Grant: "console-b", Tailnet: "lab"},
			{Action: "grant.extend", Grant: "console-a", Tailnet: "lab"}} {
			if err := c.audit.append(context.Background(), e); err != nil {
				t.Fatal(err)
			}
		}
		return c, c.admin(t)
	},
		// A click on the time of the second row from the top, which is about console-b.
		act: `const cell = document.querySelectorAll("tr[data-href]")[1]?.cells[2];
cell?.dispatchEvent(new MouseEvent("click", {bubbles: true, button: 0}));`,
		verify: func(t *testing.T, _ *testConsole, dom string) {
			contains(t, "history after a click on a row", dom, []string{"Only the entries about <strong>grant console-b</strong>", "<code>console-b</code>"},
				[]string{"console-a", "data-href"})
		}}
	for name, tc := range checks {
		t.Run(name, func(t *testing.T) {
			c, cookies := tc.setup(t)
			c.poll = 300 * time.Millisecond
			var pages atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// The browser cannot be handed the __Host- cookie, so the test server adds it.
				if r.URL.Path == tc.path && (pages.Add(1) == 1 || tc.keepSession) {
					for _, ck := range cookies {
						r.AddCookie(ck)
					}
				}
				if r.URL.Path == tc.path && tc.post != nil {
					resp := c.post(t, "/grants", cookies, tc.post)
					maps.Copy(w.Header(), resp.Header)
					w.WriteHeader(resp.StatusCode)
					_, _ = io.Copy(w, resp.Body)
					return
				}
				switch {
				case tc.act != "" && r.URL.Path == "/static/act.js":
					w.Header().Set("Content-Type", "text/javascript")
					_, _ = io.WriteString(w, tc.act)
				case tc.act != "" && r.URL.Path == tc.path:
					rec := httptest.NewRecorder()
					c.h.ServeHTTP(rec, r)
					maps.Copy(w.Header(), rec.Header())
					w.Header().Del("Content-Length")
					w.WriteHeader(rec.Code)
					_, _ = io.WriteString(w, strings.Replace(rec.Body.String(), "</body>", `<script type="module" src="/static/act.js"></script></body>`, 1))
				default:
					c.h.ServeHTTP(w, r)
				}
				if r.URL.Path == tc.path && pages.Load() == 1 && tc.change != nil {
					tc.change(t, c)
				}
			}))
			t.Cleanup(srv.Close)
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			args := []string{"--headless=new", "--disable-gpu", "--no-sandbox", "--user-data-dir=" + t.TempDir(), "--dump-dom"}
			if tc.act == "" || tc.stays { // a navigation ends no virtual time budget of the browser
				args = append(args, "--virtual-time-budget=5000")
			}
			if tc.window != "" {
				args = append(args, "--window-size="+tc.window)
			}
			out, err := exec.CommandContext(ctx, browser, append(args, srv.URL+tc.path+tc.query)...).Output()
			if err != nil {
				t.Fatalf("browser: %v", err)
			}
			if pages.Load() < 2 && !tc.still {
				t.Fatalf("the module did not poll: %d page loads\n%s", pages.Load(), out)
			}
			tc.verify(t, c, string(out))
		})
	}
}
