package console

import (
	"cmp"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	"tsunaro.io/tailnet-operator/internal/headscale"
	"tsunaro.io/tailnet-operator/internal/policy"
)

const accessIssuer = "https://id.example"

var accessNow = time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)

// accessPolicy exercises every clause of the rule. Each rule's first port names it in the tests.
const accessPolicy = `{
  // HuJSON, as Headscale stores it
  "groups": {"group:staff": ["alice@"], "group:ops": ["bob@"], "group:pid": ["https://id.example/sub-1@"]},
  "grants": [
    {"src": ["alice@"], "dst": ["tag:wiki"], "ip": ["tcp:443"]},
    {"src": ["alice@example.com"], "dst": ["tag:db"], "ip": ["tcp:5432"]},
    {"src": ["https://id.example/sub-1@"], "dst": ["10.20.0.0/16"], "ip": ["tcp:22"]},
    {"src": ["group:staff"], "dst": ["tag:ci"], "ip": ["tcp:8001"]},
    {"src": ["group:ops"], "dst": ["tag:ops"], "ip": ["tcp:8002"]},
    {"src": ["autogroup:member"], "dst": ["tag:wiki"], "ip": ["tcp:80"]},
    {"src": ["*"], "dst": ["bob@"], "ip": ["tcp:8003"]},
    {"src": ["tag:ci", "autogroup:tagged", "100.64.0.9", "autogroup:danger-all"], "dst": ["tag:db"], "ip": ["tcp:8004"]},
    {"src": ["group:pid", "autogroup:member"], "dst": ["alice@"], "ip": ["tcp:8005"]},
    {"src": ["alice@"], "dst": ["tag:wiki"], "app": {"example.com/cap": [{}]}},
  ],
  "acls": [{"action": "accept", "src": ["alice@"], "dst": ["tag:git:2222", "tag:git:8006"]}],
}`

var accessUsers = []headscale.User{
	{ID: "2", Name: "bob", Email: "bob@example.com", ProviderID: "https://id.example/sub-2"},
	{ID: "1", Name: "alice", DisplayName: "Alice", Email: "alice@example.com", ProviderID: "https://id.example/sub-1"},
}

func ready(status string) []metav1.Condition {
	return []metav1.Condition{cond("Ready", status, "Granted")}
}

func accessObjects() tailnetObjects {
	soon := metav1.NewTime(accessNow.Add(2*time.Hour + 30*time.Minute))
	return tailnetObjects{
		ingresses: []tnv1.TailnetIngress{{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "wiki"},
			Spec:   tnv1.TailnetIngressSpec{AllowFrom: []string{"alice@", "group:ops"}, Exposes: []tnv1.Expose{{Port: 443}}},
			Status: tnv1.TailnetIngressStatus{Tag: "tag:wiki", Hosts: []string{"wiki.tail.example", "wiki-alt.tail.example"}}}},
		sites: []tnv1.TailnetSite{{ObjectMeta: metav1.ObjectMeta{Name: "office"},
			Spec: tnv1.TailnetSiteSpec{Prefixes: []tnv1.GatewayPrefix{"10.20.0.0/16"}}}},
		grants: []tnv1.TailnetGrant{
			// Same rule, but not recorded: never the source.
			{ObjectMeta: metav1.ObjectMeta{Name: "stale"}, Spec: tnv1.TailnetGrantSpec{Sources: []string{"alice@example.com"},
				Target: tnv1.GrantTarget{Tag: "tag:db"}, Ports: []int32{5432}}, Status: tnv1.TailnetGrantStatus{Conditions: ready("False")}},
			{ObjectMeta: metav1.ObjectMeta{Name: "db-alice"}, Spec: tnv1.TailnetGrantSpec{Sources: []string{"alice@example.com", "bob@"},
				Target: tnv1.GrantTarget{Tag: "tag:db"}, Ports: []int32{5432}, ExpiresAt: &soon}, Status: tnv1.TailnetGrantStatus{Conditions: ready("True")}},
		},
	}
}

// accessOrigins is the operator's record for accessPolicy: the ingress and one grant.
func accessOrigins() map[string]policy.Origin {
	return map[string]policy.Origin{
		grantKey([]string{"alice@"}, []string{"tag:wiki"}, []string{"tcp:443"}):           {Kind: policy.OriginIngress, Namespace: "apps", Name: "wiki"},
		grantKey([]string{"alice@example.com"}, []string{"tag:db"}, []string{"tcp:5432"}): {Kind: policy.OriginGrant, Name: "db-alice"},
	}
}

func byPort(rows []accessRow) map[string]accessRow {
	out := map[string]accessRow{}
	for _, r := range rows {
		out[strings.TrimPrefix(r.Ports[0], "tcp:")] = r
	}
	return out
}

func TestAccessRule(t *testing.T) {
	var sec accessSection
	data := tailnetData{Users: accessUsers, Policy: accessPolicy, Origins: accessOrigins()}
	if err := evaluate(&sec, data, providerID(accessIssuer+"/", "sub-1"), false, accessObjects(), accessNow); err != nil {
		t.Fatal(err)
	}
	personal, everyone := byPort(sec.Personal), byPort(sec.Everyone)
	join := func(v []string) string { return strings.Join(v, ",") }
	for port, want := range map[string]struct {
		via, target, name, source string
		expires                   detailed
	}{
		"443":  {"you", "tag:wiki", "ingress apps/wiki (wiki.tail.example, wiki-alt.tail.example)", "TailnetIngress apps/wiki", detailed{}}, // user name
		"5432": {"you", "tag:db", "", "TailnetGrant db-alice", detailed{"2h 30m", "2026-11-27 12:30 UTC"}},                                  // e-mail
		"22":   {"you", "10.20.0.0/16", "site office", "Base policy", detailed{}},                                                           // providerId
		"8001": {"group:staff", "tag:ci", "", "Base policy", detailed{}},                                                                    // own group
		"8005": {"group:pid", "your devices", "", "Base policy", detailed{}},                                                                // personal wins over everyone
	} {
		r, ok := personal[port]
		if !ok || join(r.Via) != want.via || r.Targets[0].Value != want.target || r.Targets[0].Name != want.name ||
			cmp.Or(r.Source.Ref, r.Source.Label) != want.source || r.Expires != want.expires {
			t.Errorf("personal %s = %+v (present %t), want %+v", port, r, ok, want)
		}
	}
	if r := personal["22"]; len(r.Targets) != 1 || join(r.Ports) != "tcp:22" {
		t.Errorf("rule as written: %+v", r)
	}
	acl := personal["2222"]
	if join(acl.Ports) != "2222,8006" || join(acl.Via) != "you" || len(acl.Targets) != 1 || acl.Targets[0].Value != "tag:git" || acl.Source.Label != "Base policy" {
		t.Errorf("ACL row = %+v", acl)
	}
	if len(sec.Personal) != 6 {
		t.Errorf("personal rows = %d, want 6 (no group:ops, no device sources, no app-only grant)", len(sec.Personal))
	}
	if len(everyone) != 2 || join(everyone["80"].Via) != "autogroup:member" || join(everyone["8003"].Via) != "*" ||
		everyone["8003"].Targets[0].Value != "a user's devices" || everyone["80"].Source.Label != "Base policy" {
		t.Errorf("everyone = %+v", sec.Everyone)
	}
	if sec.Unknown {
		t.Error("person not found")
	}
	// Both the personal and everyone rule cover wiki; their ports and provenance stay distinct.
	mine, shared := simpleRows(sec.Personal, sec.Everyone, false)
	if len(mine) != 6 || len(shared) != 0 {
		t.Fatalf("unexpected destinations: %+v / %+v", mine, shared)
	}
	var wiki *simpleRow
	for i := range mine {
		if mine[i].Target.Value == "tag:wiki" {
			wiki = &mine[i]
		}
	}
	if wiki == nil || wiki.Target.Title != "wiki.tail.example" || wiki.Target.Context != "apps/wiki" || wiki.Target.Address != "wiki-alt.tail.example" || join(wiki.Ports) != "tcp:80,tcp:443" || len(wiki.Rules) != 2 || wiki.Rules[1].Via[0] != "autogroup:member" {
		t.Fatalf("wiki: %+v", wiki)
	}
}

func TestSimpleDestinationKeepsRuleExpiries(t *testing.T) {
	wiki := target{Value: "tag:wiki", Title: "wiki.example"}
	other := target{Value: "tag:other", Title: "wiki.example"}
	masked := target{Masked: true, Title: "a user's devices"}
	expiry := detailed{"2h", "2026-11-27 12:00 UTC"}
	mine, _ := simpleRows([]accessRow{
		{Targets: []target{wiki}, Ports: []string{"tcp:443"}, Source: source{Label: "Base policy"}},
		{Targets: []target{wiki}, Ports: []string{"tcp:22", "tcp:443"}, Source: source{Label: "Console"}, Expires: expiry},
		{Targets: []target{other}, Ports: []string{"tcp:23"}},
		{Targets: []target{masked}, Ports: []string{"tcp:25"}},
		{Targets: []target{masked}, Ports: []string{"tcp:26"}},
	}, nil, false)
	if len(mine) != 4 {
		t.Fatalf("merged independent destinations: %+v", mine)
	}
	for _, d := range mine {
		if d.Target != wiki {
			continue
		}
		if strings.Join(d.Ports, ",") != "tcp:22,tcp:443" || len(d.Rules) != 2 || d.Rules[0].Expires.Text != "" || len(d.Rules[0].Ports) != 1 || d.Rules[1].Expires != expiry || len(d.Rules[1].Ports) != 2 {
			t.Fatalf("lost rule-specific scope: %+v", d)
		}
		return
	}
	t.Fatal("wiki missing")
}

// Ports ascend by number, a range by its first port and a string without a number first; text
// decides between equal numbers.
func TestPortOrder(t *testing.T) {
	want := []string{"*", "tcp:22", "udp:53", "80", "tcp:80", "tcp:443", "tcp:8000-8080", "tcp:9000"}
	for _, in := range [][]string{
		{"tcp:9000", "tcp:8000-8080", "tcp:443", "tcp:80", "80", "udp:53", "tcp:22", "*"},
		{"tcp:443", "80", "*", "tcp:9000", "tcp:22", "tcp:80", "tcp:8000-8080", "udp:53"},
	} {
		if slices.SortFunc(in, portOrder); !slices.Equal(in, want) {
			t.Errorf("got %v, want %v", in, want)
		}
	}
}

func TestAccessRuleIdentity(t *testing.T) {
	policy := `{"grants":[{"src":["@"],"dst":["tag:a"],"ip":["tcp:1"]},{"src":["autogroup:member"],"dst":["tag:b"],"ip":["tcp:2"]}]}`
	for name, tc := range map[string]struct {
		users           []headscale.User
		issuer, subject string
		unknown         bool
		personal        int
	}{
		"other issuer":         {accessUsers, "https://other.example", "sub-1", true, 0},
		"other subject":        {accessUsers, accessIssuer, "sub-9", true, 0},
		"no providerId":        {[]headscale.User{{Name: "alice"}}, accessIssuer, "", true, 0},
		"empty fields":         {[]headscale.User{{ProviderID: "https://id.example/s"}}, accessIssuer, "s", false, 0},
		"empty issuer segment": {accessUsers, accessIssuer + "//", "sub-1", false, 0},
	} {
		t.Run(name, func(t *testing.T) {
			var sec accessSection
			if err := evaluate(&sec, tailnetData{Users: tc.users, Policy: policy}, providerID(tc.issuer, tc.subject), false, tailnetObjects{}, accessNow); err != nil {
				t.Fatal(err)
			}
			if sec.Unknown != tc.unknown || len(sec.Personal) != tc.personal {
				t.Fatalf("section = %+v", sec)
			}
			if tc.unknown && len(sec.Everyone) != 0 {
				t.Fatal("an unknown person must see nothing")
			}
		})
	}
	if err := evaluate(&accessSection{}, tailnetData{Users: accessUsers, Policy: `{"grants": [alice@`}, providerID(accessIssuer, "sub-1"), false, tailnetObjects{}, accessNow); err == nil ||
		strings.Contains(err.Error(), "alice") {
		t.Fatalf("broken policy: %v", err)
	}
	var empty accessSection
	if err := evaluate(&empty, tailnetData{Users: accessUsers}, providerID(accessIssuer, "sub-1"), false, tailnetObjects{}, accessNow); err != nil || empty.Unknown {
		t.Fatalf("empty policy: %+v, %v", empty, err)
	}
}

// The rule of a user reference, case by case: one trailing "@" goes, the providerId wins at once,
// e-mail or name must name exactly one user, and nothing empty matches.
func TestResolveUser(t *testing.T) {
	users := []headscale.User{
		{ID: "1", Name: "Ada.Lovelace@example.com", ProviderID: "https://id.example/sub-ada"},
		{ID: "2", Name: "carl", Email: "carl@example.com", ProviderID: "https://id.example/sub-carl"},
		{ID: "3", Name: "twin", ProviderID: "https://id.example/sub-t1"},
		{ID: "4", Name: "twin", ProviderID: "https://id.example/sub-t2"},
		{ID: "5", Name: "https://id.example/sub-carl"}, // a name equal to another user's providerId
		{ID: "6"},
	}
	for ref, want := range map[string]string{
		"Ada.Lovelace@example.com@":    "1", // a name with "@" plus the trailing one
		"Ada.Lovelace@example.com":     "1", // the same name without it
		"carl@":                        "2", // a name without "@"
		"carl@example.com":             "2", // the e-mail
		"https://id.example/sub-ada@":  "1", // the providerId
		"https://id.example/sub-carl@": "2", // the providerId wins over user 5's name
		"twin@":                        "",  // two users, nobody
		"@":                            "",  // empty
		"":                             "",
		"ada.lovelace@example.com@":    "", // case matters
		"carl@@":                       "", // only one "@" goes
	} {
		got := ""
		if u := resolveUser(ref, users); u != nil {
			got = u.ID
		}
		if got != want {
			t.Errorf("resolveUser(%q) = %q, want %q", ref, got, want)
		}
	}
}

// A person whose Headscale name carries an "@" (an Entra sign-in name) is found in groups and
// sources written with the trailing "@"; a name two users share names neither.
func TestAccessRuleAtInName(t *testing.T) {
	users := []headscale.User{
		{ID: "1", Name: "Ada.Lovelace@example.com", ProviderID: accessIssuer + "/sub-ada"},
		{ID: "2", Name: "twin", ProviderID: accessIssuer + "/sub-t1"},
		{ID: "3", Name: "twin", ProviderID: accessIssuer + "/sub-t2"},
	}
	policy := `{"groups": {"group:devs": ["Ada.Lovelace@example.com@", "twin@"]},
	  "grants": [
	    {"src": ["group:devs"], "dst": ["tag:ci"], "ip": ["tcp:1"]},
	    {"src": ["Ada.Lovelace@example.com@"], "dst": ["tag:db"], "ip": ["tcp:2"]},
	    {"src": ["autogroup:member"], "dst": ["Ada.Lovelace@example.com@"], "ip": ["tcp:3"]},
	    {"src": ["twin@"], "dst": ["tag:x"], "ip": ["tcp:4"]}]}`
	for sub, want := range map[string]string{"sub-ada": "tcp:1 group:devs; tcp:2 you", "sub-t1": ""} {
		var sec accessSection
		if err := evaluate(&sec, tailnetData{Users: users, Policy: policy}, providerID(accessIssuer, sub), false, tailnetObjects{}, accessNow); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range sec.Personal {
			got = append(got, strings.Join(r.Ports, ",")+" "+strings.Join(r.Via, ","))
		}
		if strings.Join(got, "; ") != want {
			t.Errorf("%s: personal = %q, want %q", sub, got, want)
		}
		if sub == "sub-ada" && (len(sec.Everyone) != 1 || sec.Everyone[0].Targets[0].Value != "your devices") {
			t.Errorf("everyone = %+v", sec.Everyone)
		}
	}
}

// The first five expectations are Headscale's own (hscontrol/types/users_test.go at v0.29.7); the
// next two are subjects that the URL encoding changes.
func TestProviderID(t *testing.T) {
	for _, tc := range [][3]string{
		{"https://oidc.example.com/", "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx", "https://oidc.example.com/xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"},
		{"HTTPS://oidc.example.com/", "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx", "https://oidc.example.com/xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"},
		{"https://login.microsoftonline.com//v2.0", "I-70OQnj3TogrNSfkZQqB3f7dGwyBWSm1dolHNKrMzQ", "https://login.microsoftonline.com/v2.0/I-70OQnj3TogrNSfkZQqB3f7dGwyBWSm1dolHNKrMzQ"},
		{"oidc/", "sub/", "oidc/sub"},
		{"   oidc/   ", "   sub   ", "oidc/sub"},
		{"https://tenant.eu.auth0.com/", "auth0|64f1c0ffee", "https://tenant.eu.auth0.com/auth0%7C64f1c0ffee"},
		{"https://id.example.com", "user name", "https://id.example.com/user%20name"},
		{"", "sub", ""},
		{"https://oidc.example.com", "", ""},
	} {
		if got := providerID(tc[0], tc[1]); got != tc[2] {
			t.Errorf("providerID(%q, %q) = %q, want %q", tc[0], tc[1], got, tc[2])
		}
	}
}

// An ACL gives one row per distinct port set, with exactly the destinations that carry it.
func TestACLRows(t *testing.T) {
	_, _, rules, err := parseLive(`{"acls": [{"action": "accept", "proto": "tcp", "src": ["alice@"],
		"dst": ["tag:a:80", "tag:b:443", "tag:c:80", "tag:b:8443,443"]}]}`)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rules {
		got = append(got, strings.Join(r.dst, ",")+" "+strings.Join(r.ports, ","))
	}
	if want := "tag:a,tag:c tcp:80; tag:b tcp:443,tcp:8443"; strings.Join(got, "; ") != want {
		t.Errorf("rows = %q, want %q", got, want)
	}
}

// The source rule, case by case: a recorded grant has its recorded source, any other rule the
// base policy, and without a record every source is unknown.
func TestAccessSource(t *testing.T) {
	soon := metav1.NewTime(accessNow.Add(time.Hour))
	objs := tailnetObjects{grants: []tnv1.TailnetGrant{
		{ObjectMeta: metav1.ObjectMeta{Name: "console-ab12", Labels: map[string]string{managedByLabel: managedBy}}, Spec: tnv1.TailnetGrantSpec{ExpiresAt: &soon}},
		{ObjectMeta: metav1.ObjectMeta{Name: "from-git", Labels: map[string]string{managedByLabel: "flux"}}},
	}}
	rule := func(port string, grant bool) liveRule {
		return liveRule{src: []string{"alice@"}, dst: []string{"tag:db"}, ports: []string{port}, grant: grant}
	}
	key := func(port string) string { return grantKey([]string{"alice@"}, []string{"tag:db"}, []string{port}) }
	record := map[string]policy.Origin{
		key("tcp:1"): {Kind: policy.OriginGrant, Name: "console-ab12"},
		key("tcp:2"): {Kind: policy.OriginGrant, Name: "from-git"},
		key("tcp:3"): {Kind: policy.OriginIngress, Namespace: "shop", Name: "db"},
		key("tcp:4"): {Kind: policy.OriginEgress, Namespace: "billing", Name: "oracle"},
		key("tcp:5"): {Kind: policy.OriginSpoke, Name: "kc"},
		key("tcp:6"): {Kind: policy.OriginGrant, Name: "gone"},
		key("tcp:7"): {Kind: "Future"},
		key("tcp:9"): {Kind: policy.OriginIngress, Namespace: "acl", Name: "never"},
	}
	for _, tc := range []struct {
		rule    liveRule
		origins map[string]policy.Origin
		want    source
		expires string
	}{
		{rule("tcp:1", true), record, source{"console", "Console", "", "TailnetGrant console-ab12", ""}, "1h 00m"},
		{rule("tcp:2", true), record, source{"cr", "Operator CR", "", "TailnetGrant from-git", ""}, ""},
		{rule("tcp:3", true), record, source{"cr", "Operator CR", "application shop", "TailnetIngress shop/db", ""}, ""},
		{rule("tcp:4", true), record, source{"cr", "Operator CR", "application billing", "TailnetEgress billing/oracle", ""}, ""},
		{rule("tcp:5", true), record, source{"spoke", "Spoke", "", "", "kc"}, ""},
		{rule("tcp:6", true), record, source{"cr", "Operator CR", "", "TailnetGrant gone", ""}, ""}, // not in the cache yet
		{rule("tcp:7", true), record, source{"unknown", "unknown", "", "", ""}, ""},
		{rule("tcp:8", true), record, source{"base", "Base policy", "", "", ""}, ""},  // not recorded
		{rule("tcp:9", false), record, source{"base", "Base policy", "", "", ""}, ""}, // an ACL is never recorded
		{rule("tcp:8", true), map[string]policy.Origin{}, source{"base", "Base policy", "", "", ""}, ""},
		{rule("tcp:1", true), nil, source{"unknown", "unknown", "", "", ""}, ""}, // no record
	} {
		got, expires := sourceOf(tc.rule, tc.origins, objs, accessNow)
		if got != tc.want || expires.Text != tc.expires {
			t.Errorf("%s (record %t) = %+v %q, want %+v %q", tc.rule.ports[0], tc.origins != nil, got, expires.Text, tc.want, tc.expires)
		}
	}
}

func TestRemaining(t *testing.T) {
	for d, want := range map[time.Duration]string{
		-time.Second: "expired", 0: "expired", 20 * time.Second: "1m", 59*time.Minute + time.Second: "60m",
		time.Hour: "1h 00m", 47*time.Hour + 59*time.Minute: "47h 59m", 48 * time.Hour: "2 days", 100 * time.Hour: "4 days",
	} {
		if got := remaining(d); got != want {
			t.Errorf("remaining(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestAccessEmptyTailnets(t *testing.T) {
	sections := []accessSection{{Tailnet: "edge"}, {Tailnet: "unregistered", Unknown: true}, {Tailnet: "down", Problem: true},
		{Tailnet: "shared", Everyone: []accessRow{{Targets: []target{{Title: "billing"}}}}}}
	got := accessResults(sections, "", false)
	if len(got.Sections) != 1 || got.Sections[0].Tailnet != "down" || got.Matched {
		t.Errorf("simple must omit empty tailnets but keep read failures: %+v", got)
	}
	if result := accessResults(sections, "billing", false); !result.Matched || len(result.Sections) != 2 || len(result.Sections[1].Shared) != 1 {
		t.Errorf("search missed a tailnet with only everyone rules: %+v", result)
	}
	if adv := accessResults(sections, "", true); len(adv.Sections) != len(sections) {
		t.Errorf("advanced lost diagnostic sections: %+v", adv)
	}
}

func TestAccessPage(t *testing.T) {
	objs := []client.Object{
		&tnv1.Tailnet{ObjectMeta: metav1.ObjectMeta{Name: "lab"}},
		&tnv1.Tailnet{ObjectMeta: metav1.ObjectMeta{Name: "down"}},
		&tnv1.TailnetIngress{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "wiki"},
			Spec: tnv1.TailnetIngressSpec{TailnetRef: tnv1.TailnetRef{Name: "lab"}, AllowFrom: []string{"alice@", "bob@example.com"},
				Exposes: []tnv1.Expose{{Port: 443}}},
			Status: tnv1.TailnetIngressStatus{Tag: "tag:wiki", Hosts: []string{`<i>wiki</i>`}}},
	}
	c := newTestConsole(t, nil, objs...)
	if resp := c.do(t, http.MethodGet, "/access", nil); resp.StatusCode != http.StatusFound ||
		!strings.HasPrefix(resp.Header.Get("Location"), "/auth/login?return=%2Faccess") {
		t.Fatalf("no session: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	// The provider identifier names the test IdP, which exists only now.
	users, _ := json.Marshal([]headscale.User{
		{ID: "1", Name: "alice", Email: "alice@example.com", ProviderID: c.idp.srv.URL + "/" + testSubject},
		{ID: "2", Name: "bob", DisplayName: "Bob Secret", Email: "bob@example.com", ProviderID: c.idp.srv.URL + "/other"},
	})
	policy, _ := json.Marshal(`{"groups":{"group:ops":["bob@"]},"grants":[` +
		`{"src":["alice@","bob@example.com"],"dst":["tag:wiki"],"ip":["tcp:443"]},` +
		`{"src":["alice@"],"dst":["tag:db-prod-2"],"ip":["tcp:5432"]},` +
		`{"src":["group:ops"],"dst":["tag:secret-ops"],"ip":["tcp:9"]},` +
		`{"src":["autogroup:member"],"dst":["tag:billing","tag:docs"],"ip":["tcp:8443"]},` +
		`{"src":["autogroup:member"],"dst":["bob@"],"ip":["tcp:22"]}]}`)
	origins := `,"origins":[{"src":["alice@","bob@example.com"],"dst":["tag:wiki"],"ip":["tcp:443"],"kind":"TailnetIngress","namespace":"apps","name":"wiki"},` +
		`{"src":["alice@"],"dst":["tag:db-prod-2"],"ip":["tcp:5432"],"kind":"Spoke","name":"kc"}]`
	op, _, _ := fakeOperator(t, string(users), string(policy)+origins)
	c.dir = newDirectory(op.URL, tokenFile(t, "tok"))
	sc := cookie(c.signIn(t, flow{returnTo: "/access"}, map[string]any{"groups": []string{"users"}}), sessionCookie)
	// A spoke's name stands in the badge, as written, with no line under it.
	const spokeBadge = `<span class="badge badge--spoke">Spoke: <span class="badge__name">kc</span></span>`
	for _, view := range []struct {
		path, preview string
		want, not     []string
	}{
		{"/access", "access.html",
			[]string{`<article class="entry access-entry">`, "<strong>&lt;i&gt;wiki&lt;/i&gt;</strong>", `<span class="target__name">apps/wiki</span>`, "Why do I have access?", "badge--cr",
				spokeBadge, `aria-current="page">Simple`, "advanced view"},
			[]string{"For everyone", "Matched by", "autogroup:member", "tag:billing"}},
		{"/access?q=BILLING+8443", "access-search.html",
			[]string{"<h3>For everyone</h3>", "tag:billing", "tcp:8443", `href="/access?view=advanced&amp;q=BILLING%208443"`},
			[]string{"tag:docs", "tag:wiki", "<h3>Personal</h3>"}},
		{"/access?view=advanced&q=docs", "access-advanced-search.html",
			[]string{"<h3>For everyone</h3>", "tag:docs", "autogroup:member", `href="/access?q=docs"`, `name="view" value="advanced"`},
			[]string{"tag:billing", "tag:wiki"}},
		{"/access?q=8443+5432", "access-no-match.html",
			[]string{"No matching destination", `href="/access">Clear`}, []string{"<h2><code>lab</code></h2>", "tag:billing", "tag:db-prod-2", "/requests/new"}},
		{"/access?q=apps%2Fwiki", "access-search-personal.html",
			[]string{"<h3>Personal</h3>", "tcp:443", "&lt;i&gt;wiki&lt;/i&gt;"}, []string{"tag:docs", "<h3>For everyone</h3>"}},
		{"/access?view=advanced", "access-advanced.html",
			[]string{"<h3>Personal</h3>", "<h3>For everyone</h3>", "<th>Matched by</th>", "<th>Source</th>", "tag:wiki",
				`<span class="target__name wrap">ingress apps/wiki (&lt;i&gt;wiki&lt;/i&gt;)`, "TailnetIngress apps/wiki", "autogroup:member",
				"a user&#39;s devices", "Base policy", spokeBadge, `aria-current="page">Advanced`},
			[]string{"application apps"}},
	} {
		resp := c.do(t, http.MethodGet, view.path, []*http.Cookie{sc})
		body, _ := io.ReadAll(resp.Body)
		html := string(body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d", view.path, resp.StatusCode)
		}
		for _, want := range append(view.want, "cannot provide this tailnet", `aria-current="page">My access`) {
			if !strings.Contains(html, want) {
				t.Errorf("%s lacks %q", view.path, want)
			}
		}
		for _, leak := range append(view.not, "bob", "Bob Secret", "secret-ops", "group:ops", "<i>wiki", c.idp.srv.URL+"/other") {
			if strings.Contains(html, leak) {
				t.Errorf("%s contains %q", view.path, leak)
			}
		}
		writePreview(t, view.preview, html)
	}
	for _, leak := range []string{"alice", "bob", testSubject, "tok"} {
		if strings.Contains(c.logs.String(), leak) {
			t.Errorf("log contains %q:\n%s", leak, c.logs)
		}
	}
}

// A destination carries a network when it is a host alias, an address, a prefix or "*". An
// address as search word then finds it, in either address family; every other word stays a text
// comparison.
func TestAccessAddressSearch(t *testing.T) {
	const policy = `{
	  "hosts": {"shop-db": "10.20.30.0/24", "printer": "10.40.0.5", "lab-v6": "2001:db8:1::/48"},
	  "grants": [
	    {"src": ["alice@"], "dst": ["shop-db"], "ip": ["tcp:5432"]},
	    {"src": ["alice@"], "dst": ["printer"], "ip": ["tcp:9100"]},
	    {"src": ["alice@"], "dst": ["lab-v6"], "ip": ["tcp:9000"]},
	    {"src": ["alice@"], "dst": ["10.50.0.0/16"], "ip": ["tcp:22"]},
	    {"src": ["alice@"], "dst": ["10.60.0.7"], "ip": ["tcp:80"]},
	    {"src": ["alice@"], "dst": ["tag:wiki"], "ip": ["tcp:8080"]},
	    {"src": ["alice@"], "dst": ["*"], "ip": ["tcp:443"]}]}`
	var sec accessSection
	if err := evaluate(&sec, tailnetData{Users: accessUsers, Policy: policy}, providerID(accessIssuer, "sub-1"), false, tailnetObjects{}, accessNow); err != nil {
		t.Fatal(err)
	}
	found := func(query string) string {
		rows := searchDestinations("lab", "personal", sec.Personal, strings.Fields(strings.ToLower(query)))
		var ports []string
		for _, r := range rows {
			ports = append(ports, strings.TrimPrefix(r.Ports[0], "tcp:"))
		}
		slices.Sort(ports)
		return strings.Join(ports, ",")
	}
	for query, want := range map[string]string{
		"10.20.30.9":    "443,5432", // inside the alias prefix, and "*"
		"10.40.0.5":     "443,9100", // the alias is a single address
		"2001:db8:1::5": "443,9000", // IPv6 inside the alias prefix
		"10.50.1.2":     "22,443",   // inside a prefix written as the destination
		"10.60.0.7":     "443,80",   // the destination is that address
		"10.99.0.1":     "443",      // outside every network: only "*" is left
		"2001:db8:9::1": "443",      // outside, other family
		"shop-db":       "5432",     // a word that is no address stays a text comparison
		"10.20.30.0/24": "5432",     // the alias shows its value, so the text matches
		"wiki":          "8080",     // a tag has no network and is found as text
	} {
		if got := found(query); got != want {
			t.Errorf("search %q = %q, want %q", query, got, want)
		}
	}
	byPorts := map[string]target{}
	for _, r := range sec.Personal {
		byPorts[strings.TrimPrefix(r.Ports[0], "tcp:")] = r.Targets[0]
	}
	if alias := byPorts["5432"]; alias.Name != "10.20.30.0/24" || alias.Address != "10.20.30.0/24" || alias.Net.String() != "10.20.30.0/24" {
		t.Errorf("alias target = %+v", alias)
	}
	if tag := byPorts["8080"]; tag.Net.IsValid() || tag.Any {
		t.Errorf("a tag has no network: %+v", tag)
	}
	if any := byPorts["443"]; !any.Any || any.Net.IsValid() {
		t.Errorf("\"*\" covers every address without a network of its own: %+v", any)
	}
}

// An admin reads another person's access: the same evaluation, other words, and no way to act
// for them. Everybody else is refused and never learns who was asked about.
func TestAccessOtherPerson(t *testing.T) {
	c := newTestConsole(t, nil,
		&tnv1.Tailnet{ObjectMeta: metav1.ObjectMeta{Name: "lab"}},
		&tnv1.Tailnet{ObjectMeta: metav1.ObjectMeta{Name: "edge"}},
		&tnv1.Tailnet{ObjectMeta: metav1.ObjectMeta{Name: "down"}})
	bob := c.idp.srv.URL + "/sub-bob"
	const label = "Bob Builder · bob@example.com"
	users, _ := json.Marshal([]headscale.User{
		{ID: "1", Name: "alice", Email: "alice@example.com", ProviderID: c.idp.srv.URL + "/" + testSubject},
		{ID: "2", Name: "bob", DisplayName: "Bob Builder", Email: "bob@example.com", ProviderID: bob},
		{ID: "3", Name: "ghost-never-signed-in"},
	})
	live, _ := json.Marshal(`{"groups":{"group:ops":["bob@"]},"grants":[` +
		`{"src":["bob@"],"dst":["tag:db"],"ip":["tcp:5432"]},` +
		`{"src":["group:ops"],"dst":["tag:ops"],"ip":["tcp:9"]},` +
		`{"src":["autogroup:member"],"dst":["bob@"],"ip":["tcp:22"]}]}`)
	// Two tailnets answer with the same users, so a provider identifier appears twice; the third
	// answers not at all.
	op := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/tailnets/down/") {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/users"):
			_, _ = w.Write([]byte(`{"users":` + string(users) + `}`))
		case strings.HasSuffix(r.URL.Path, "/policy"):
			_, _ = w.Write([]byte(`{"policy":` + string(live) + `}`))
		default:
			_, _ = w.Write([]byte(`{"nodes":[]}`))
		}
	}))
	t.Cleanup(op.Close)
	c.dir = newDirectory(op.URL, tokenFile(t, "tok"))
	admin := cookie(c.signIn(t, flow{returnTo: "/access"}, map[string]any{"groups": []string{"admins"}}), sessionCookie)
	body := func(t *testing.T, target string, sc *http.Cookie, status int) string {
		t.Helper()
		resp := c.do(t, http.MethodGet, target, []*http.Cookie{sc})
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != status {
			t.Fatalf("%s: status %d, want %d", target, resp.StatusCode, status)
		}
		return string(raw)
	}
	person := "/access?person=" + url.QueryEscape(bob)
	for _, view := range []struct {
		path, preview string
		want, not     []string
	}{
		{person, "access-person.html",
			[]string{"<h1>Access of " + label + "</h1>", "This person directly", "tag:db", "tag:ops",
				"You are reading another person's access.", `href="/access">Back to my access`, `href="/access/people">Choose another person`,
				`href="/access?view=advanced&amp;person=`, `<input type="hidden" name="person" value="` + bob + `">`},
			[]string{"Request access", "No tailnet has a user"}},
		{person + "&view=advanced", "access-person-advanced.html",
			[]string{"this person&#39;s devices", "<code>this person</code>", "group:ops", `href="/access?person=`},
			[]string{"Request access", "your devices", "<code>you</code>"}},
	} {
		html := body(t, view.path, admin, http.StatusOK)
		for _, want := range append(view.want, "cannot provide this tailnet") {
			if !strings.Contains(html, want) {
				t.Errorf("%s lacks %q", view.path, want)
			}
		}
		for _, leak := range view.not {
			if strings.Contains(html, leak) {
				t.Errorf("%s contains %q", view.path, leak)
			}
		}
		writePreview(t, view.preview, html)
	}
	// The admin's own view keeps its words and the way to the list.
	if own := body(t, "/access", admin, http.StatusOK); !strings.Contains(own, "<h1>My access</h1>") ||
		!strings.Contains(own, `href="/access/people">View another person's access`) || strings.Contains(own, label) {
		t.Error("own view changed")
	}
	// An identifier nobody has: the page says so instead of showing an empty result.
	if unknown := body(t, "/access?person="+url.QueryEscape(c.idp.srv.URL+"/sub-nobody"), admin, http.StatusOK); !strings.Contains(unknown, "No tailnet has a user with this identifier.") {
		t.Error("unknown person unannounced")
	}
	people := body(t, "/access/people", admin, http.StatusOK)
	if n := strings.Count(people, label); n != 1 {
		t.Errorf("%q listed %d times, want once", label, n)
	}
	for _, want := range []string{`href="/access?person=` + url.QueryEscape(bob) + `"`, "alice · alice@example.com",
		"The operator cannot provide this tailnet's users or policy right now: <code>down</code>"} {
		if !strings.Contains(people, want) {
			t.Errorf("people page lacks %q", want)
		}
	}
	if strings.Contains(people, "ghost-never-signed-in") {
		t.Error("a user without a provider identifier cannot be looked at")
	}
	writePreview(t, "access-people.html", people)
	// A user may read neither, and the refusal names nobody.
	user := cookie(c.signIn(t, flow{returnTo: "/access"}, map[string]any{"groups": []string{"users"}}), sessionCookie)
	for _, target := range []string{person, person + "&view=advanced", "/access/people"} {
		html := body(t, target, user, http.StatusForbidden)
		for _, leak := range []string{label, bob, "sub-bob", "tag:db"} {
			if strings.Contains(html, leak) {
				t.Errorf("%s as user contains %q", target, leak)
			}
		}
	}
	for _, leak := range []string{"alice", "bob", "Bob", testSubject, "tok"} {
		if strings.Contains(c.logs.String(), leak) {
			t.Errorf("log contains %q:\n%s", leak, c.logs)
		}
	}
}
