package console

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/signal"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	"tsunaro.io/tailnet-operator/internal/broker"
	"tsunaro.io/tailnet-operator/internal/headscale"
)

// demoGateways lets the fake operator answer the gateway and fragment paths too: one gateway of
// this cluster whose Pod is stale, one current gateway on the spoke, and a fragment of spoke
// "alpha" waiting for a release. It takes every change and does nothing, so the pages and the
// audit entries can be looked at without a cluster.
func demoGateways(op *httptest.Server) {
	inner := op.Config.Handler
	gateways := map[string]any{"gateways": []gatewayRow{
		{Name: "lab-gw", Hostname: "gw-lab", Ready: apiCondition{Status: "True", Reason: "FreshRuntimeReady"},
			Workload: apiCondition{Status: "False", Reason: "PodTemplateStale",
				Message: "StatefulSet follows the spec; delete Pod lab-gw-0 to apply it (OnDelete). The running Pod keeps serving. Routes not yet advertised: 10.44.0.0/16, 10.45.0.0/16."},
			PodUID: "4f1d6c62-demo-4a1e-9b55-0a2c7f9d1234", Restartable: true},
		{Cluster: "alpha", Name: "alpha-gw", Hostname: "gw-alpha", Ready: apiCondition{Status: "True", Reason: "FreshRuntimeReady"},
			Workload: apiCondition{Status: "True", Reason: "PodCurrent"}},
	}}
	fragment := fragmentState{Spoke: "alpha", Approval: "Manual", FetchedHash: "sha256:1", ApprovedHash: "sha256:0", PendingHash: "sha256:1",
		Diff: fragmentDiff{
			TagsAdded:     []string{`"tag:egress-alpha-db": ["group:admins"]`},
			RoutesAdded:   []string{`"10.9.0.5/32": ["tag:fabric"]`},
			GrantsRemoved: []string{`{"src":["tag:egress-alpha-db"],"dst":["10.9.0.4/32"],"ip":["tcp:5432"]}`},
		}}
	op.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost, r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		// The Tailnet "edge" has the people of "lab", an empty policy and no node.
		case r.URL.Path == "/v1/tailnets/edge/users":
			r.URL.Path = "/v1/tailnets/lab/users"
			inner.ServeHTTP(w, r)
		case r.URL.Path == "/v1/tailnets/edge/policy":
			_, _ = w.Write([]byte(`{"policy":"{}"}`))
		case r.URL.Path == "/v1/tailnets/edge/nodes":
			_, _ = w.Write([]byte(`{"nodes":[]}`))
		case r.URL.Path == "/v1/tailnets/lab/gateways":
			_ = json.NewEncoder(w).Encode(gateways)
		case r.URL.Path == "/v1/tailnets/lab/spokes/alpha/fragment":
			_ = json.NewEncoder(w).Encode(fragment)
		default:
			inner.ServeHTTP(w, r)
		}
	})
}

// TestDemo serves the console with sample data on a local address, for a look at the pages in a
// browser:
//
//	CONSOLE_DEMO=127.0.0.1:8090 go test ./internal/console -run TestDemo -timeout 0 -v
//
// It is not a way to run the console. The data is made up, and this test server puts one session
// into every request, because a browser does not keep the __Host- cookie over plain HTTP. The
// session ends after its hour, which shows the notice of the live update. The site "office"
// changes its state every 15 seconds; the overview also shows a stale gateway, a spoke
// fragment waiting for a release and the key of spoke "zeta" waiting for an approval. Grant management is on with four-eyes approval, observation
// every minute and a retention of 30 days; its audit
// log lives in a temporary directory that the test removes when it stops. The Tailnet "lab"
// permits grants for everyone, the Tailnet "edge" does not; both know 5,000 people. "?as=admin2" and
// "?as=user" switch to the second admin Bob and the user Carol, "?as=admin" back. As an admin, "Policy"
// shows the live document of both tailnets and "/access/people" leads to anybody else's access;
// a search for 10.41.7.9 in My access finds the printer behind its host alias. Stop with Ctrl-C.
func TestDemo(t *testing.T) {
	addr := os.Getenv("CONSOLE_DEMO")
	if addr == "" {
		t.Skip("CONSOLE_DEMO not set")
	}
	objs := sampleObjects()
	lab := objs[0].(*tnv1.Tailnet)
	lab.Spec.Policy.GrantSourceAllowlist = []string{everyone}
	// Spoke zeta holds no API key: it asks the hub with a key that waits for an approval.
	asked := time.Now().Add(-20 * time.Minute)
	lab.Status.Spokes[0].HubKey = accessKey
	lab.Annotations = map[string]string{broker.Annotation: broker.State{"zeta": {Requested: accessKey, RequestedAt: &asked}}.Encode()}
	// Two HTTP exposes share port 443: the forms list it once.
	objs = append(objs, &tnv1.TailnetIngress{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "tools"},
		Spec: tnv1.TailnetIngressSpec{TailnetRef: tnv1.TailnetRef{Name: "lab"},
			Exposes: []tnv1.Expose{{Name: "app", Mode: "http", Port: 443}, {Name: "pgweb", Mode: "http", Port: 443}, {Name: "ssh", Port: 22}}},
		Status: tnv1.TailnetIngressStatus{Tag: "tag:tools", Hosts: []string{"tools.tail.example", "pgweb.tail.example"},
			Conditions: []metav1.Condition{cond("Ready", "True", "Ready")}}})
	// A second Tailnet that writes its policy and does not permit grants for everyone.
	objs = append(objs, &tnv1.Tailnet{ObjectMeta: metav1.ObjectMeta{Name: "edge"},
		Spec:   tnv1.TailnetSpec{Server: "https://hs-edge.example", Policy: tnv1.PolicySpec{BaseConfigMap: "base", Mode: "Apply"}},
		Status: tnv1.TailnetStatus{Version: "0.29.7", Conditions: []metav1.Condition{cond("PolicyApplied", "True", "Applied")}}},
		&tnv1.TailnetIngress{ObjectMeta: metav1.ObjectMeta{Namespace: "edge", Name: "portal"},
			Spec: tnv1.TailnetIngressSpec{TailnetRef: tnv1.TailnetRef{Name: "edge"}, Exposes: []tnv1.Expose{{Name: "web", Mode: "http", Port: 443}}},
			Status: tnv1.TailnetIngressStatus{Tag: "tag:portal", Hosts: []string{"portal.edge.example"},
				Conditions: []metav1.Condition{cond("Ready", "True", "Ready")}}})
	for i := range 14 { // more than a list of the map shows one by one
		status := "True"
		if i == 13 {
			status = "False"
		}
		objs = append(objs, &tnv1.TailnetSite{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("branch-%02d", i)},
			Spec: tnv1.TailnetSiteSpec{TailnetRef: tnv1.TailnetRef{Name: "lab"}, Owner: "network team",
				Prefixes: []tnv1.GatewayPrefix{tnv1.GatewayPrefix(fmt.Sprintf("10.%d.0.0/16", 40+i))}},
			Status: tnv1.TailnetSiteStatus{Conditions: []metav1.Condition{cond("Ready", status, "Ready")}}})
	}
	var hosts []tnv1.GatewayPrefix // a target label wider than the form
	for i := range 24 {
		hosts = append(hosts, tnv1.GatewayPrefix(fmt.Sprintf("10.98.%d.%d/32", 100+i, 10+i)))
	}
	objs = append(objs, &tnv1.TailnetSite{ObjectMeta: metav1.ObjectMeta{Name: "datacentre-hosts"},
		Spec:   tnv1.TailnetSiteSpec{TailnetRef: tnv1.TailnetRef{Name: "lab"}, Owner: "platform team", Prefixes: hosts},
		Status: tnv1.TailnetSiteStatus{Conditions: []metav1.Condition{cond("Ready", "True", "Ready")}}})
	// An ingress with many hosts, one of them long: the address column of My access must wrap.
	// It admits everyone signed in: the overview marks it "Broad source".
	objs = append(objs, &tnv1.TailnetIngress{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "storefront"},
		Spec: tnv1.TailnetIngressSpec{TailnetRef: tnv1.TailnetRef{Name: "lab"}, AllowFrom: []string{everyone},
			Exposes: []tnv1.Expose{{Name: "web", Mode: "http", Port: 443}}},
		Status: tnv1.TailnetIngressStatus{Tag: "tag:shop", Conditions: []metav1.Condition{cond("Ready", "True", "Ready"), cond("BroadSource", "True", "Broad")},
			Hosts: []string{"shop.tail.example", "checkout.shop.tail.example", "api.shop.tail.example", "admin.shop.tail.example",
				"storefront-preview-feature-long-branch-name-0123456789.shop.staging.tail.example", "status.shop.tail.example"}}})
	// Three egresses of this cluster: working, without its route, and with its nodes offline.
	egress := func(ns, name, tag string, targets []tnv1.Target, status []tnv1.TargetStatus, ready metav1.Condition) *tnv1.TailnetEgress {
		return &tnv1.TailnetEgress{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
			Spec:   tnv1.TailnetEgressSpec{TailnetRef: tnv1.TailnetRef{Name: "lab"}, Targets: targets},
			Status: tnv1.TailnetEgressStatus{Tag: tag, Targets: status, Conditions: []metav1.Condition{ready}}}
	}
	objs = append(objs,
		egress("billing", "oracle", "tag:db-zeta-1", []tnv1.Target{{Name: "oracle", Address: "10.80.0.5", Port: 1521}},
			[]tnv1.TargetStatus{{Name: "oracle", Present: true, Reachable: true}}, cond("Ready", "True", "Ready")),
		egress("shop", "payments", "tag:db-zeta-1", []tnv1.Target{{Name: "psp", Address: "psp.partner.example", Port: 443},
			{Name: "ledger", Address: "10.80.0.9", Port: 5432}},
			[]tnv1.TargetStatus{{Name: "psp", Present: true}, {Name: "ledger", Reason: "NotApproved"}},
			cond("Ready", "False", "RoutesMissing")),
		egress("ops", "archive", "tag:cache-zeta-1", []tnv1.Target{{Name: "tape", Address: "10.80.1.2", Port: 22}},
			nil, cond("Ready", "True", "Ready")))
	// Every condition the Tailnet row knows, with one fault, one chosen mode and one unknown.
	lab.Status.APIKeyExpiresAt = &metav1.Time{Time: time.Now().Add(21 * 24 * time.Hour)}
	lab.Status.Conditions = []metav1.Condition{cond("ApiReachable", "True", "Reachable"), cond("ApiKeyValid", "True", "Valid"),
		cond("HeadscaleCompatible", "True", "Supported"), cond("PolicyMode", "False", "File"), cond("SplitDNS", "True", "Configured"),
		cond("UsersUnique", "True", "Unique"), cond("NodeExpiry", "Unknown", "Pending"), cond("PolicyRendered", "True", "Rendered"),
		cond("PolicyApplied", "True", "Applied"), cond("UnexpectedAdvertiser", "True", "NodeAdvertises"), cond("SpokesReady", "False", "Behind")}
	objs = append(objs, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: testNS, Name: testAnchorCM}})
	dir := t.TempDir()
	c := newTestConsole(t, func(cfg *Config) { cfg.AuditDir, cfg.AuditAnchor, cfg.Namespace = dir, testAnchorCM, testNS }, objs...)
	c.fourEyes = true
	// Alice's name carries an "@", as an Entra sign-in name does; the policy writes it with the trailing "@".
	people := []headscale.User{{ID: "1", Name: "Alice.Example@example.com", DisplayName: "Alice Example", ProviderID: c.idp.srv.URL + "/" + testSubject},
		{ID: "2", Name: "bob", DisplayName: "Bob Example", ProviderID: c.id("bob")}, {ID: "3", Name: "carol", DisplayName: "Carol Example", ProviderID: c.id("carol")},
		{ID: "4", Name: "dave"}}
	// As many people as a large company has: the grant form filters them.
	first := []string{"Anna", "Björn", "Chloé", "Deniz", "Élodie", "Finn", "Greta", "Hüseyin", "Ines", "Jörg",
		"Katarzyna", "Lars", "Merve", "Noël", "Øyvind", "Paula", "Quentin", "Rosa", "Søren", "Zoë"}
	last := []string{"Müller", "Schmidt", "Yılmaz", "Dubois", "Kowalski", "Nguyen", "García", "Åkesson", "Weiß", "O'Brien"}
	for i := range 5000 {
		name := fmt.Sprintf("staff-%04d", i)
		people = append(people, headscale.User{ID: fmt.Sprint(10 + i), Name: name, DisplayName: first[i%len(first)] + " " + last[i/len(first)%len(last)],
			Email: name + "@example.com", ProviderID: c.id(name)})
	}
	users, _ := json.Marshal(people)
	alice := c.idp.srv.URL + "/" + testSubject + "@"
	policy, _ := json.Marshal(`{"groups":{"group:staff":["Alice.Example@example.com@"]},` +
		`"hosts":{"branch-printer":"10.41.7.9"},"grants":[` +
		`{"src":["Alice.Example@example.com@"],"dst":["branch-printer"],"ip":["tcp:9100"]},` +
		`{"src":["Alice.Example@example.com@"],"dst":["tag:wiki"],"ip":["tcp:443","tcp:22"]},` +
		`{"src":["Alice.Example@example.com@"],"dst":["tag:db-zeta-1"],"ip":["tcp:5432"]},` +
		`{"src":["Alice.Example@example.com@"],"dst":["tag:shop"],"ip":["tcp:443"]},` +
		`{"src":["group:staff"],"dst":["tag:wiki"],"ip":["tcp:443"]},` +
		`{"src":["` + alice + `"],"dst":["tag:wiki"],"ip":["tcp:443"]},` +
		`{"src":["Alice.Example@example.com@"],"dst":["10.20.0.0/16"],"ip":["tcp:3389"]},` +
		`{"src":["autogroup:member"],"dst":["tag:api-zeta-2","tag:ingress-zeta-billing"],"ip":["tcp:8443"]}]}`)
	// The operator's record names all four sources; the RDP rule and the member rule come from the base policy.
	origins := `,"origins":[` +
		`{"src":["Alice.Example@example.com@"],"dst":["tag:wiki"],"ip":["tcp:443","tcp:22"],"kind":"TailnetIngress","namespace":"apps","name":"wiki"},` +
		`{"src":["Alice.Example@example.com@"],"dst":["tag:db-zeta-1"],"ip":["tcp:5432"],"kind":"Spoke","name":"zeta"},` +
		`{"src":["Alice.Example@example.com@"],"dst":["tag:shop"],"ip":["tcp:443"],"kind":"TailnetIngress","namespace":"shop","name":"storefront"},` +
		`{"src":["group:staff"],"dst":["tag:wiki"],"ip":["tcp:443"],"kind":"TailnetGrant","name":"staff-wiki"},` +
		`{"src":["` + alice + `"],"dst":["tag:wiki"],"ip":["tcp:443"],"kind":"TailnetGrant","name":"console-alice00001"}]`
	op, _, _ := fakeOperator(t, string(users), string(policy)+origins)
	demoGateways(op)
	c.dir = newDirectory(op.URL, tokenFile(t, "tok"))
	sessions := map[string]*http.Cookie{
		"admin":  cookie(c.signIn(t, flow{returnTo: "/"}, map[string]any{"groups": []string{"admins"}, "name": "Demo"}), sessionCookie),
		"admin2": c.as(t, "bob", true)[0],
		"user":   c.as(t, "carol", false)[0],
	}
	// A description long enough to wrap, in a request and in a grant.
	const long = "Access for the quarterly incident review of the storefront checkout, agreed with the platform team"
	c.expect(t, "demo request", c.post(t, "/requests", []*http.Cookie{sessions["user"]},
		url.Values{"target": wikiForm["target"], "ports": wikiForm["ports"], "duration": wikiForm["duration"], "description": {long}}), http.StatusSeeOther)
	// Grants for the first observation: one from Git, Carol's and Alice's own and an expired one.
	grant := func(name string, managed bool, expires time.Duration, source string) *tnv1.TailnetGrant {
		g := &tnv1.TailnetGrant{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: tnv1.TailnetGrantSpec{TailnetRef: tnv1.TailnetRef{Name: "lab"},
			Sources: []string{source}, Target: tnv1.GrantTarget{Tag: "tag:wiki"}, Ports: []int32{443}}}
		if managed {
			g.Labels = map[string]string{managedByLabel: managedBy}
		}
		if expires != 0 {
			g.Spec.ExpiresAt = &metav1.Time{Time: time.Now().Add(expires)}
		}
		return g
	}
	expired := grant("console-expired001", true, -48*time.Hour, c.id("bob")+"@")
	expired.Status.Conditions = []metav1.Condition{cond("Ready", "False", "Expired")}
	carol := grant("console-carol00001", true, 8*time.Hour, c.id("carol")+"@")
	carol.Spec.Description = long
	for _, g := range []*tnv1.TailnetGrant{grant("staff-wiki", false, 0, "group:staff"), carol,
		grant("console-alice00001", true, 4*time.Hour, alice), expired} {
		if err := c.writer.Create(context.Background(), g); err != nil {
			t.Fatal(err)
		}
	}
	// Alice's grant has a history of several entries: an extension asked for and approved.
	admin2 := []*http.Cookie{sessions["admin2"]}
	c.expect(t, "demo extension", c.post(t, "/grants/console-alice00001/extend", []*http.Cookie{sessions["admin"]}, url.Values{"duration": {"24h"}}), http.StatusSeeOther)
	for _, req := range c.requests(t) {
		if req.Spec.GrantName == "console-alice00001" {
			c.expect(t, "demo approval", c.post(t, "/requests/"+req.Name+"/approve", admin2, nil), http.StatusSeeOther)
		}
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	go func() {
		_ = http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			as := "admin"
			if v := r.URL.Query().Get("as"); sessions[v] != nil {
				as = v
				http.SetCookie(w, &http.Cookie{Name: "demo-as", Value: v, Path: "/"})
			} else if ck, err := r.Cookie("demo-as"); err == nil && sessions[ck.Value] != nil {
				as = ck.Value
			}
			r.AddCookie(sessions[as])
			c.h.ServeHTTP(w, r)
		}))
	}()
	go func() {
		objects := c.reader.(client.Client)
		for ready := true; ; ready = !ready {
			select {
			case <-ctx.Done():
				return
			case <-time.After(15 * time.Second):
			}
			var site tnv1.TailnetSite
			if objects.Get(ctx, client.ObjectKey{Name: "office"}, &site) == nil {
				site.Status.Conditions = []metav1.Condition{cond("Ready", map[bool]string{true: "True", false: "False"}[ready],
					map[bool]string{true: "Ready", false: "NoGateway"}[ready])}
				_ = objects.Update(ctx, &site)
			}
		}
	}()
	c.retention = 30
	go c.Observe(ctx, time.Minute)
	t.Logf("console demo at http://%s/ (Ctrl-C stops it)", ln.Addr())
	<-ctx.Done()
	_ = ln.Close()
}
