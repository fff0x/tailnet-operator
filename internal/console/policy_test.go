package console

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
)

// The live policy of every tailnet, for admins only and without access management: indented
// where it is JSON, word for word where it is not, and never on a way out of the console.
func TestPolicyPage(t *testing.T) {
	applied := tnv1.TailnetStatus{Conditions: []metav1.Condition{cond("PolicyApplied", "True", "Applied")}}
	tailnet := func(name, mode string) *tnv1.Tailnet {
		return &tnv1.Tailnet{ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec:   tnv1.TailnetSpec{Policy: tnv1.PolicySpec{BaseConfigMap: "base", Mode: mode}},
			Status: applied}
	}
	c := newTestConsole(t, nil, tailnet("lab", "Apply"), tailnet("hu", "Apply"), tailnet("empty", "Apply"), tailnet("down", "Apply"))
	// A string of the document carries HTML: the page must show it, not run it.
	docs := map[string]string{
		"lab":   `{"groups":{"group:ops":["bob@"]},"hosts":{"shop":"10.20.0.0/16"},"note":"<i>no render</i>"}`,
		"hu":    "{\n  // HuJSON, as Headscale stores it\n  \"groups\": {},\n}",
		"empty": "  ",
	}
	op := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/tailnets/"), "/")[0]
		doc, ok := docs[name]
		if !ok {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("upstream detail"))
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/policy"):
			raw, _ := json.Marshal(doc)
			_, _ = w.Write([]byte(`{"policy":` + string(raw) + `}`))
		case strings.HasSuffix(r.URL.Path, "/users"):
			_, _ = w.Write([]byte(`{"users":[]}`))
		default:
			_, _ = w.Write([]byte(`{"nodes":[]}`))
		}
	}))
	t.Cleanup(op.Close)
	c.dir = newDirectory(op.URL, tokenFile(t, "tok"))
	if resp := c.do(t, http.MethodGet, "/policy", nil); resp.StatusCode != http.StatusFound ||
		!strings.HasPrefix(resp.Header.Get("Location"), "/auth/login?return=%2Fpolicy") {
		t.Fatalf("no session: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	admin := cookie(c.signIn(t, flow{returnTo: "/policy"}, map[string]any{"groups": []string{"admins"}}), sessionCookie)
	resp := c.do(t, http.MethodGet, "/policy", []*http.Cookie{admin})
	raw, _ := io.ReadAll(resp.Body)
	html := string(raw)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin: status %d", resp.StatusCode)
	}
	for _, want := range []string{
		"<pre class=\"document\">{\n  &#34;groups&#34;: {\n    &#34;group:ops&#34;: [\n      &#34;bob@&#34;\n    ]\n  },",
		"&#34;note&#34;: &#34;&lt;i&gt;no render&lt;/i&gt;&#34;",                        // escaped, not rendered
		"<pre class=\"document\">{\n  // HuJSON, as Headscale stores it\n  &#34;groups", // no JSON: word for word
		"This tailnet has no live policy yet.",                                          // the empty document
		"The operator cannot provide this tailnet's policy right now.",                  // the read failure
		`aria-current="page">Policy`, "Mode <code>Apply</code>", "Applied",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("policy page lacks %q", want)
		}
	}
	writePreview(t, "policy.html", html)
	// A user reaches neither the page nor its link.
	user := cookie(c.signIn(t, flow{returnTo: "/policy"}, map[string]any{"groups": []string{"users"}}), sessionCookie)
	refused := c.do(t, http.MethodGet, "/policy", []*http.Cookie{user})
	body, _ := io.ReadAll(refused.Body)
	if refused.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "Only console admins read the live policy") ||
		strings.Contains(string(body), "group:ops") {
		t.Errorf("user: status %d", refused.StatusCode)
	}
	own, _ := io.ReadAll(c.do(t, http.MethodGet, "/access", []*http.Cookie{user}).Body)
	if strings.Contains(string(own), `href="/policy"`) {
		t.Error("a user is offered the policy link")
	}
	for _, leak := range []string{"group:ops", "10.20.0.0/16", "HuJSON", "upstream detail", "tok"} {
		if strings.Contains(c.logs.String(), leak) {
			t.Errorf("log contains %q:\n%s", leak, c.logs)
		}
	}
}
