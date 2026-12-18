package broker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"tsunaro.io/tailnet-operator/internal/headscale"
)

// control stands in for Headscale. It records every call that changes something.
type control struct {
	nodes  []headscale.Node
	keys   []headscale.PreAuthKey
	policy string
	calls  []string
	fail   bool
}

func (c *control) err() error {
	if c.fail {
		return errors.New("control server down")
	}
	return nil
}
func (c *control) ListNodes(context.Context) ([]headscale.Node, error) { return c.nodes, c.err() }
func (c *control) DeleteNode(_ context.Context, id string) error {
	c.calls = append(c.calls, "delete "+id)
	return c.err()
}
func (c *control) RenameNode(_ context.Context, id, name string) error {
	c.calls = append(c.calls, "rename "+id+" "+name)
	return c.err()
}
func (c *control) CreatePreAuthKey(_ context.Context, r headscale.CreatePreAuthKeyRequest) (*headscale.PreAuthKey, error) {
	c.calls = append(c.calls, "key "+strings.Join(r.ACLTags, ","))
	return &headscale.PreAuthKey{ID: "9", Key: "hskey-auth-new", ACLTags: r.ACLTags, Ephemeral: r.Ephemeral}, c.err()
}
func (c *control) ListPreAuthKeys(context.Context) ([]headscale.PreAuthKey, error) {
	return c.keys, c.err()
}
func (c *control) ExpirePreAuthKey(_ context.Context, id string) error {
	c.calls = append(c.calls, "expire "+id)
	return c.err()
}
func (c *control) GetPolicy(context.Context) (string, error) { return c.policy, c.err() }

// hub is the Backend; spokes are keyed tailnet/spoke.
type hub struct {
	spokes   map[string]*Spoke
	secret   []byte
	requests []string
	seen     State // the requests already answered, as the hub's record holds them
	seenErr  error
}

func (h *hub) Spoke(_ context.Context, tailnet, spoke string) (*Spoke, error) {
	if sp := h.spokes[tailnet+"/"+spoke]; sp != nil {
		return sp, nil
	}
	return nil, nil
}
func (h *hub) Secret(context.Context) ([]byte, error) { return h.secret, nil }
func (h *hub) RecordRequest(_ context.Context, tailnet, spoke, key string, _ time.Time) error {
	h.requests = append(h.requests, tailnet+"/"+spoke+" "+key)
	return nil
}
func (h *hub) Seen(_ context.Context, tailnet, spoke string, at time.Time) (bool, error) {
	if h.seenErr != nil {
		return false, h.seenErr
	}
	if h.seen == nil {
		h.seen = State{}
	}
	return h.seen.Seen(tailnet+"/"+spoke, at), nil
}

const livePolicy = `{
  // The hub's policy, with what a spoke must not learn.
  "groups": {"group:ops": ["alice@", "bob@"]},
  "tagOwners": {"tag:prod-2-db": ["group:ops"], "tag:prod-3-db": ["tag:hub"], "tag:fabric": []},
  "autoApprovers": {"routes": {"10.2.0.0/16": ["tag:fabric"]}},
  "grants": [
    {"src": ["group:ops"], "dst": ["tag:prod-2-db"], "ip": ["tcp:5432"]},
    {"src": ["group:ops"], "dst": ["tag:prod-3-db"], "ip": ["tcp:5432"]}
  ]
}`

const fragment = `{"tagOwners": {"tag:prod-2-db": []}, "grants": [
  {"ip": ["tcp:5432"], "dst": ["tag:prod-2-db"], "src": ["group:ops"]},
  {"src": ["group:ops"], "dst": ["tag:prod-2-db"], "ip": ["tcp:6379"]}
]}`

type fixture struct {
	t        *testing.T
	hub      *hub
	control  *control
	server   *httptest.Server
	now      time.Time
	seed     []byte
	observed []string
	// spoke is prod-2, client holds its token; otherToken is prod-3's.
	spoke             *Spoke
	client            *headscale.Client
	token, otherToken string
}

// newFixture is a hub with the approved spoke prod-2 and the spoke prod-3, a control server with
// nodes and keys of both, and a client that holds prod-2's token.
func newFixture(t *testing.T) *fixture {
	f := &fixture{t: t, now: time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC)}
	f.seed, _ = NewKey()
	other, _ := NewKey()
	f.control = &control{policy: livePolicy,
		nodes: []headscale.Node{
			{ID: "1", Name: "prod-2-db-0", GivenName: "db", Tags: []string{"tag:prod-2-db"}, IPAddresses: []string{"100.64.0.1"}},
			{ID: "2", Name: "prod-3-db-0", GivenName: "db3", Tags: []string{"tag:prod-3-db"}, IPAddresses: []string{"100.64.0.2"},
				NodeKey: "nodekey:3", AvailableRoutes: []string{"10.3.0.0/16"}, ApprovedRoutes: []string{"10.3.0.0/16"}},
			{ID: "3", Name: "laptop", IPAddresses: []string{"100.64.0.3"}},
			{ID: "4", Name: "both", Tags: []string{"tag:prod-2-db", "tag:prod-3-db"}},
		},
		keys: []headscale.PreAuthKey{
			{ID: "11", ACLTags: []string{"tag:prod-2-db"}},
			{ID: "12", ACLTags: []string{"tag:prod-3-db"}},
			{ID: "13"},
		}}
	f.spoke = &Spoke{TagPatterns: []string{"tag:prod-2-*"}, TokenLifetime: time.Hour, PublishedKey: PublicKey(f.seed),
		ApprovedKey: PublicKey(f.seed), Fragment: []byte(fragment), Headscale: f.control}
	f.hub = &hub{secret: []byte("0123456789abcdef0123456789abcdef"), spokes: map[string]*Spoke{
		"corp/prod-2": f.spoke,
		"corp/prod-3": {TagPatterns: []string{"tag:prod-3-*"}, TokenLifetime: time.Hour, PublishedKey: PublicKey(other),
			ApprovedKey: PublicKey(other), Headscale: f.control},
	}}
	h := &Handler{Backend: f.hub, Now: func() time.Time { return f.now },
		Observe: func(operation string, code int) { f.observed = append(f.observed, operation+" "+http.StatusText(code)) }}
	f.server = httptest.NewServer(h.Routes())
	t.Cleanup(f.server.Close)
	f.token = f.mustToken("prod-2", f.seed)
	f.otherToken = f.mustToken("prod-3", other)
	f.client = headscale.New(BaseURL(f.server.URL, "corp", "prod-2"), f.token)
	return f
}

func (f *fixture) mustToken(spoke string, seed []byte) string {
	f.t.Helper()
	got, code, err := RequestToken(context.Background(), f.server.Client(), f.server.URL, "corp", spoke, seed, f.now)
	if err != nil || code != http.StatusOK {
		f.t.Fatalf("token for %s: %d %v", spoke, code, err)
	}
	if want := f.now.Add(time.Hour); !got.ExpiresAt.Equal(want) {
		f.t.Fatalf("token ends %s, want %s", got.ExpiresAt, want)
	}
	return got.Token
}

// post sends a token request as written and returns the status with the body.
// postToken asks for a token of prod-2, signed with the spoke's key, for the time at.
func (f *fixture) postToken(at time.Time) (int, string) {
	f.t.Helper()
	body, _ := json.Marshal(TokenRequest{Time: at})
	return f.post("corp", "prod-2", body, Sign(f.seed, "corp", "prod-2", body))
}

func (f *fixture) post(tailnet, spoke string, body []byte, signature string) (int, string) {
	f.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, f.server.URL+"/v1/tailnets/"+tailnet+"/spokes/"+spoke+"/token", bytes.NewReader(body))
	req.Header.Set(SignatureHeader, signature)
	resp, err := f.server.Client().Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	text, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(text)
}

func code(err error) int {
	var se *headscale.StatusError
	if errors.As(err, &se) {
		return se.Code
	}
	if err != nil {
		return -1
	}
	return http.StatusOK
}

// A token request caught on the way buys no second token: only a request newer than the last
// one the hub answered gets one. Without a record of it the hub answers nothing.
func TestTokenReplay(t *testing.T) {
	f := newFixture(t)
	ask := func(at time.Time) int {
		t.Helper()
		code, _ := f.postToken(at)
		return code
	}
	// The fixture's own token request is the first one the hub answered.
	caught := f.now.Add(time.Second)
	if code := ask(caught); code != http.StatusOK {
		t.Fatalf("a newer request: %d", code)
	}
	if code := ask(caught); code != http.StatusUnauthorized {
		t.Errorf("the same request again: %d, want %d", code, http.StatusUnauthorized)
	}
	if code := ask(f.now.Add(-time.Minute)); code != http.StatusUnauthorized {
		t.Errorf("an older request within the skew: %d, want %d", code, http.StatusUnauthorized)
	}
	if code := ask(caught.Add(time.Second)); code != http.StatusOK {
		t.Errorf("the next request: %d, want %d", code, http.StatusOK)
	}
	newest := caught.Add(time.Second + time.Millisecond)
	if code := ask(newest); code != http.StatusOK {
		t.Errorf("a newer request of the same second: %d, want %d", code, http.StatusOK)
	}
	f.hub.seenErr = errors.New("api server down")
	if code, body := f.postToken(caught.Add(2 * time.Second)); code != http.StatusServiceUnavailable || body != "" {
		t.Errorf("without a writable record: %d %q, want %d", code, body, http.StatusServiceUnavailable)
	}
	// A key that waits for the admins is noted, but it gets no token, so it marks nothing.
	f.hub.seenErr, f.spoke.ApprovedKey = nil, ""
	if code := ask(f.now.Add(time.Minute)); code != http.StatusAccepted {
		t.Fatalf("key without approval: %d", code)
	}
	if last := f.hub.seen["corp/prod-2"].Last; last == nil || !last.Equal(newest) {
		t.Errorf("the record stands at %v, want %v", last, newest)
	}
}

func TestTokenRequest(t *testing.T) {
	f := newFixture(t)
	body := func(at time.Time) []byte {
		b, _ := json.Marshal(TokenRequest{Time: at})
		return b
	}
	good := body(f.now)
	stranger, _ := NewKey()
	wantCode, wantBody := f.post("corp", "prod-2", good, "AAAA")
	if wantCode != http.StatusUnauthorized {
		t.Fatalf("wrong signature: %d", wantCode)
	}
	old := body(f.now.Add(-MaxSkew - time.Second))
	early := body(f.now.Add(MaxSkew + time.Second))
	for name, tc := range map[string]struct {
		tailnet, spoke string
		body           []byte
		signature      string
	}{
		"another key":           {"corp", "prod-2", good, Sign(stranger, "corp", "prod-2", good)},
		"another spoke's key":   {"corp", "prod-3", good, Sign(f.seed, "corp", "prod-3", good)},
		"signed for another":    {"corp", "prod-2", good, Sign(f.seed, "corp", "prod-3", good)},
		"old time":              {"corp", "prod-2", old, Sign(f.seed, "corp", "prod-2", old)},
		"time ahead":            {"corp", "prod-2", early, Sign(f.seed, "corp", "prod-2", early)},
		"no time":               {"corp", "prod-2", []byte(`{}`), Sign(f.seed, "corp", "prod-2", []byte(`{}`))},
		"no JSON":               {"corp", "prod-2", []byte(`time`), Sign(f.seed, "corp", "prod-2", []byte(`time`))},
		"unknown spoke":         {"corp", "prod-9", good, Sign(f.seed, "corp", "prod-9", good)},
		"unknown tailnet":       {"lab", "prod-2", good, Sign(f.seed, "lab", "prod-2", good)},
		"no signature":          {"corp", "prod-2", good, ""},
		"body beyond the limit": {"corp", "prod-2", bytes.Repeat([]byte("x"), maxBody+1), "AAAA"},
	} {
		if gotCode, gotBody := f.post(tc.tailnet, tc.spoke, tc.body, tc.signature); gotCode != wantCode || gotBody != wantBody {
			t.Errorf("%s: %d %q, want %d %q", name, gotCode, gotBody, wantCode, wantBody)
		}
	}
	if len(f.hub.requests) != 0 {
		t.Fatalf("a refused request left a note: %v", f.hub.requests)
	}
	if gotCode, _ := f.post("corp", "prod-2", body(f.now.Add(MaxSkew)), Sign(f.seed, "corp", "prod-2", body(f.now.Add(MaxSkew)))); gotCode != http.StatusOK {
		t.Errorf("time at the limit: %d", gotCode)
	}

	// A new key of a listed spoke waits for the admins, and so does a key they took back.
	f.spoke.ApprovedKey = ""
	if gotCode, gotBody := f.post("corp", "prod-2", good, Sign(f.seed, "corp", "prod-2", good)); gotCode != http.StatusAccepted || gotBody != "" {
		t.Fatalf("key without approval: %d %q", gotCode, gotBody)
	}
	if want := []string{"corp/prod-2 " + PublicKey(f.seed)}; !slices.Equal(f.hub.requests, want) {
		t.Fatalf("noted %v, want %v", f.hub.requests, want)
	}
	// The spoke rotates: the hub holds the old key as approved, the new one is published.
	next, _ := NewKey()
	f.spoke.ApprovedKey, f.spoke.PublishedKey = PublicKey(f.seed), PublicKey(next)
	if gotCode, _ := f.post("corp", "prod-2", good, Sign(next, "corp", "prod-2", good)); gotCode != http.StatusAccepted {
		t.Errorf("new key: %d", gotCode)
	}
	if gotCode, gotBody := f.post("corp", "prod-2", good, Sign(f.seed, "corp", "prod-2", good)); gotCode != wantCode || gotBody != wantBody {
		t.Errorf("approved key that the spoke no longer publishes: %d", gotCode)
	}
	if !slices.Contains(f.observed, "token Unauthorized") || !slices.Contains(f.observed, "token Accepted") || !slices.Contains(f.observed, "token OK") {
		t.Errorf("observed %v", f.observed)
	}
}

func TestCalls(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)

	// Nodes: the spoke's own whole, every other with its routes only.
	nodes, err := f.client.ListNodes(ctx)
	if err != nil || len(nodes) != 4 {
		t.Fatalf("list nodes: %v %v", nodes, err)
	}
	if nodes[0].ID != "1" || nodes[0].Name != "prod-2-db-0" || nodes[0].IPAddresses[0] != "100.64.0.1" {
		t.Errorf("own node: %+v", nodes[0])
	}
	for _, n := range nodes[1:] {
		if n.ID != "" || n.Name != "" || n.GivenName != "" || n.NodeKey != "" || len(n.Tags) != 0 || len(n.IPAddresses) != 0 {
			t.Errorf("another node shows %+v", n)
		}
	}
	if !slices.Equal(nodes[1].AvailableRoutes, []string{"10.3.0.0/16"}) || !slices.Equal(nodes[1].ApprovedRoutes, []string{"10.3.0.0/16"}) {
		t.Errorf("routes of another node: %+v", nodes[1])
	}

	// Delete and rename: own nodes only. Node 4 carries a tag of another spoke as well.
	if err := f.client.DeleteNode(ctx, "1"); err != nil {
		t.Errorf("delete own node: %v", err)
	}
	if err := f.client.RenameNode(ctx, "1", "db-new"); err != nil {
		t.Errorf("rename own node: %v", err)
	}
	for _, id := range []string{"2", "3", "4", "99", "1%2Fapprove_routes"} {
		if got := code(f.client.DeleteNode(ctx, id)); got != http.StatusNotFound {
			t.Errorf("delete node %s: %d", id, got)
		}
		if got := code(f.client.RenameNode(ctx, id, "mine")); got != http.StatusNotFound {
			t.Errorf("rename node %s: %d", id, got)
		}
	}
	for _, name := range []string{"Upper", "a.b", "a%2Fb", strings.Repeat("a", 64)} {
		if got := code(f.client.RenameNode(ctx, "1", name)); got != http.StatusNotFound {
			t.Errorf("rename to %q: %d", name, got)
		}
	}

	// Pre-auth keys: issue for own tags only, expire own keys only.
	key, err := f.client.CreatePreAuthKey(ctx, headscale.CreatePreAuthKeyRequest{ACLTags: []string{"tag:prod-2-db"}, Ephemeral: true})
	if err != nil || key.Key != "hskey-auth-new" || !key.Ephemeral {
		t.Errorf("issue own key: %+v %v", key, err)
	}
	for _, tags := range [][]string{nil, {"tag:prod-3-db"}, {"tag:prod-2-db", "tag:prod-3-db"}, {"tag:fabric"}} {
		if _, err := f.client.CreatePreAuthKey(ctx, headscale.CreatePreAuthKeyRequest{ACLTags: tags}); code(err) != http.StatusForbidden {
			t.Errorf("issue key for %v: %d", tags, code(err))
		}
	}
	if err := f.client.ExpirePreAuthKey(ctx, "11"); err != nil {
		t.Errorf("expire own key: %v", err)
	}
	for _, id := range []string{"12", "13", "99", ""} {
		if got := code(f.client.ExpirePreAuthKey(ctx, id)); got != http.StatusNotFound {
			t.Errorf("expire key %q: %d", id, got)
		}
	}
	if want := []string{"delete 1", "rename 1 db-new", "key tag:prod-2-db", "expire 11"}; !slices.Equal(f.control.calls, want) {
		t.Errorf("the control server saw %v, want %v", f.control.calls, want)
	}

	// Policy: names of tags and groups, and the spoke's own live grants.
	text, err := f.client.GetPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		TagOwners, Groups map[string][]string
		Grants            []map[string][]string
		AutoApprovers     any
	}
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.TagOwners) != 3 || len(doc.Groups) != 1 || len(doc.TagOwners["tag:prod-3-db"]) != 0 || len(doc.Groups["group:ops"]) != 0 {
		t.Errorf("names: %+v %+v", doc.TagOwners, doc.Groups)
	}
	if len(doc.Grants) != 1 || doc.Grants[0]["dst"][0] != "tag:prod-2-db" || doc.Grants[0]["ip"][0] != "tcp:5432" || doc.AutoApprovers != nil {
		t.Errorf("grants: %+v, approvers %v", doc.Grants, doc.AutoApprovers)
	}
	for _, secret := range []string{"alice", "bob", "tag:hub", "10.2.0.0", "tcp:6379"} {
		if strings.Contains(text, secret) {
			t.Errorf("the policy shows %q: %s", secret, text)
		}
	}

	// Everything else, with a valid token: not carried out.
	for _, path := range []string{"/api/v1/user", "/api/v1/apikey", "/api/v1/node/1/approve_routes", "/api/v1/node/1", "/health", "/api/v1/policy/"} {
		for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut} {
			if got := f.call(method, path, f.token); got != http.StatusNotFound {
				t.Errorf("%s %s: %d", method, path, got)
			}
		}
	}
	for _, method := range []string{http.MethodPut, http.MethodPost, http.MethodDelete} {
		if got := f.call(method, "/api/v1/policy", f.token); got != http.StatusNotFound {
			t.Errorf("%s the policy: %d", method, got)
		}
	}
	if len(f.control.calls) != 4 {
		t.Errorf("the control server saw %v", f.control.calls)
	}

	// The control server fails: the spoke learns that, not why.
	f.control.fail = true
	if got := code(f.client.DeleteNode(ctx, "1")); got != http.StatusBadGateway {
		t.Errorf("control server down: %d", got)
	}
	if _, err := f.client.GetPolicy(ctx); code(err) != http.StatusBadGateway {
		t.Errorf("control server down: %d", code(err))
	}
	for _, want := range []string{"nodes.list OK", "node.delete Not Found", "node.rename OK", "key.create Forbidden", "key.expire OK", "policy.read OK", "other Not Found", "node.delete Bad Gateway"} {
		if !slices.Contains(f.observed, want) {
			t.Errorf("not observed: %s", want)
		}
	}
}

// call sends one request on prod-2's path and returns the status.
func (f *fixture) call(method, path, token string) int {
	f.t.Helper()
	req, _ := http.NewRequest(method, BaseURL(f.server.URL, "corp", "prod-2")+path, strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := f.server.Client().Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestAuthorization(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	refusedAll := func(name, tailnet, spoke, token string) {
		t.Helper()
		before := len(f.control.calls)
		c := headscale.New(BaseURL(f.server.URL, tailnet, spoke), token)
		if _, err := c.ListNodes(ctx); !headscale.IsUnauthorized(err) {
			t.Errorf("%s: list nodes: %v", name, err)
		}
		if _, err := c.GetPolicy(ctx); !headscale.IsUnauthorized(err) {
			t.Errorf("%s: read policy: %v", name, err)
		}
		if err := c.DeleteNode(ctx, "1"); !headscale.IsUnauthorized(err) {
			t.Errorf("%s: delete node: %v", name, err)
		}
		if _, err := c.CreatePreAuthKey(ctx, headscale.CreatePreAuthKeyRequest{ACLTags: []string{"tag:prod-2-db"}}); !headscale.IsUnauthorized(err) {
			t.Errorf("%s: issue key: %v", name, err)
		}
		if err := c.Health(ctx); !headscale.IsUnauthorized(err) {
			t.Errorf("%s: a call the hub does not carry out: %v", name, err)
		}
		if len(f.control.calls) != before {
			t.Errorf("%s: reached the control server: %v", name, f.control.calls[before:])
		}
	}
	refusedAll("no token", "corp", "prod-2", "")
	refusedAll("an API key", "corp", "prod-2", "hskey-api-abcdefghijkl-secret")
	refusedAll("another spoke's token", "corp", "prod-2", f.otherToken)
	refusedAll("a token of another secret", "corp", "prod-2", Issue([]byte("another secret of the same size."),
		Claims{Tailnet: "corp", Spoke: "prod-2", Key: KeyID(PublicKey(f.seed)), Expires: f.now.Add(time.Hour).Unix()}))
	// The same key, approved for another spoke and in another tailnet: the token is for one.
	f.hub.spokes["corp/twin"], f.hub.spokes["lab/prod-2"] = f.spoke, f.spoke
	refusedAll("another spoke with the same key", "corp", "twin", f.token)
	refusedAll("another tailnet with the same key", "lab", "prod-2", f.token)
	refusedAll("unknown tailnet", "dev", "prod-2", f.token)

	if _, err := f.client.ListNodes(ctx); err != nil {
		t.Fatalf("approved spoke: %v", err)
	}

	// Each of these takes effect with the next call, on a token that is still running.
	approved, published := f.spoke.ApprovedKey, f.spoke.PublishedKey
	f.spoke.ApprovedKey = ""
	refusedAll("approval withdrawn", "corp", "prod-2", f.token)
	next, _ := NewKey()
	f.spoke.ApprovedKey, f.spoke.PublishedKey = approved, PublicKey(next)
	refusedAll("the spoke publishes another key", "corp", "prod-2", f.token)
	f.spoke.ApprovedKey = PublicKey(next)
	refusedAll("another key approved", "corp", "prod-2", f.token)
	f.spoke.ApprovedKey, f.spoke.PublishedKey = approved, published
	delete(f.hub.spokes, "corp/prod-2")
	refusedAll("spoke no longer listed", "corp", "prod-2", f.token)
	f.hub.spokes["corp/prod-2"] = f.spoke
	if _, err := f.client.ListNodes(ctx); err != nil {
		t.Fatalf("approved again: %v", err)
	}
	f.now = f.now.Add(time.Hour)
	refusedAll("token ended", "corp", "prod-2", f.token)

	// After the end the approved key gets a new token without a new approval.
	renewed := headscale.New(BaseURL(f.server.URL, "corp", "prod-2"), f.mustToken("prod-2", f.seed))
	if _, err := renewed.ListNodes(ctx); err != nil {
		t.Fatalf("new token: %v", err)
	}
	if len(f.hub.requests) != 0 {
		t.Errorf("noted %v", f.hub.requests)
	}
}

// A spoke that publishes the neutral point gets neither a token nor a note for the admins, and a
// token with the fingerprint of these bytes opens nothing: so an approval and a token from
// before the check end with it.
func TestKeyOutsideTheGroupAtTheHub(t *testing.T) {
	f := newFixture(t)
	raw := append([]byte{1}, make([]byte, 31)...)
	neutral := base64.StdEncoding.EncodeToString(raw)
	forged := base64.StdEncoding.EncodeToString(append(raw, make([]byte, 32)...))
	body, _ := json.Marshal(TokenRequest{Time: f.now})
	for _, approved := range []string{neutral, ""} {
		f.spoke.PublishedKey, f.spoke.ApprovedKey = neutral, approved
		if got, _ := f.post("corp", "prod-2", body, forged); got != http.StatusUnauthorized {
			t.Errorf("approved %q: token request answered %d", approved, got)
		}
	}
	if len(f.hub.requests) != 0 {
		t.Errorf("a refused key left a note: %v", f.hub.requests)
	}
	f.spoke.PublishedKey, f.spoke.ApprovedKey = neutral, neutral
	sum := sha256.Sum256(raw)
	for name, id := range map[string]string{
		"fingerprint of the bytes": "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]),
		"no fingerprint":           KeyID(neutral),
	} {
		token := Issue(f.hub.secret, Claims{Tailnet: "corp", Spoke: "prod-2", Key: id, Expires: f.now.Add(time.Hour).Unix()})
		if _, err := headscale.New(BaseURL(f.server.URL, "corp", "prod-2"), token).ListNodes(context.Background()); !headscale.IsUnauthorized(err) {
			t.Errorf("token with %s: %v", name, err)
		}
	}
}
