package console

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/client-go/util/cert"
)

// fakeOperator answers the console API for Tailnet "lab" with the given users and policy JSON.
func fakeOperator(t *testing.T, users, policy string) (*httptest.Server, *atomic.Int32, *atomic.Value) {
	t.Helper()
	calls := &atomic.Int32{}
	token := &atomic.Value{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		token.Store(r.Header.Get("Authorization"))
		switch r.URL.Path {
		case "/v1/tailnets/lab/users":
			_, _ = w.Write([]byte(`{"users":` + users + `}`))
		case "/v1/tailnets/lab/policy":
			_, _ = w.Write([]byte(`{"policy":` + policy + `}`))
		case "/v1/tailnets/lab/nodes":
			_, _ = w.Write([]byte(`{"nodes":[{"name":"db-1","online":true,"tags":["tag:db"]},{"name":"db-1-zeta","tags":["tag:db-zeta-1"]},` +
				`{"name":"wiki-1","tags":["tag:wiki"]}]}`))
		case "/v1/tailnets/slow/users":
			<-r.Context().Done() // an operator behind a policy that drops the packets
		case "/v1/tailnets/down/users":
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("upstream detail"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, calls, token
}

func tokenFile(t *testing.T, value string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// A change, refused or not, makes the next page read that Tailnet again; another Tailnet's answer
// stays.
func TestDirectoryForgetsAfterChange(t *testing.T) {
	srv, calls, _ := fakeOperator(t, `[]`, `"{}"`)
	d := newDirectory(srv.URL, tokenFile(t, "tok"))
	ctx := context.Background()
	if _, err := d.get(ctx, "lab"); err != nil || calls.Load() != 3 {
		t.Fatalf("first read: calls %d, err %v", calls.Load(), err)
	}
	if err := d.post(ctx, "other", "gateways/gw/restart", nil); err == nil || calls.Load() != 4 {
		t.Fatalf("change elsewhere: calls %d, err %v", calls.Load(), err)
	}
	if _, err := d.get(ctx, "lab"); err != nil || calls.Load() != 4 {
		t.Fatalf("a change to another Tailnet dropped this one: calls %d", calls.Load())
	}
	// The fake operator refuses the change with 404; the answer is dropped all the same.
	if err := d.post(ctx, "lab", "gateways/gw/restart", nil); err == nil || calls.Load() != 5 {
		t.Fatalf("change: calls %d, err %v", calls.Load(), err)
	}
	if _, err := d.get(ctx, "lab"); err != nil || calls.Load() != 8 {
		t.Fatalf("answer kept after a change: calls %d", calls.Load())
	}
}

func TestDirectoryTokenCacheAndErrors(t *testing.T) {
	srv, calls, token := fakeOperator(t, `[{"id":"1","name":"alice","providerId":"https://id/1"}]`, `"{\"grants\":[]}"`)
	file := tokenFile(t, "first\n")
	d := newDirectory(srv.URL+"/", file)
	now := time.Unix(1000, 0)
	d.now = func() time.Time { return now }
	data, err := d.get(context.Background(), "lab")
	if err != nil || len(data.Users) != 1 || data.Users[0].ProviderID != "https://id/1" || data.Policy != `{"grants":[]}` ||
		len(data.Nodes) != 3 || !data.Nodes[0].Online || data.Nodes[0].Tags[0] != "tag:db" {
		t.Fatalf("data = %+v, err = %v", data, err)
	}
	if token.Load() != "Bearer first" || calls.Load() != 3 {
		t.Fatalf("token %v, calls %d", token.Load(), calls.Load())
	}
	now = now.Add(directoryTTL - time.Second)
	if _, err := d.get(context.Background(), "lab"); err != nil || calls.Load() != 3 {
		t.Fatalf("cached answer not used: calls %d", calls.Load())
	}
	// The kubelet rotates the projected token; the next call after expiry presents the new one.
	if err := os.WriteFile(file, []byte("second"), 0o600); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Second)
	if _, err := d.get(context.Background(), "lab"); err != nil || calls.Load() != 6 || token.Load() != "Bearer second" {
		t.Fatalf("after expiry: calls %d, token %v, err %v", calls.Load(), token.Load(), err)
	}
	_, err = d.get(context.Background(), "down")
	if err == nil || strings.Contains(err.Error(), "upstream") || !strings.Contains(err.Error(), "502") {
		t.Fatalf("error = %v", err)
	}
	// A failure is kept like an answer: polling viewers do not hammer a failing operator.
	before := calls.Load()
	if _, again := d.get(context.Background(), "down"); again == nil || calls.Load() != before {
		t.Fatalf("failure not cached: calls %d → %d, err %v", before, calls.Load(), again)
	}
	now = now.Add(directoryTTL)
	if _, again := d.get(context.Background(), "down"); again == nil || calls.Load() != before+1 {
		t.Fatalf("failure not retried after TTL: calls %d", calls.Load())
	}
	if _, err := newDirectory(srv.URL, filepath.Join(t.TempDir(), "missing")).get(context.Background(), "lab"); err == nil {
		t.Fatal("missing token file accepted")
	}
	if _, err := newDirectory("http://127.0.0.1:1", file).get(context.Background(), "lab"); err == nil {
		t.Fatal("unreachable operator accepted")
	}
}

// An operator that does not answer costs one deadline; the failure is then kept like any other.
func TestDirectoryDeadline(t *testing.T) {
	srv, calls, _ := fakeOperator(t, `[]`, `""`)
	d := newDirectory(srv.URL, tokenFile(t, "tok"))
	if d.timeout != loadTimeout {
		t.Fatalf("timeout = %s", d.timeout)
	}
	d.timeout = 50 * time.Millisecond
	start := time.Now()
	for range 2 {
		if _, err := d.get(context.Background(), "slow"); err == nil {
			t.Fatal("hanging operator accepted")
		}
	}
	if calls.Load() != 1 || time.Since(start) > 2*time.Second {
		t.Fatalf("calls = %d after %s", calls.Load(), time.Since(start))
	}
}

// Concurrent viewers of one Tailnet cause one read of the three paths, not one per viewer.
func TestDirectoryConcurrentReadsOnce(t *testing.T) {
	srv, calls, _ := fakeOperator(t, `[]`, `""`)
	d := newDirectory(srv.URL, tokenFile(t, "tok"))
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := d.get(context.Background(), "lab"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if calls.Load() != 3 {
		t.Fatalf("calls = %d, want 3", calls.Load())
	}
}

// The record is optional: present, empty and absent decode to a map, an empty map and nil.
func TestDirectoryOrigins(t *testing.T) {
	for name, tc := range map[string]struct {
		answer string
		want   int // -1: nil
	}{
		"present": {`"{}","origins":[{"src":["a@"],"dst":["tag:x"],"ip":["tcp:1"],"kind":"TailnetGrant","name":"g"}]`, 1},
		"empty":   {`"{}","origins":[]`, 0},
		"absent":  {`"{}"`, -1},
	} {
		t.Run(name, func(t *testing.T) {
			srv, _, _ := fakeOperator(t, `[]`, tc.answer)
			data, err := newDirectory(srv.URL, tokenFile(t, "tok")).get(context.Background(), "lab")
			if err != nil || (tc.want < 0) != (data.Origins == nil) || (tc.want >= 0 && len(data.Origins) != tc.want) {
				t.Fatalf("origins = %v, err = %v", data.Origins, err)
			}
			if o := data.Origins[grantKey([]string{"a@"}, []string{"tag:x"}, []string{"tcp:1"})]; tc.want == 1 && (o.Kind != "TailnetGrant" || o.Name != "g") {
				t.Fatalf("origin = %+v", o)
			}
		})
	}
}

// caFile writes a certificate as the console would find the operator's CA in its pod.
func caFile(t *testing.T, der []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The console reaches the operator over TLS and trusts the CA of its file alone. An unusable file
// is an answer of its own: the operator never sees the request.
func TestDirectoryTrustsOperatorCA(t *testing.T) {
	calls := &atomic.Int32{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"users":[],"nodes":[],"policy":"{}"}`))
	}))
	t.Cleanup(srv.Close)
	ours := caFile(t, srv.Certificate().Raw)
	// httptest serves one and the same certificate everywhere, so the foreign CA is made here.
	foreign := filepath.Join(t.TempDir(), "ca.crt")
	foreignPEM, _, err := cert.GenerateSelfSignedCertKeyWithOptions(cert.SelfSignedCertKeyOptions{Host: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(foreign, foreignPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	d := newDirectory(srv.URL, tokenFile(t, "tok"))
	d.caFile = ours
	if _, err := d.get(context.Background(), "lab"); err != nil {
		t.Fatalf("with the operator's CA: %v", err)
	}
	seen := calls.Load()
	for name, path := range map[string]string{
		"a foreign CA": foreign,
		"an empty file": func() string {
			p := filepath.Join(t.TempDir(), "ca.crt")
			if err := os.WriteFile(p, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			return p
		}(),
		"no file at all": filepath.Join(t.TempDir(), "missing"),
	} {
		t.Run(name, func(t *testing.T) {
			d := newDirectory(srv.URL, tokenFile(t, "tok"))
			d.caFile = path
			if _, err := d.get(context.Background(), "lab"); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	if name := "unreadable CA"; calls.Load() != seen {
		t.Errorf("%s: the operator saw %d more requests", name, calls.Load()-seen)
	}
	// A file the kubelet replaced takes effect at the next call, without a restart.
	d = newDirectory(srv.URL, tokenFile(t, "tok"))
	d.caFile = foreign
	if _, err := d.get(context.Background(), "lab"); err == nil {
		t.Fatal("the foreign CA was accepted")
	}
	if err := os.WriteFile(d.caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	d.forget("lab")
	if _, err := d.get(context.Background(), "lab"); err != nil {
		t.Fatalf("after the exchange: %v", err)
	}
}

// An answer that leads somewhere else is an answer, not a request to another server: the console
// never carries its token to the target of a redirect.
func TestDirectoryFollowsNoRedirect(t *testing.T) {
	target := &atomic.Int32{}
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { target.Add(1) }))
	t.Cleanup(elsewhere.Close)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+r.URL.Path, http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	if _, err := newDirectory(srv.URL, tokenFile(t, "tok")).get(context.Background(), "lab"); err == nil {
		t.Fatal("a redirect was taken for an answer")
	}
	if target.Load() != 0 {
		t.Errorf("the target of the redirect saw %d requests", target.Load())
	}
}
