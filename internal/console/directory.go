package console

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"tsunaro.io/tailnet-operator/internal/certificates"
	"tsunaro.io/tailnet-operator/internal/headscale"
	"tsunaro.io/tailnet-operator/internal/policy"
)

// ponytail: every answer, an error too, is kept for directoryTTL, so a page shows a grant, a user
// or a node change up to 15 s late, and the operator sees at most three calls per Tailnet in that
// time. One lock serialises the reads, so a slow Tailnet delays the others, and the page, by up to
// loadTimeout. A watch would remove the delay; a lock per Tailnet would remove the blocking.
const directoryTTL = 15 * time.Second

// loadTimeout bounds the three reads of one Tailnet together. The overview waits for every Tailnet
// in turn, so an operator that drops the packets must cost far less than the server's write timeout.
const loadTimeout = 3 * time.Second

// tailnetData is what the operator's console API returns for one Tailnet. Users are personal data:
// they stay in memory for directoryTTL and never reach a log.
type tailnetData struct {
	Users  []headscale.User
	Nodes  []taggedNode
	Policy string
	// Origins maps grantKey of a rendered grant to what added it; nil when the operator sends no
	// record, so no rule's source is known.
	Origins map[string]policy.Origin
}

// grantKey identifies a grant by its sources, destinations and ports, in their written order.
func grantKey(src, dst, ip []string) string {
	b, _ := json.Marshal([3][]string{src, dst, ip})
	return string(b)
}

// taggedNode keeps what the map needs; the node's name is not even decoded.
type taggedNode struct {
	Online bool     `json:"online"`
	Tags   []string `json:"tags"`
}

// directory reads Headscale users, tagged nodes and the live policy from the operator. The
// projected token is read on every call, because the kubelet rotates the file.
type directory struct {
	base      string
	tokenFile string
	// caFile holds the certificate of the CA that issued the operator's. Empty means the client
	// trusts the system roots, which only the tests use; in the cluster it is always set.
	caFile  string
	client  *http.Client
	now     func() time.Time
	timeout time.Duration
	fetch   sync.Mutex // held while reading the operator
	mu      sync.Mutex // guards cache and trust
	cache   map[string]cachedData
	trust   trusted
}

// trusted is the client built for one content of the CA file, kept until that content changes.
type trusted struct {
	bundle []byte
	client *http.Client
}

type cachedData struct {
	at   time.Time
	data any
	err  error
}

// newDirectory leaves caFile to the caller: New sets it, the tests reach a server without TLS.
func newDirectory(base, tokenFile string) *directory {
	return &directory{base: strings.TrimSuffix(base, "/"), tokenFile: tokenFile, client: apiClient(nil),
		now: time.Now, timeout: loadTimeout, cache: map[string]cachedData{}}
}

// apiClient talks to one API and nothing else: it follows no redirect, so a moved answer stays an
// answer of the operator or of the identity provider that was asked, and with a bundle it trusts
// that CA alone, over TLS 1.3. The directory uses it with the operator's CA, the sign-in without.
func apiClient(pool *x509.CertPool) *http.Client {
	c := &http.Client{Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if pool != nil {
		c.Transport = &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool}}
	}
	return c
}

// trustedClient reads the CA file on every call, because the kubelet replaces it while the pod
// runs, and builds a client only when its content changed.
func (d *directory) trustedClient() (*http.Client, error) {
	if d.caFile == "" {
		return d.client, nil
	}
	bundle, err := os.ReadFile(d.caFile)
	if err != nil {
		return nil, &apiError{msg: "console API CA unreadable"}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.trust.client != nil && bytes.Equal(d.trust.bundle, bundle) {
		return d.trust.client, nil
	}
	pool, err := certificates.ParseCABundle(bundle)
	if err != nil {
		return nil, &apiError{msg: "console API CA unreadable"}
	}
	if d.trust.client != nil {
		d.trust.client.CloseIdleConnections()
	}
	d.trust = trusted{bundle: bundle, client: apiClient(pool)}
	return d.trust.client, nil
}

func (d *directory) cached(key string) (cachedData, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	c, ok := d.cache[key]
	return c, ok && d.now().Sub(c.at) < directoryTTL
}

// cachedRead serves one kind of answer about one Tailnet, loading it at most once per
// directoryTTL. The key separates the kinds; the kinds share the fetch lock, so a slow one delays
// the others by at most loadTimeout.
func cachedRead[T any](ctx context.Context, d *directory, key string, load func(context.Context) (T, error)) (T, error) {
	if c, ok := d.cached(key); ok {
		data, _ := c.data.(T)
		return data, c.err
	}
	d.fetch.Lock()
	defer d.fetch.Unlock()
	if c, ok := d.cached(key); ok {
		data, _ := c.data.(T)
		return data, c.err
	}
	bounded, cancel := context.WithTimeout(ctx, d.timeout)
	data, err := load(bounded)
	cancel()
	if ctx.Err() != nil {
		return data, err // the caller left; the operator's answer is unknown
	}
	d.mu.Lock()
	d.cache[key] = cachedData{at: d.now(), data: data, err: err}
	d.mu.Unlock()
	return data, err
}

func (d *directory) get(ctx context.Context, tailnet string) (tailnetData, error) {
	return cachedRead(ctx, d, "data/"+tailnet, func(ctx context.Context) (tailnetData, error) {
		return d.load(ctx, tailnet)
	})
}

// gateways lists the Tailnet's gateways here and in every spoke the hub may look into.
func (d *directory) gateways(ctx context.Context, tailnet string) ([]gatewayRow, error) {
	return cachedRead(ctx, d, "gateways/"+tailnet, func(ctx context.Context) ([]gatewayRow, error) {
		var body struct {
			Gateways []gatewayRow `json:"gateways"`
		}
		err := d.read(ctx, tailnet, "gateways", &body)
		return body.Gateways, err
	})
}

// fragment reads one spoke's fragment state. It is never cached: an admin looks at it to decide,
// and after a release the page must show what the hub now holds.
func (d *directory) fragment(ctx context.Context, tailnet, spoke string) (fragmentState, error) {
	bounded, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	var out fragmentState
	err := d.read(bounded, tailnet, "spokes/"+url.PathEscape(spoke)+"/fragment", &out)
	return out, err
}

func (d *directory) load(ctx context.Context, tailnet string) (tailnetData, error) {
	var users struct {
		Users []headscale.User `json:"users"`
	}
	var nodes struct {
		Nodes []taggedNode `json:"nodes"`
	}
	var live struct {
		Policy  string               `json:"policy"`
		Origins []policy.GrantOrigin `json:"origins"`
	}
	if err := d.read(ctx, tailnet, "users", &users); err != nil {
		return tailnetData{}, err
	}
	if err := d.read(ctx, tailnet, "nodes", &nodes); err != nil {
		return tailnetData{}, err
	}
	if err := d.read(ctx, tailnet, "policy", &live); err != nil {
		return tailnetData{}, err
	}
	data := tailnetData{Users: users.Users, Nodes: nodes.Nodes, Policy: live.Policy}
	if live.Origins != nil {
		data.Origins = make(map[string]policy.Origin, len(live.Origins))
		for _, o := range live.Origins {
			data.Origins[grantKey(o.Src, o.Dst, o.IP)] = o.Origin
		}
	}
	return data, nil
}

// apiError is an answer the operator refused or could not give. Code is the operator's status,
// zero when the request never got that far, so a page can tell a refused change from a failure.
type apiError struct {
	msg  string
	code int
}

func (e *apiError) Error() string { return e.msg }

// apiStatus reports the operator's status code behind err, or zero.
func apiStatus(err error) int {
	var e *apiError
	if errors.As(err, &e) {
		return e.code
	}
	return 0
}

func (d *directory) read(ctx context.Context, tailnet, kind string, out any) error {
	return d.call(ctx, http.MethodGet, tailnet, kind, nil, out)
}

// post asks the operator for a change. It carries no free text, only the hashes and identifiers
// the console read before.
func (d *directory) post(ctx context.Context, tailnet, kind string, body any) error {
	bounded, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	// A refused change counts too: what it met is no longer what the cache holds.
	defer d.forget(tailnet)
	return d.call(bounded, http.MethodPost, tailnet, kind, body, nil)
}

// remove asks the operator to take something back; like post it carries no answer.
func (d *directory) remove(ctx context.Context, tailnet, kind string) error {
	bounded, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	defer d.forget(tailnet)
	return d.call(bounded, http.MethodDelete, tailnet, kind, nil, nil)
}

// forget drops what the directory holds about one Tailnet, so the page after a change shows the
// operator's answer and not the one from before it.
// ponytail: a read that was under way during the change may still store the older answer; it then
// lasts for directoryTTL as before. Each replica forgets only its own cache.
func (d *directory) forget(tailnet string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.cache, "data/"+tailnet)
	delete(d.cache, "gateways/"+tailnet)
}

// call never returns response text: the error names the path and the status only.
func (d *directory) call(ctx context.Context, method, tailnet, kind string, body, out any) error {
	token, err := os.ReadFile(d.tokenFile)
	if err != nil {
		return &apiError{msg: "console API token unreadable"}
	}
	client, err := d.trustedClient()
	if err != nil {
		return err
	}
	var payload io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return &apiError{msg: "console API request invalid"}
		}
		payload = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, d.base+"/v1/tailnets/"+url.PathEscape(tailnet)+"/"+kind, payload)
	if err != nil {
		return &apiError{msg: "console API request invalid"}
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return &apiError{msg: fmt.Sprintf("console API %s unreachable", kind)}
	}
	defer resp.Body.Close()
	if out == nil {
		if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
			return &apiError{msg: fmt.Sprintf("console API %s: HTTP %d", kind, resp.StatusCode), code: resp.StatusCode}
		}
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		return &apiError{msg: fmt.Sprintf("console API %s: HTTP %d", kind, resp.StatusCode), code: resp.StatusCode}
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(out) != nil {
		return &apiError{msg: fmt.Sprintf("console API %s: invalid answer", kind)}
	}
	return nil
}
