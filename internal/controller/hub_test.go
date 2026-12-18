package controller

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	"tsunaro.io/tailnet-operator/internal/broker"
	"tsunaro.io/tailnet-operator/internal/headscale"
)

const (
	hubWorkingKey = "hub-working-key"
	spokeOldKey   = "hskey-api-abcdefghijkl-former-secret"
)

// calls records what a test server received: "METHOD path bearer".
type calls struct {
	sync.Mutex
	seen []string
}

func (c *calls) add(r *http.Request) {
	c.Lock()
	defer c.Unlock()
	c.seen = append(c.seen, r.Method+" "+r.URL.Path+" "+strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
}

func (c *calls) take() []string {
	c.Lock()
	defer c.Unlock()
	out := c.seen
	c.seen = nil
	return out
}

// hubFixture is one API server that holds the hub's Tailnet "corp" and the spoke's Tailnet "edge",
// a control server, and the hub's broker in front of it. The spoke starts with the API key it
// worked with before spec.hub.
type hubFixture struct {
	c            client.Client
	r            *TailnetReconciler
	control, hub *calls
	endpoint     string
}

func newHubFixture(t *testing.T) *hubFixture {
	t.Helper()
	f := &hubFixture{control: &calls{}, hub: &calls{}}
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.control.add(r)
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/policy":
			_, _ = w.Write([]byte(`{"policy":"{\"tagOwners\":{\"tag:egress-edge-db\":[\"group:admins\"]},\"grants\":[]}"}`))
		case "POST /api/v1/apikey/expire":
			_, _ = w.Write([]byte(`{}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(hs.Close)
	s := exportScheme(t)
	hub := &tnv1.Tailnet{ObjectMeta: metav1.ObjectMeta{Name: "corp", UID: "hub-uid"},
		Spec: tnv1.TailnetSpec{Server: hs.URL, APISecretRef: &tnv1.SecretKeyRef{Name: "bootstrap"},
			Policy: tnv1.PolicySpec{Mode: "Apply", Spokes: []tnv1.SpokeRef{{Name: "edge-1",
				TokenLifetime: &metav1.Duration{Duration: 10 * time.Minute}}}}}}
	spoke := &tnv1.Tailnet{ObjectMeta: metav1.ObjectMeta{Name: "edge", UID: "spoke-uid", Generation: 3},
		Spec: tnv1.TailnetSpec{Server: hs.URL, Policy: tnv1.PolicySpec{Mode: "Export"}},
		// Left from the time with an API key.
		Status: tnv1.TailnetStatus{UserConflicts: 2, APIKeyExpiresAt: &metav1.Time{Time: time.Now().Add(240 * time.Hour)}, Conditions: []metav1.Condition{{Type: "NodeExpiry", Status: metav1.ConditionFalse,
			Reason: "NodesWithoutExpiry", LastTransitionTime: metav1.Now()}}}}
	f.c = fake.NewClientBuilder().WithScheme(s).WithStatusSubresource(hub, spoke).WithObjects(hub, spoke,
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "operator", Name: "corp-apikey"},
			Data: map[string][]byte{apiKeyData: []byte(hubWorkingKey)}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "operator", Name: "edge-apikey"},
			Data: map[string][]byte{apiKeyData: []byte(spokeOldKey)}}).Build()
	handler := (&Broker{Client: f.c, OperatorNamespace: "operator"}).Handler()
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hub.add(r)
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(front.Close)
	spoke.Spec.Hub = &tnv1.TailnetHub{URL: front.URL, Spoke: "edge-1", Tailnet: "corp"}
	if err := f.c.Update(context.Background(), spoke); err != nil {
		t.Fatal(err)
	}
	f.endpoint = front.URL + "/v1/tailnets/corp/spokes/edge-1/headscale"
	f.r = &TailnetReconciler{Client: f.c, Scheme: s, OperatorNamespace: "operator"}
	return f
}

// reconcile runs the spoke's Tailnet controller once and returns the Tailnet.
func (f *hubFixture) reconcile(t *testing.T) *tnv1.Tailnet {
	t.Helper()
	if _, err := f.r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "edge"}}); err != nil {
		t.Fatal(err)
	}
	var tn tnv1.Tailnet
	if err := f.c.Get(context.Background(), types.NamespacedName{Name: "edge"}, &tn); err != nil {
		t.Fatal(err)
	}
	return &tn
}

// working returns the spoke's working Secret, nil when there is none.
func (f *hubFixture) working(t *testing.T) *corev1.Secret {
	t.Helper()
	var s corev1.Secret
	err := f.c.Get(context.Background(), types.NamespacedName{Namespace: "operator", Name: "edge-apikey"}, &s)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return &s
}

// hubTailnet returns the hub's Tailnet.
func (f *hubFixture) hubTailnet(t *testing.T) *tnv1.Tailnet {
	t.Helper()
	var tn tnv1.Tailnet
	if err := f.c.Get(context.Background(), types.NamespacedName{Name: "corp"}, &tn); err != nil {
		t.Fatal(err)
	}
	return &tn
}

// publish makes the hub read key as the spoke's published key.
func (f *hubFixture) publish(t *testing.T, key string) {
	t.Helper()
	tn := f.hubTailnet(t)
	tn.Status.Spokes = []tnv1.SpokeStatus{{Name: "edge-1", HubKey: key}}
	if err := f.c.Status().Update(context.Background(), tn); err != nil {
		t.Fatal(err)
	}
}

// keys changes the hub's record of the spoke's keys as a console admin does.
func (f *hubFixture) keys(t *testing.T, change func(broker.State) bool) {
	t.Helper()
	if err := changeSpokeKeys(context.Background(), f.c, f.hubTailnet(t), change); err != nil {
		t.Fatal(err)
	}
}

// The rule: a spoke with spec.hub holds no Headscale API key. It expires the key it had once, at
// the control server, and never shows it to the hub. It gets a token only for a key the hub
// published and an admin approved, and it loses the token when the approval goes.
func TestHubMode(t *testing.T) {
	f := newHubFixture(t)

	// The hub has not read the spoke's key yet: refused, and the old key is gone.
	tn := f.reconcile(t)
	if got := condReason(tn.Status.Conditions, "ApiKeyValid"); got != "HubRefused" {
		t.Fatalf("ApiKeyValid = %q, want HubRefused", got)
	}
	if got := f.control.take(); !slices.Equal(got, []string{"POST /api/v1/apikey/expire " + spokeOldKey}) {
		t.Fatalf("control server saw %q, want one expiry of the old key with that key", got)
	}
	for _, call := range f.hub.take() {
		if strings.Contains(call, spokeOldKey) || !strings.HasPrefix(call, "POST /v1/tailnets/corp/spokes/edge-1/token") {
			t.Fatalf("the hub saw %q; before a token the spoke may only ask for one, and never with its API key", call)
		}
	}
	if f.working(t) != nil {
		t.Fatal("the old API key stayed in the working Secret")
	}
	if tn.Status.APIKeyExpiresAt != nil {
		t.Fatal("a spoke without an API key reports a key expiry")
	}
	for _, typ := range []string{"PolicyMode", "HeadscaleCompatible", "UsersUnique"} {
		if condReason(tn.Status.Conditions, typ) != "ViaHub" || condStatus(tn.Status.Conditions, typ) != metav1.ConditionUnknown {
			t.Errorf("%s = %s/%s, want Unknown/ViaHub", typ, condStatus(tn.Status.Conditions, typ), condReason(tn.Status.Conditions, typ))
		}
	}
	if meta.FindStatusCondition(tn.Status.Conditions, "NodeExpiry") != nil || tn.Status.UserConflicts != 0 {
		t.Errorf("a spoke reports on node expiry or user conflicts: %+v", tn.Status)
	}

	// The spoke made its key once; the hub publishes the public part.
	var keySecret corev1.Secret
	if err := f.c.Get(context.Background(), types.NamespacedName{Namespace: "operator", Name: "edge-hubkey"}, &keySecret); err != nil {
		t.Fatal(err)
	}
	public := broker.PublicKey(keySecret.Data[hubKeyData])
	if public == "" || !metav1.IsControlledBy(&keySecret, tn) {
		t.Fatalf("hub key Secret: key %q, owners %v", public, keySecret.OwnerReferences)
	}
	f.publish(t, public)
	tn = f.reconcile(t)
	if got := condReason(tn.Status.Conditions, "ApiKeyValid"); got != "HubApprovalPending" {
		t.Fatalf("ApiKeyValid = %q, want HubApprovalPending", got)
	}
	if msg := meta.FindStatusCondition(tn.Status.Conditions, "ApiKeyValid").Message; !strings.Contains(msg, broker.KeyID(public)) {
		t.Errorf("the message %q lacks the fingerprint an admin compares", msg)
	}
	state := broker.ParseState(f.hubTailnet(t).Annotations[broker.Annotation])
	if state["edge-1"].Requested != public || state["edge-1"].Approved != "" {
		t.Fatalf("the hub's record = %+v, want the request and no approval", state)
	}
	if f.working(t) != nil || len(f.control.take()) != 0 {
		t.Fatal("a waiting spoke got a token or reached the control server")
	}

	// Approved: the spoke gets a token for the lifetime the hub sets.
	f.keys(t, func(s broker.State) bool { return s.Approve("edge-1", public, true, false) })
	before := time.Now()
	tn = f.reconcile(t)
	if got := condReason(tn.Status.Conditions, "ApiKeyValid"); got != "Valid" || condReason(tn.Status.Conditions, "ApiReachable") != "Reachable" {
		t.Fatalf("ApiKeyValid = %q, ApiReachable = %q", got, condReason(tn.Status.Conditions, "ApiReachable"))
	}
	token := f.working(t)
	if token == nil || token.Annotations[annHub] != f.endpoint || len(token.Data[apiKeyData]) == 0 {
		t.Fatalf("working Secret = %+v", token)
	}
	expires, err := time.Parse(time.RFC3339, token.Annotations[annExpiresAt])
	if err != nil || expires.Before(before.Add(9*time.Minute)) || expires.After(time.Now().Add(10*time.Minute)) {
		t.Fatalf("token expiry %s (%v), want 10 minutes from now", token.Annotations[annExpiresAt], err)
	}
	// The token is no API key: the status and its expiry alert stay without one, and the
	// condition names when the token ends.
	if msg := meta.FindStatusCondition(tn.Status.Conditions, "ApiKeyValid").Message; tn.Status.APIKeyExpiresAt != nil || !strings.Contains(msg, expires.UTC().Format(time.RFC3339)) {
		t.Errorf("status expiry %v, message %q; want no key expiry and the token's expiry %s in the message", tn.Status.APIKeyExpiresAt, msg, expires)
	}
	f.hub.take()

	// With a fresh token the spoke asks for no new one: it reads the policy through the hub,
	// which uses its own key at the control server.
	tn = f.reconcile(t)
	if got := condReason(tn.Status.Conditions, "ApiKeyValid"); got != "Valid" {
		t.Fatalf("ApiKeyValid = %q after a second pass", got)
	}
	if got := f.hub.take(); len(got) != 1 || !strings.HasPrefix(got[0], "GET /v1/tailnets/corp/spokes/edge-1/headscale/api/v1/policy ") {
		t.Fatalf("the hub saw %q, want one policy read", got)
	}
	if got := f.control.take(); !slices.Equal(got, []string{"GET /api/v1/policy " + hubWorkingKey}) {
		t.Fatalf("control server saw %q, want the hub's policy read with the hub's key", got)
	}
	// The other controllers reach the hub with the same Secret.
	key, err := readWorkingKey(context.Background(), f.c, "operator", "edge")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := headscale.New(apiEndpoint(tn), key).ListNodes(context.Background()); err == nil {
		// The control server of this fixture has no node list; the hub passes its 404 on as 502.
		t.Fatal("expected the fixture's missing node list to fail")
	} else if headscale.IsUnauthorized(err) {
		t.Fatalf("the hub refused the spoke's token: %v", err)
	}
	f.hub.take()
	f.control.take()

	// Withdrawn: the next pass loses the token and waits for a new approval.
	f.keys(t, func(s broker.State) bool { return s.Withdraw("edge-1") })
	tn = f.reconcile(t)
	if got := condReason(tn.Status.Conditions, "ApiKeyValid"); got != "HubApprovalPending" {
		t.Fatalf("ApiKeyValid = %q after the withdrawal, want HubApprovalPending", got)
	}
	if f.working(t) != nil {
		t.Fatal("the token outlived the withdrawal")
	}
	if got := f.control.take(); len(got) != 0 {
		t.Fatalf("control server saw %q after the withdrawal", got)
	}

	// The hub no longer lists the spoke: refused.
	hub := f.hubTailnet(t)
	hub.Spec.Policy.Spokes = nil
	if err := f.c.Update(context.Background(), hub); err != nil {
		t.Fatal(err)
	}
	if got := condReason(f.reconcile(t).Status.Conditions, "ApiKeyValid"); got != "HubRefused" {
		t.Fatalf("ApiKeyValid = %q for an unlisted spoke, want HubRefused", got)
	}
}

// A hub that cannot be reached leaves a token in hand alone and says so.
func TestHubModeUnreachable(t *testing.T) {
	f := newHubFixture(t)
	f.reconcile(t)
	var keySecret corev1.Secret
	if err := f.c.Get(context.Background(), types.NamespacedName{Namespace: "operator", Name: "edge-hubkey"}, &keySecret); err != nil {
		t.Fatal(err)
	}
	public := broker.PublicKey(keySecret.Data[hubKeyData])
	f.publish(t, public)
	f.reconcile(t)
	f.keys(t, func(s broker.State) bool { return s.Approve("edge-1", public, true, false) })
	f.reconcile(t)
	token := f.working(t)
	if token == nil {
		t.Fatal("no token")
	}
	// Same hub address, nobody listening: keep the annotation, break the transport.
	old := hubHTTP
	t.Cleanup(func() { hubHTTP = old })
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	var tn tnv1.Tailnet
	if err := f.c.Get(context.Background(), types.NamespacedName{Name: "edge"}, &tn); err != nil {
		t.Fatal(err)
	}
	tn.Spec.Hub.URL = dead.URL
	token.Annotations[annHub] = apiEndpoint(&tn)
	if err := f.c.Update(context.Background(), &tn); err != nil {
		t.Fatal(err)
	}
	if err := f.c.Update(context.Background(), token); err != nil {
		t.Fatal(err)
	}
	got := f.reconcile(t)
	if condReason(got.Status.Conditions, "ApiReachable") != "Unreachable" {
		t.Fatalf("ApiReachable = %q, want Unreachable", condReason(got.Status.Conditions, "ApiReachable"))
	}
	if f.working(t) == nil {
		t.Fatal("an unreachable hub cost the spoke its token")
	}
	// Past half-life the spoke asks for a new token. Without an answer the one in hand serves
	// its second half.
	token = f.working(t)
	token.Annotations[annIssuedAt] = time.Now().Add(-8 * time.Minute).Format(time.RFC3339)
	token.Annotations[annExpiresAt] = time.Now().Add(2 * time.Minute).Format(time.RFC3339)
	if err := f.c.Update(context.Background(), token); err != nil {
		t.Fatal(err)
	}
	got = f.reconcile(t)
	if condReason(got.Status.Conditions, "ApiReachable") != "Unreachable" || condReason(got.Status.Conditions, "ApiKeyValid") != "Valid" || f.working(t) == nil {
		t.Fatalf("a due token without an answer from the hub: ApiReachable %q, ApiKeyValid %q", condReason(got.Status.Conditions, "ApiReachable"), condReason(got.Status.Conditions, "ApiKeyValid"))
	}
}

// A working Secret that holds another hub's token never reaches this hub as a bearer, and a
// Tailnet without spec.hub does not use a hub token as an API key.
func TestHubTokenStaysWithItsHub(t *testing.T) {
	f := newHubFixture(t)
	s := f.working(t)
	s.Annotations = map[string]string{annHub: "https://other-hub.example/v1/tailnets/corp/spokes/edge-1/headscale"}
	s.Data[apiKeyData] = []byte("token-of-another-hub")
	if err := f.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	f.reconcile(t)
	for _, call := range append(f.hub.take(), f.control.take()...) {
		if strings.Contains(call, "token-of-another-hub") {
			t.Fatalf("another hub's token was sent: %q", call)
		}
	}
	if f.working(t) != nil {
		t.Fatal("another hub's token stayed in the working Secret")
	}

	// Back to an API key: the leftover token is not offered to the control server.
	leftover := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "operator", Name: "edge-apikey",
		Annotations: map[string]string{annHub: f.endpoint, annExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}},
		Data: map[string][]byte{apiKeyData: []byte("leftover-hub-token")}}
	if err := f.c.Create(context.Background(), leftover); err != nil {
		t.Fatal(err)
	}
	var tn tnv1.Tailnet
	if err := f.c.Get(context.Background(), types.NamespacedName{Name: "edge"}, &tn); err != nil {
		t.Fatal(err)
	}
	tn.Spec.Hub = nil
	if _, _, err := f.r.apiKeyFor(context.Background(), &tn); err == nil || !strings.Contains(err.Error(), "spec.apiSecretRef is not set") {
		t.Fatalf("apiKeyFor = %v, want the missing bootstrap key", err)
	}
	if got := f.control.take(); len(got) != 0 {
		t.Fatalf("control server saw %q", got)
	}
}

// The backend answers for the spokes a hub lists, and for no Tailnet that is a spoke itself.
func TestBrokerBackend(t *testing.T) {
	f := newHubFixture(t)
	b := &Broker{Client: f.c, OperatorNamespace: "operator"}
	ctx := context.Background()
	// The spoke's own Tailnet lists a spoke of that name too; it still brokers for nobody.
	var edge tnv1.Tailnet
	if err := f.c.Get(ctx, types.NamespacedName{Name: "edge"}, &edge); err != nil {
		t.Fatal(err)
	}
	edge.Spec.Policy.Spokes = []tnv1.SpokeRef{{Name: "edge-1"}}
	if err := f.c.Update(ctx, &edge); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ tailnet, spoke string }{{"corp", "nobody"}, {"absent", "edge-1"}, {"edge", "edge-1"}} {
		if sp, err := b.Spoke(ctx, tc.tailnet, tc.spoke); sp != nil || err != nil {
			t.Errorf("Spoke(%s, %s) = %+v, %v; want nothing", tc.tailnet, tc.spoke, sp, err)
		}
	}
	f.publish(t, "published")
	owner := []metav1.OwnerReference{{APIVersion: "tsunaro.io/v1alpha1", Kind: "Tailnet", Name: "corp", UID: "hub-uid"}}
	if err := f.c.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "operator", Name: "edge-1-policy-fragment-approved", OwnerReferences: owner},
		Data: map[string]string{policyKey: spokeFragment}}); err != nil {
		t.Fatal(err)
	}
	sp, err := b.Spoke(ctx, "corp", "edge-1")
	if err != nil || sp == nil {
		t.Fatalf("Spoke = %+v, %v", sp, err)
	}
	if sp.PublishedKey != "published" || sp.ApprovedKey != "" || sp.TokenLifetime != 10*time.Minute || sp.Headscale == nil ||
		!slices.Equal(sp.TagPatterns, []string{"tag:*-edge-1-*"}) || string(sp.Fragment) != spokeFragment {
		t.Fatalf("Spoke = %+v", sp)
	}
	// Without tokenLifetime a token lasts an hour; without a working key the hub cannot carry
	// out a call and says so instead of failing.
	hub := f.hubTailnet(t)
	hub.Spec.Policy.Spokes[0].TokenLifetime = nil
	if err := f.c.Update(ctx, hub); err != nil {
		t.Fatal(err)
	}
	if err := f.c.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "operator", Name: "corp-apikey"}}); err != nil {
		t.Fatal(err)
	}
	if sp, err = b.Spoke(ctx, "corp", "edge-1"); err != nil || sp.TokenLifetime != time.Hour || sp.Headscale != nil {
		t.Fatalf("Spoke = %+v, %v", sp, err)
	}

	// The signing key is made once and read after that.
	first, err := b.Secret(ctx)
	if err != nil || len(first) != 32 {
		t.Fatalf("Secret = %d bytes, %v", len(first), err)
	}
	if second, err := b.Secret(ctx); err != nil || string(second) != string(first) {
		t.Fatalf("the signing key changed: %v", err)
	}

	// A request is recorded once; a second one with the same key changes nothing.
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	if err := b.RecordRequest(ctx, "corp", "edge-1", "key-a", at); err != nil {
		t.Fatal(err)
	}
	version := f.hubTailnet(t).ResourceVersion
	if err := b.RecordRequest(ctx, "corp", "edge-1", "key-a", at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	hub = f.hubTailnet(t)
	state := broker.ParseState(hub.Annotations[broker.Annotation])
	if state["edge-1"].Requested != "key-a" || !state["edge-1"].RequestedAt.Equal(at) || hub.ResourceVersion != version {
		t.Fatalf("record = %+v (version %s, was %s)", state, hub.ResourceVersion, version)
	}
	// Two writers that read the same record: the second fails instead of overwriting the first.
	stale := f.hubTailnet(t)
	f.keys(t, func(s broker.State) bool { return s.Approve("edge-1", "key-a", true, false) })
	if err := changeSpokeKeys(ctx, f.c, stale, func(s broker.State) bool { return s.Request("edge-1", "key-b", at) }); !apierrors.IsConflict(err) {
		t.Fatalf("a stale write = %v, want a conflict", err)
	}
}

// A hub that answers a token request with a redirect gets no second, signed request: the spoke
// takes the redirect for an error, and the target of it sees nothing.
func TestHubFollowsNoRedirect(t *testing.T) {
	var target atomic.Int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { target.Add(1) }))
	t.Cleanup(elsewhere.Close)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+r.URL.Path, http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	seed, err := broker.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	got, code, err := broker.RequestToken(context.Background(), hubHTTP, srv.URL, "corp", "edge-1", seed, time.Now())
	if err != nil || code != http.StatusFound || got.Token != "" {
		t.Fatalf("a redirect answered with %d, %q, %v; want it as the answer and no token", code, got.Token, err)
	}
	if target.Load() != 0 {
		t.Errorf("the target of the redirect saw %d requests", target.Load())
	}
}

// The record of answered requests lies in the Tailnet, so every replica reads the same one: a
// request that one replica answered gets no token from another.
func TestBrokerReplayAcrossReplicas(t *testing.T) {
	f := newHubFixture(t)
	first := &Broker{Client: f.c, OperatorNamespace: "operator"}
	second := &Broker{Client: f.c, OperatorNamespace: "operator"}
	ctx := context.Background()
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	if fresh, err := first.Seen(ctx, "corp", "edge-1", at); err != nil || !fresh {
		t.Fatalf("the first request: %v, %v", fresh, err)
	}
	if fresh, err := second.Seen(ctx, "corp", "edge-1", at); err != nil || fresh {
		t.Fatalf("the same request at another replica: %v, %v", fresh, err)
	}
	if fresh, err := second.Seen(ctx, "corp", "edge-1", at.Add(time.Second)); err != nil || !fresh {
		t.Fatalf("a newer request at another replica: %v, %v", fresh, err)
	}
	// A replica whose record is one request old writes nothing: the API server refuses it.
	stale := f.hubTailnet(t)
	if _, err := first.Seen(ctx, "corp", "edge-1", at.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	err := changeSpokeKeys(ctx, f.c, stale, func(s broker.State) bool { return s.Seen("edge-1", at.Add(3*time.Second)) })
	if !apierrors.IsConflict(err) {
		t.Fatalf("a stale write = %v, want a conflict", err)
	}
}
