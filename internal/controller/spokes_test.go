package controller

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	clientscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	"tsunaro.io/tailnet-operator/internal/broker"
	"tsunaro.io/tailnet-operator/internal/gateway"
	"tsunaro.io/tailnet-operator/internal/policy"
)

const spokeToken = "SECRET-SPOKE-TOKEN-0123456789"

// prod2 fragments: v1, v2 adds a grant and drops a route, bad carries a tag outside the pattern.
const (
	prod2V1 = `{"tagOwners":{"tag:egress-prod-2-db":["group:admins"]},` +
		`"autoApprovers":{"routes":{"10.9.0.5/32":["tag:fabric"],"10.9.0.6/32":["tag:fabric"]}},` +
		`"grants":[{"src":["tag:egress-prod-2-db"],"dst":["10.9.0.5/32"],"ip":["tcp:5432"]}]}`
	prod2V2 = `{"tagOwners":{"tag:egress-prod-2-db":["group:admins"]},` +
		`"autoApprovers":{"routes":{"10.9.0.5/32":["tag:fabric"]}},` +
		`"grants":[{"src":["tag:egress-prod-2-db"],"dst":["10.9.0.5/32"],"ip":["tcp:5432"]},` +
		`{"src":["tag:egress-prod-2-db"],"dst":["10.9.0.5/32"],"ip":["tcp:5433"]}]}`
	prod2Bad = `{"tagOwners":{"tag:egress-other-db":["group:admins"]}}`
)

// spokeAPI fakes the spoke's API server: one ConfigMap, switchable body and status code; it
// records whether the bearer token arrived.
type spokeAPI struct {
	srv      *httptest.Server
	body     atomic.Pointer[string]
	routers  atomic.Pointer[string] // data key routers; absent while nil
	hubKey   atomic.Pointer[string] // data key hubKey; absent while nil
	code     atomic.Int32
	sawToken atomic.Bool
	// The ConfigMap prod-2-hub-routes: its data key routes (the ConfigMap is absent while nil),
	// the status code of every answer for it unless 200, and the number of writes.
	routes      atomic.Pointer[string]
	routesCode  atomic.Int32
	routeWrites atomic.Int32
}

// serveRoutes answers for the ConfigMap the hub writes the routes of the spoke's routers into.
func (s *spokeAPI) serveRoutes(w http.ResponseWriter, r *http.Request) {
	if c := int(s.routesCode.Load()); c != 200 {
		w.WriteHeader(c)
		_, _ = fmt.Fprintf(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","message":"server body with %s","code":%d}`, spokeToken, c)
		return
	}
	cm := corev1.ConfigMap{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"},
		ObjectMeta: metav1.ObjectMeta{Name: "prod-2-hub-routes", Namespace: "tailnet-system", ResourceVersion: "1"}}
	switch doc := s.routes.Load(); {
	case doc == nil:
		http.NotFound(w, r)
		return
	case r.Method == http.MethodPut:
		// client-go sends core types as protobuf.
		body, _ := io.ReadAll(r.Body)
		if _, _, err := clientscheme.Codecs.UniversalDeserializer().Decode(body, nil, &cm); err != nil || cm.ResourceVersion != "1" {
			w.WriteHeader(http.StatusConflict)
			return
		}
		written := cm.Data["routes"]
		s.routes.Store(&written)
		s.routeWrites.Add(1)
	case *doc != "":
		cm.Data = map[string]string{"routes": *doc}
	}
	_ = json.NewEncoder(w).Encode(cm)
}

func newSpokeAPI(t *testing.T, body string) *spokeAPI {
	t.Helper()
	s := &spokeAPI{}
	s.body.Store(&body)
	s.code.Store(200)
	s.routesCode.Store(200)
	// TLS: client-go sends a bearer token over TLS only; a plain http spoke endpoint would be
	// silently unauthenticated.
	s.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer "+spokeToken {
			s.sawToken.Store(true)
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/namespaces/tailnet-system/configmaps/prod-2-hub-routes" {
			s.serveRoutes(w, r)
			return
		}
		if r.URL.Path != "/api/v1/namespaces/tailnet-system/configmaps/prod-2-policy-fragment" {
			http.NotFound(w, r)
			return
		}
		if c := int(s.code.Load()); c != 200 {
			w.WriteHeader(c)
			_, _ = fmt.Fprintf(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","message":"server body with %s","code":%d}`, spokeToken, c)
			return
		}
		data := map[string]string{policyKey: *s.body.Load()}
		if r := s.routers.Load(); r != nil {
			data[routersKey] = *r
		}
		if k := s.hubKey.Load(); k != nil {
			data[hubKeyField] = *k
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"apiVersion": "v1", "kind": "ConfigMap",
			"metadata": map[string]any{"name": "prod-2-policy-fragment", "namespace": "tailnet-system"},
			"data":     data})
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *spokeAPI) kubeconfig(server string) string {
	ca := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.srv.Certificate().Raw}))
	return fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: spoke
  cluster:
    server: %s
    certificate-authority-data: %s
users:
- name: reader
  user:
    token: %s
contexts:
- name: spoke
  context:
    cluster: spoke
    user: reader
current-context: spoke
`, server, ca, spokeToken)
}

type spokeHarness struct {
	t       *testing.T
	c       client.Client
	r       *TailnetPolicyReconciler
	written *string
	events  *record.FakeRecorder
	// nodes is the control server's node list (JSON); approved collects "<node>=<routes>".
	nodes    *string
	approved *[]string
}

func newSpokeHarness(t *testing.T, api *spokeAPI, approval string, server string) *spokeHarness {
	t.Helper()
	var written string
	nodes, approved := `{"nodes":[]}`, []string{}
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch {
		case req.URL.Path == "/api/v1/policy" && req.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"policy": "{}", "updatedAt": "2026-09-30T00:00:00Z"})
		case req.URL.Path == "/api/v1/policy" && req.Method == http.MethodPut:
			var body struct {
				Policy string `json:"policy"`
			}
			_ = json.NewDecoder(req.Body).Decode(&body)
			written = body.Policy
			_, _ = w.Write([]byte(`{}`))
		case req.URL.Path == "/api/v1/node":
			_, _ = w.Write([]byte(nodes))
		case strings.HasSuffix(req.URL.Path, "/approve_routes"):
			var body struct {
				Routes []string `json:"routes"`
			}
			_ = json.NewDecoder(req.Body).Decode(&body)
			approved = append(approved, strings.Split(req.URL.Path, "/")[4]+"="+strings.Join(body.Routes, ","))
			_, _ = w.Write([]byte(`{}`))
		default:
			http.NotFound(w, req)
		}
	}))
	t.Cleanup(hs.Close)
	if server == "" {
		server = api.srv.URL
	}
	s := exportScheme(t)
	tn := &tnv1.Tailnet{ObjectMeta: metav1.ObjectMeta{Name: "corp", UID: "hub-uid", Generation: 2},
		Spec: tnv1.TailnetSpec{Server: hs.URL, Policy: tnv1.PolicySpec{BaseConfigMap: "base", Mode: "Apply",
			TagOwners: []string{"group:admins"}, RouteApprovers: []string{"tag:fabric"},
			Spokes: []tnv1.SpokeRef{{Name: "prod-2", KubeconfigSecretRef: tnv1.SpokeKubeconfigRef{Name: "prod-2-kubeconfig"},
				Namespace: "tailnet-system", Approval: approval}}}}}
	objs := []client.Object{tn,
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "base", Namespace: "operator"}, Data: map[string]string{policyKey: hubBase}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: workingSecretName("corp"), Namespace: "operator"}, Data: map[string][]byte{apiKeyData: []byte("key")}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "prod-2-kubeconfig", Namespace: "operator"}, Data: map[string][]byte{"kubeconfig": []byte(api.kubeconfig(server))}},
	}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).WithStatusSubresource(tn, &tnv1.TailnetSite{}).Build()
	ev := record.NewFakeRecorder(16)
	return &spokeHarness{t: t, c: c, written: &written, events: ev, nodes: &nodes, approved: &approved,
		r: &TailnetPolicyReconciler{Client: c, Scheme: s, OperatorNamespace: "operator", Recorder: ev}}
}

func (h *spokeHarness) reconcile() tnv1.Tailnet {
	h.t.Helper()
	*h.written = ""
	if _, err := h.r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "corp"}}); err != nil {
		h.t.Fatal(err)
	}
	var tn tnv1.Tailnet
	if err := h.c.Get(context.Background(), types.NamespacedName{Name: "corp"}, &tn); err != nil {
		h.t.Fatal(err)
	}
	return tn
}

func (h *spokeHarness) spoke(tn tnv1.Tailnet) tnv1.SpokeStatus {
	h.t.Helper()
	if len(tn.Status.Spokes) != 1 {
		h.t.Fatalf("status.spokes = %+v", tn.Status.Spokes)
	}
	return tn.Status.Spokes[0]
}

func (h *spokeHarness) copyData(name string) (string, bool) {
	var cm corev1.ConfigMap
	if err := h.c.Get(context.Background(), types.NamespacedName{Namespace: "operator", Name: name}, &cm); err != nil {
		return "", false
	}
	return cm.Data[policyKey], true
}

func (h *spokeHarness) annotate(name, value string) {
	h.t.Helper()
	var tn tnv1.Tailnet
	if err := h.c.Get(context.Background(), types.NamespacedName{Name: "corp"}, &tn); err != nil {
		h.t.Fatal(err)
	}
	before := tn.DeepCopy()
	if tn.Annotations == nil {
		tn.Annotations = map[string]string{}
	}
	tn.Annotations[approveAnnotationPrefix+name] = value
	if err := h.c.Patch(context.Background(), &tn, client.MergeFrom(before)); err != nil {
		h.t.Fatal(err)
	}
}

func hashOf(t *testing.T, doc string) string {
	t.Helper()
	c, err := policy.Normalize([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return policy.Hash(c)
}

func condReasonOf(conds []metav1.Condition, typ string) string {
	if c := meta.FindStatusCondition(conds, typ); c != nil {
		return c.Reason
	}
	return ""
}

// The rule (Auto): a valid fetched fragment is merged at once, recorded as approved and copied to
// <spoke>-policy-fragment-approved; the Tailnet reports SpokesReady=True/AllMerged.
func TestSpokeAutoMerges(t *testing.T) {
	api := newSpokeAPI(t, prod2V1)
	h := newSpokeHarness(t, api, "Auto", "")
	tn := h.reconcile()
	st := h.spoke(tn)
	if !api.sawToken.Load() {
		t.Fatal("kubeconfig token not used")
	}
	if st.ApprovedHash != hashOf(t, prod2V1) || st.FetchedHash != st.ApprovedHash || st.PendingHash != "" || st.ApprovedAt == nil {
		t.Fatalf("status = %+v", st)
	}
	if !strings.Contains(*h.written, "tag:egress-prod-2-db") {
		t.Fatalf("spoke grant not written: %s", *h.written)
	}
	if d, ok := h.copyData("prod-2-policy-fragment-approved"); !ok || d != prod2V1 {
		t.Fatalf("approved copy = %q %v", d, ok)
	}
	if r := condReasonOf(tn.Status.Conditions, "SpokesReady"); r != "AllMerged" {
		t.Fatalf("SpokesReady = %s", r)
	}
	select {
	case e := <-h.events.Events:
		if !strings.Contains(e, "SpokeFragmentAdopted") {
			t.Fatalf("event = %s", e)
		}
	default:
		t.Fatal("no adoption event")
	}
	// A second identical reconcile changes nothing and emits no spoke event (the fake Headscale
	// always answers "{}", so the policy controller itself reports a drift rewrite).
	tn2 := h.reconcile()
	if !h.spoke(tn2).ApprovedAt.Equal(st.ApprovedAt) {
		t.Fatalf("idempotency: %+v", h.spoke(tn2))
	}
	for len(h.events.Events) > 0 {
		if e := <-h.events.Events; strings.Contains(e, "Spoke") {
			t.Fatalf("unexpected spoke event: %s", e)
		}
	}
}

// The hub publishes the key a spoke proves itself with: what the spoke's fragment ConfigMap holds
// under hubKey, as long as that is a key. A spoke the hub cannot read keeps the key it had.
func TestSpokeHubKey(t *testing.T) {
	api := newSpokeAPI(t, prod2V1)
	h := newSpokeHarness(t, api, "Auto", "")
	if got := h.spoke(h.reconcile()).HubKey; got != "" {
		t.Fatalf("hubKey = %q for a spoke that publishes none", got)
	}
	seed, err := broker.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	key := broker.PublicKey(seed)
	api.hubKey.Store(&key)
	if got := h.spoke(h.reconcile()).HubKey; got != key {
		t.Fatalf("hubKey = %q, want %q", got, key)
	}
	api.code.Store(500)
	if got := h.spoke(h.reconcile()).HubKey; got != key {
		t.Fatalf("hubKey = %q while the spoke is unreachable, want the last one read", got)
	}
	api.code.Store(200)
	junk := "not a key"
	api.hubKey.Store(&junk)
	if got := h.spoke(h.reconcile()).HubKey; got != "" {
		t.Fatalf("hubKey = %q for text that is no key", got)
	}
}

// The rule (Manual): a first fetch is pending and nothing is merged; the approve annotation with
// the pending hash adopts it; a later changed fetch is pending again with its delta, and until it is
// approved the hub merges approved ∩ fetched — removals apply, additions wait. A stale annotation is
// reported, not honoured.
func TestSpokeManualGate(t *testing.T) {
	api := newSpokeAPI(t, prod2V1)
	h := newSpokeHarness(t, api, "Manual", "")
	tn := h.reconcile()
	st := h.spoke(tn)
	v1 := hashOf(t, prod2V1)
	if st.PendingHash != v1 || st.ApprovedHash != "" || st.PendingSince == nil || strings.Contains(*h.written, "prod-2") {
		t.Fatalf("first fetch must be pending and unmerged: %+v written=%s", st, *h.written)
	}
	if _, ok := h.copyData("prod-2-policy-fragment-pending"); !ok {
		t.Fatal("pending copy missing")
	}
	if r := condReasonOf(st.Conditions, "SpokeFragmentApproved"); r != "ApprovalPending" {
		t.Fatalf("SpokeFragmentApproved = %s", r)
	}
	if r := condReasonOf(tn.Status.Conditions, "SpokesReady"); r != "ApprovalPending" {
		t.Fatalf("SpokesReady = %s", r)
	}

	// Wrong hash: nothing happens, condition says stale.
	h.annotate("prod-2", "deadbeef")
	st = h.spoke(h.reconcile())
	if st.ApprovedHash != "" || condReasonOf(st.Conditions, "SpokeFragmentApproved") != "ApprovalStale" {
		t.Fatalf("stale annotation honoured: %+v", st)
	}

	h.annotate("prod-2", v1)
	st = h.spoke(h.reconcile())
	if st.ApprovedHash != v1 || st.PendingHash != "" || !strings.Contains(*h.written, "10.9.0.6/32") {
		t.Fatalf("approval not adopted: %+v written=%s", st, *h.written)
	}
	if _, ok := h.copyData("prod-2-policy-fragment-pending"); ok {
		t.Fatal("pending copy not removed after approval")
	}

	// Spoke changes its fragment: pending with delta, merge is the intersection.
	v2 := prod2V2
	api.body.Store(&v2)
	st = h.spoke(h.reconcile())
	if st.ApprovedHash != v1 || st.PendingHash != hashOf(t, prod2V2) {
		t.Fatalf("changed fetch not pending: %+v", st)
	}
	if d := st.PendingDelta; d == nil || *d != (tnv1.SpokeDelta{GrantsAdded: 1, RoutesRemoved: 1}) {
		t.Fatalf("delta = %+v", d)
	}
	if strings.Contains(*h.written, "10.9.0.6/32") || strings.Contains(*h.written, "tcp:5433") || !strings.Contains(*h.written, "tcp:5432") {
		t.Fatalf("intersection not merged: %s", *h.written)
	}
	if condReasonOf(st.Conditions, "SpokeFragmentApproved") != "ApprovalStale" { // v1 annotation still there
		t.Fatalf("SpokeFragmentApproved = %s", condReasonOf(st.Conditions, "SpokeFragmentApproved"))
	}
}

// The rule: an unreachable spoke, a forbidden read or an invalid fragment keeps the last approved
// fragment merged and never leaks the kubeconfig token or a server body into status or events.
func TestSpokeFailuresKeepApproved(t *testing.T) {
	api := newSpokeAPI(t, prod2V1)
	h := newSpokeHarness(t, api, "Auto", "")
	h.reconcile()
	for _, tc := range []struct {
		name, reachable, valid string
		arrange                func()
	}{
		{"forbidden", "Forbidden", "Unknown", func() { api.code.Store(403) }},
		{"invalid", "Reachable", "FragmentInvalid", func() { api.code.Store(200); b := prod2Bad; api.body.Store(&b) }},
		{"unreachable", "Unreachable", "Unknown", func() { api.srv.Close() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.arrange()
			tn := h.reconcile()
			st := h.spoke(tn)
			if condReasonOf(st.Conditions, "SpokeReachable") != tc.reachable || condReasonOf(st.Conditions, "SpokeFragmentValid") != tc.valid {
				t.Fatalf("conditions = %+v", st.Conditions)
			}
			if st.ApprovedHash != hashOf(t, prod2V1) || !strings.Contains(*h.written, "tag:egress-prod-2-db") {
				t.Fatalf("approved fragment dropped: %+v written=%s", st, *h.written)
			}
			if r := condReasonOf(tn.Status.Conditions, "SpokesReady"); r == "AllMerged" {
				t.Fatal("SpokesReady must report the failure")
			}
			blob, _ := json.Marshal(tn.Status)
			if strings.Contains(string(blob), spokeToken) || strings.Contains(string(blob), "server body") {
				t.Fatalf("status leaks: %s", blob)
			}
			if tc.name == "forbidden" && !strings.Contains(meta.FindStatusCondition(st.Conditions, "SpokeReachable").Message, "HTTP 403") {
				t.Fatalf("status code missing: %+v", st.Conditions)
			}
		})
	}
	for len(h.events.Events) > 0 {
		if e := <-h.events.Events; strings.Contains(e, spokeToken) {
			t.Fatalf("event leaks token: %s", e)
		}
	}
}

// The rule: lastTransitionTime of a spoke condition changes exactly when its status changes, not
// on a changed reason or message.
func TestSpokeConditionsTransitionTime(t *testing.T) {
	api := newSpokeAPI(t, prod2V1)
	h := newSpokeHarness(t, api, "Auto", "")
	h.reconcile()
	old := metav1.NewTime(metav1.Now().Add(-24 * time.Hour).Truncate(time.Second))
	kinds := []string{"SpokeReachable", "SpokeFragmentValid", "SpokeFragmentApproved"}
	age := func() {
		t.Helper()
		var tn tnv1.Tailnet
		if err := h.c.Get(context.Background(), types.NamespacedName{Name: "corp"}, &tn); err != nil {
			t.Fatal(err)
		}
		for i := range tn.Status.Spokes[0].Conditions {
			tn.Status.Spokes[0].Conditions[i].LastTransitionTime = old
		}
		if err := h.c.Status().Update(context.Background(), &tn); err != nil {
			t.Fatal(err)
		}
	}
	cond := func(st tnv1.SpokeStatus, typ string) metav1.Condition {
		t.Helper()
		c := meta.FindStatusCondition(st.Conditions, typ)
		if c == nil {
			t.Fatalf("condition %s missing: %+v", typ, st.Conditions)
		}
		return *c
	}

	age()
	st := h.spoke(h.reconcile())
	for _, typ := range kinds {
		if c := cond(st, typ); !c.LastTransitionTime.Equal(&old) {
			t.Fatalf("unchanged %s got a new transition time: %+v", typ, c)
		}
	}

	api.code.Store(403)
	st = h.spoke(h.reconcile())
	for _, typ := range []string{"SpokeReachable", "SpokeFragmentValid"} {
		if c := cond(st, typ); c.Status != metav1.ConditionFalse || c.LastTransitionTime.Equal(&old) {
			t.Fatalf("status change of %s kept the old transition time: %+v", typ, c)
		}
	}
	if c := cond(st, "SpokeFragmentApproved"); c.Status != metav1.ConditionTrue || !c.LastTransitionTime.Equal(&old) {
		t.Fatalf("unchanged SpokeFragmentApproved got a new transition time: %+v", c)
	}

	age()
	api.code.Store(500)
	st = h.spoke(h.reconcile())
	if c := cond(st, "SpokeReachable"); c.Status != metav1.ConditionFalse || c.Reason != "Unreachable" || !c.LastTransitionTime.Equal(&old) {
		t.Fatalf("reason change kept status but moved the transition time: %+v", c)
	}
}

// The rule: a spoke removed from spec loses its copies and status; a kubeconfig Secret that is
// missing reports KubeconfigMissing without touching the approved copy.
func TestSpokeRemovalAndMissingKubeconfig(t *testing.T) {
	api := newSpokeAPI(t, prod2V1)
	h := newSpokeHarness(t, api, "Auto", "")
	h.reconcile()
	ctx := context.Background()
	var sec corev1.Secret
	if err := h.c.Get(ctx, types.NamespacedName{Name: "prod-2-kubeconfig", Namespace: "operator"}, &sec); err != nil {
		t.Fatal(err)
	}
	sec.Data["kubeconfig"] = []byte(strings.Replace(string(sec.Data["kubeconfig"]), "https://", "http://", 1))
	if err := h.c.Update(ctx, &sec); err != nil {
		t.Fatal(err)
	}
	st := h.spoke(h.reconcile())
	if condReasonOf(st.Conditions, "SpokeReachable") != "KubeconfigInvalid" || st.ApprovedHash == "" {
		t.Fatalf("plain http status = %+v", st)
	}
	if err := h.c.Delete(ctx, &sec); err != nil {
		t.Fatal(err)
	}
	st = h.spoke(h.reconcile())
	if condReasonOf(st.Conditions, "SpokeReachable") != "KubeconfigMissing" || st.ApprovedHash == "" {
		t.Fatalf("status = %+v", st)
	}

	var tn tnv1.Tailnet
	if err := h.c.Get(ctx, types.NamespacedName{Name: "corp"}, &tn); err != nil {
		t.Fatal(err)
	}
	before := tn.DeepCopy()
	tn.Spec.Policy.Spokes = nil
	if err := h.c.Patch(ctx, &tn, client.MergeFrom(before)); err != nil {
		t.Fatal(err)
	}
	tn = h.reconcile()
	if len(tn.Status.Spokes) != 0 || meta.FindStatusCondition(tn.Status.Conditions, "SpokesReady") != nil {
		t.Fatalf("spoke status not cleared: %+v", tn.Status)
	}
	if _, ok := h.copyData("prod-2-policy-fragment-approved"); ok {
		t.Fatal("approved copy not pruned")
	}
	if strings.Contains(*h.written, "prod-2") {
		t.Fatalf("removed spoke still merged: %s", *h.written)
	}
}

// The rule: the structural helpers count and intersect per entry.
// The rule: with routes bound to nodes, a spoke's router list is part of its fragment. Under
// approval Manual it waits for the release; after that a named router gets its routes — unless it
// carries a tag outside the spoke's patterns. The policy carries no autoApprovers of the spoke,
// and a router the spoke drops loses the binding at once.
func TestSpokeRoutersNodeBinding(t *testing.T) {
	api := newSpokeAPI(t, prod2V1)
	routers := `["10","11"]`
	api.routers.Store(&routers)
	h := newSpokeHarness(t, api, "Manual", "")
	var hub tnv1.Tailnet
	if err := h.c.Get(context.Background(), types.NamespacedName{Name: "corp"}, &hub); err != nil {
		t.Fatal(err)
	}
	hub.Spec.Policy.RouteBinding = "Node"
	if err := h.c.Update(context.Background(), &hub); err != nil {
		t.Fatal(err)
	}
	// 10: the spoke's router. 11: named by the spoke, but it carries the hub's tag as well.
	// 12: the same tag as 10, named by nobody.
	*h.nodes = `{"nodes":[
		{"id":"10","givenName":"gw-prod-2","tags":["tag:egress-prod-2-db"],"availableRoutes":["10.9.0.5/32"]},
		{"id":"11","givenName":"mixed","tags":["tag:egress-prod-2-db","tag:fabric"],"availableRoutes":["10.9.0.6/32"]},
		{"id":"12","givenName":"copycat","tags":["tag:fabric"],"availableRoutes":["10.9.0.5/32"]}]}`

	tn := h.reconcile()
	st := h.spoke(tn)
	withRouters := hashOf(t, string(policy.WithRouters([]byte(prod2V1), routers)))
	if st.PendingHash != withRouters || st.PendingDelta == nil || st.PendingDelta.RoutersAdded != 2 {
		t.Fatalf("routers must be part of the pending fragment: %+v", st)
	}
	if len(*h.approved) != 0 {
		t.Fatalf("approved before the release: %v", *h.approved)
	}

	h.annotate("prod-2", withRouters)
	tn = h.reconcile()
	if st = h.spoke(tn); st.ApprovedHash != withRouters {
		t.Fatalf("not adopted: %+v", st)
	}
	if strings.Contains(*h.written, "autoApprovers") || strings.Contains(*h.written, "routers") || !strings.Contains(*h.written, "tag:egress-prod-2-db") {
		t.Fatalf("policy written = %s", *h.written)
	}
	// The fragment's approvers name tag:fabric only; make the spoke's own tag an approver.
	if len(*h.approved) != 0 {
		t.Fatalf("node 10 has no approver tag yet, node 11 and 12 are not bound: %v", *h.approved)
	}
	c := meta.FindStatusCondition(tn.Status.Conditions, "UnexpectedAdvertiser")
	if c == nil || c.Status != metav1.ConditionTrue || c.Reason != "Unbound" || !strings.Contains(c.Message, "mixed (node 11)") || !strings.Contains(c.Message, "copycat (node 12)") {
		t.Fatalf("UnexpectedAdvertiser = %+v", c)
	}

	own := strings.ReplaceAll(prod2V1, `"10.9.0.5/32":["tag:fabric"]`, `"10.9.0.5/32":["tag:egress-prod-2-db"]`)
	api.body.Store(&own)
	ownHash := hashOf(t, string(policy.WithRouters([]byte(own), routers)))
	h.reconcile()
	h.annotate("prod-2", ownHash)
	h.reconcile()
	if len(*h.approved) != 1 || (*h.approved)[0] != "10=10.9.0.5/32" {
		t.Fatalf("approved = %v, want the route on node 10 only", *h.approved)
	}

	// The spoke drops its router: the removal holds before any release.
	*h.approved = nil
	none := `[]`
	api.routers.Store(&none)
	tn = h.reconcile()
	if st = h.spoke(tn); st.PendingDelta == nil || st.PendingDelta.RoutersRemoved != 2 || len(*h.approved) != 0 {
		t.Fatalf("dropped routers: %+v approved=%v", st, *h.approved)
	}
	if c := meta.FindStatusCondition(tn.Status.Conditions, "UnexpectedAdvertiser"); c == nil || !strings.Contains(c.Message, "gw-prod-2 (node 10)") {
		t.Fatalf("a dropped router is no known router: %+v", c)
	}
}

// The rule: binding by tag ignores the router list — the fragment and its hash stay what they
// were, so an upgrade makes no Manual spoke pending.
func TestSpokeRoutersIgnoredByTag(t *testing.T) {
	api := newSpokeAPI(t, prod2V1)
	routers := `["10"]`
	api.routers.Store(&routers)
	h := newSpokeHarness(t, api, "Auto", "")
	tn := h.reconcile()
	if st := h.spoke(tn); st.ApprovedHash != hashOf(t, prod2V1) {
		t.Fatalf("hash changed by the router list: %+v", st)
	}
	if !strings.Contains(*h.written, `"10.9.0.6/32"`) || !strings.Contains(*h.written, "autoApprovers") {
		t.Fatalf("binding by tag must keep the fragment's autoApprovers: %s", *h.written)
	}
	if r := condReasonOf(tn.Status.Conditions, "UnexpectedAdvertiser"); r != "TagBinding" {
		t.Fatalf("UnexpectedAdvertiser = %s", r)
	}
}

// The rule: with routesConfigMap the hub writes, for each router the spoke names, the prefixes of
// its unblocked sites that name the router in advertisedBy.nodes, and an empty list for a router
// without a site. It writes only on a difference, never fails the policy for it, and reports the
// result per spoke without a change of SpokesReady.
func TestSpokeRoutesPublished(t *testing.T) {
	ctx := context.Background()
	api := newSpokeAPI(t, prod2V1)
	routers := `["7","9"]`
	api.routers.Store(&routers)
	h := newSpokeHarness(t, api, "Manual", "") // nothing is approved: the routes do not wait for it
	hub := func(mutate func(*tnv1.Tailnet)) {
		t.Helper()
		var tn tnv1.Tailnet
		if err := h.c.Get(ctx, types.NamespacedName{Name: "corp"}, &tn); err != nil {
			t.Fatal(err)
		}
		mutate(&tn)
		if err := h.c.Update(ctx, &tn); err != nil {
			t.Fatal(err)
		}
	}
	site := func(name string, nodes []string, prefixes ...tnv1.GatewayPrefix) {
		t.Helper()
		s := &tnv1.TailnetSite{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: tnv1.TailnetSiteSpec{
			TailnetRef: tnv1.TailnetRef{Name: "corp"}, Prefixes: prefixes, AdvertisedBy: tnv1.SiteAdvertiser{Nodes: nodes}}}
		if err := h.c.Create(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	published := func(tn tnv1.Tailnet, status metav1.ConditionStatus, reason string) *metav1.Condition {
		t.Helper()
		c := meta.FindStatusCondition(h.spoke(tn).Conditions, "SpokeRoutesPublished")
		if c == nil || c.Status != status || c.Reason != reason || strings.Contains(c.Message, spokeToken) {
			t.Fatalf("SpokeRoutesPublished = %+v, want %s/%s", c, status, reason)
		}
		return c
	}
	site("lan-a", []string{"7"}, "10.20.1.0/24", "10.20.0.5/32")
	site("lan-b", []string{"7", "11"}, "10.30.0.0/24")
	site("other", []string{"11"}, "10.40.0.0/24")
	site("reserved", []string{"7"}, "100.64.9.0/24") // blocked: nothing of it is a route
	hub(func(tn *tnv1.Tailnet) {
		tn.Spec.ReservedNetworks = []tnv1.ReservedNetwork{{Name: "nodes", Prefixes: []tnv1.GatewayPrefix{"100.64.0.0/16"}}}
	})

	// Without the field the hub writes nothing and reports nothing.
	empty := ""
	api.routes.Store(&empty)
	if c := meta.FindStatusCondition(h.spoke(h.reconcile()).Conditions, "SpokeRoutesPublished"); c != nil || api.routeWrites.Load() != 0 {
		t.Fatalf("published without routesConfigMap: %+v, %d writes", c, api.routeWrites.Load())
	}

	hub(func(tn *tnv1.Tailnet) { tn.Spec.Policy.Spokes[0].RoutesConfigMap = "prod-2-hub-routes" })
	tn := h.reconcile()
	published(tn, metav1.ConditionTrue, "Published")
	const want = `{"7":["10.20.0.5/32","10.20.1.0/24","10.30.0.0/24"],"9":[]}`
	if got := *api.routes.Load(); got != want || api.routeWrites.Load() != 1 {
		t.Fatalf("routes = %s after %d writes, want %s", got, api.routeWrites.Load(), want)
	}
	if r := condReasonOf(tn.Status.Conditions, "SpokesReady"); r != "ApprovalPending" {
		t.Fatalf("SpokesReady = %s", r)
	}
	// The same document is not written again.
	published(h.reconcile(), metav1.ConditionTrue, "Published")
	if api.routeWrites.Load() != 1 {
		t.Fatalf("%d writes for an unchanged document", api.routeWrites.Load())
	}

	// The spoke's reader may not write, or the spoke has no such ConfigMap: reported, the policy
	// reconcile goes on.
	api.routesCode.Store(403)
	tn = h.reconcile()
	if c := published(tn, metav1.ConditionFalse, "Forbidden"); !strings.Contains(c.Message, "HTTP 403") {
		t.Fatalf("Forbidden message = %s", c.Message)
	}
	if r := condReasonOf(tn.Status.Conditions, "SpokesReady"); r != "ApprovalPending" || *h.written == "" {
		t.Fatalf("a refused route write changed the policy reconcile: SpokesReady=%s written=%q", r, *h.written)
	}
	api.routesCode.Store(200)
	api.routes.Store(nil)
	published(h.reconcile(), metav1.ConditionFalse, "Missing")

	// A router with more routes than a gateway takes: nothing is written, for no router.
	api.routes.Store(&empty)
	many := make([]tnv1.GatewayPrefix, gateway.MaxHubRoutes+1)
	for i := range many {
		many[i] = tnv1.GatewayPrefix(fmt.Sprintf("10.50.%d.%d/32", i/256, i%256))
	}
	site("many", []string{"9"}, many...)
	if c := published(h.reconcile(), metav1.ConditionFalse, "TooManyRoutes"); !strings.Contains(c.Message, "router 9") || *api.routes.Load() != "" {
		t.Fatalf("TooManyRoutes = %s, routes = %q", c.Message, *api.routes.Load())
	}

	// A spoke whose fragment ConfigMap is not read names no routers.
	api.code.Store(500)
	published(h.reconcile(), metav1.ConditionFalse, "Unreachable")
	if api.routeWrites.Load() != 1 {
		t.Fatalf("%d writes, want the first one only", api.routeWrites.Load())
	}
}

// The rule: an IP target of a TailnetEgress of the Tailnet that lies inside egressTargetsWithin
// of an unblocked site is a host route of that site. The policy approves it for the site's
// advertisers and the hub names it to the site's routers. It is no prefix of the site.
func TestSiteEgressTargets(t *testing.T) {
	ctx := context.Background()
	api := newSpokeAPI(t, prod2V1)
	routers, empty := `["7"]`, ""
	api.routers.Store(&routers)
	api.routes.Store(&empty)
	h := newSpokeHarness(t, api, "Auto", "")
	var tn tnv1.Tailnet
	if err := h.c.Get(ctx, types.NamespacedName{Name: "corp"}, &tn); err != nil {
		t.Fatal(err)
	}
	tn.Spec.Policy.Spokes[0].RoutesConfigMap = "prod-2-hub-routes"
	tn.Spec.ReservedNetworks = []tnv1.ReservedNetwork{{Name: "nodes", Prefixes: []tnv1.GatewayPrefix{"100.64.0.0/16"}},
		{Name: "pods", Prefixes: []tnv1.GatewayPrefix{"10.60.8.0/24"}}} // inside the network the site names
	created := metav1.NewTime(time.Unix(1000, 0)) // every site but alpha; the name decides between them
	lan := &tnv1.TailnetSite{ObjectMeta: metav1.ObjectMeta{Name: "lan", CreationTimestamp: created}, Spec: tnv1.TailnetSiteSpec{TailnetRef: tnv1.TailnetRef{Name: "corp"},
		Prefixes: []tnv1.GatewayPrefix{"10.20.1.0/24"}, EgressTargetsWithin: []tnv1.GatewayPrefix{"10.60.0.0/16"},
		AdvertisedBy: tnv1.SiteAdvertiser{Tags: []string{"tag:gw-site"}, Nodes: []string{"7"}}}}
	blocked := lan.DeepCopy()
	blocked.Name, blocked.Spec.Prefixes, blocked.Spec.EgressTargetsWithin = "reserved", []tnv1.GatewayPrefix{"100.64.9.0/24"}, []tnv1.GatewayPrefix{"10.70.0.0/16"}
	branch := lan.DeepCopy() // routes a part of the network that lan names
	branch.Name, branch.Spec.Prefixes, branch.Spec.EgressTargetsWithin = "branch", []tnv1.GatewayPrefix{"10.60.4.0/24"}, nil
	branch.Spec.AdvertisedBy = tnv1.SiteAdvertiser{Tags: []string{"tag:gw-branch"}, Nodes: []string{"9"}}
	zeta := lan.DeepCopy() // names the same network, comes after lan
	zeta.Name, zeta.Spec.Prefixes = "zeta", []tnv1.GatewayPrefix{"10.30.1.0/24"}
	zeta.Spec.AdvertisedBy = tnv1.SiteAdvertiser{Tags: []string{"tag:gw-zeta"}, Nodes: []string{"9"}}
	alpha := zeta.DeepCopy() // names the same network and sorts first by name, but is younger than lan
	alpha.Name, alpha.Spec.Prefixes, alpha.CreationTimestamp = "alpha", []tnv1.GatewayPrefix{"10.31.1.0/24"}, metav1.NewTime(created.Add(time.Hour))
	alpha.Spec.AdvertisedBy.Tags = []string{"tag:gw-alpha"}
	late := branch.DeepCopy() // blocked by branch: its prefix covers nothing
	late.Name, late.Spec.Prefixes = "late", []tnv1.GatewayPrefix{"10.60.4.0/23"}
	egress := &tnv1.TailnetEgress{ObjectMeta: metav1.ObjectMeta{Name: "db", Namespace: "operator"}, Spec: tnv1.TailnetEgressSpec{
		TailnetRef: tnv1.TailnetRef{Name: "corp"}, Targets: []tnv1.Target{
			{Name: "inside", Address: "10.60.0.5", Port: 5432}, {Name: "outside", Address: "10.61.0.5", Port: 5432},
			{Name: "named", Address: "db.example.com", Port: 5432}, {Name: "blocked", Address: "10.70.0.5", Port: 5432},
			{Name: "reserved", Address: "10.60.8.5", Port: 5432}, {Name: "covered", Address: "10.60.4.5", Port: 5432},
			{Name: "in-blocked", Address: "10.60.5.5", Port: 5432}}}}
	if err := h.c.Update(ctx, &tn); err != nil {
		t.Fatal(err)
	}
	for _, o := range []client.Object{lan, blocked, branch, zeta, alpha, late, egress} {
		if err := h.c.Create(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	approvers := func() map[string][]string {
		t.Helper()
		var doc struct {
			AutoApprovers struct {
				Routes map[string][]string `json:"routes"`
			} `json:"autoApprovers"`
		}
		if err := json.Unmarshal([]byte(*h.written), &doc); err != nil {
			t.Fatalf("policy written = %q: %v", *h.written, err)
		}
		return doc.AutoApprovers.Routes
	}

	// The site's router offers the prefix, the target inside the site and the target outside it.
	*h.nodes = `{"nodes":[{"id":"7","givenName":"gw-site","tags":["tag:gw-site"],"availableRoutes":["10.20.1.0/24","10.60.0.5/32","10.61.0.5/32"]}]}`

	tn = h.reconcile()
	got := approvers()
	if !slices.Contains(got["10.60.0.5/32"], "tag:gw-site") || !slices.Contains(got["10.20.1.0/24"], "tag:gw-site") {
		t.Fatalf("the site's advertiser does not approve the target inside the site: %v", got)
	}
	if slices.Contains(got["10.60.0.5/32"], "tag:gw-zeta") || slices.Contains(got["10.60.0.5/32"], "tag:gw-alpha") {
		t.Fatalf("a later site takes the target too: %v", got["10.60.0.5/32"])
	}
	// The prefix of a blocked site covers nothing: the target in it is a route of lan.
	if c := meta.FindStatusCondition(tn.Status.Conditions, "PolicyRendered"); c == nil || !strings.Contains(c.Message, "site/late") || !slices.Contains(got["10.60.5.5/32"], "tag:gw-site") {
		t.Fatalf("PolicyRendered = %+v, approvers of 10.60.5.5/32 = %v", c, got["10.60.5.5/32"])
	}
	// The target in a reserved network is named on the Tailnet; the one another site routes is not.
	if c := meta.FindStatusCondition(tn.Status.Conditions, "PolicyRendered"); c == nil || !strings.Contains(c.Message, "site/lan/10.60.8.5/32") || strings.Contains(c.Message, "10.60.4.5") {
		t.Fatalf("PolicyRendered = %+v", c)
	}
	if want := []string{"7=10.20.1.0/24,10.60.0.5/32"}; !slices.Equal(*h.approved, want) {
		t.Fatalf("approved = %v, want %v", *h.approved, want)
	}
	// The target is no prefix of the site: the site counts its one prefix.
	var site tnv1.TailnetSite
	if err := h.c.Get(ctx, types.NamespacedName{Name: "lan"}, &site); err != nil {
		t.Fatal(err)
	}
	if c := meta.FindStatusCondition(site.Status.Conditions, "Advertised"); c == nil || c.Message != "all 1 prefixes" || !slices.Equal(site.Status.RoutesAdvertised, []string{"10.20.1.0/24"}) {
		t.Fatalf("site status = %+v", site.Status)
	}
	// The refused target does not block the site.
	if !meta.IsStatusConditionFalse(site.Status.Conditions, "RouteConflict") {
		t.Fatalf("site conditions = %+v", site.Status.Conditions)
	}
	for _, route := range []string{"10.61.0.5/32", "10.70.0.5/32", "10.60.8.5/32", "10.60.4.5/32"} {
		if !slices.Equal(got[route], []string{"tag:fabric"}) {
			t.Fatalf("%s: approvers = %v, want the route approvers of the Tailnet only", route, got[route])
		}
	}
	if doc := *api.routes.Load(); doc != `{"7":["10.20.1.0/24","10.60.0.5/32","10.60.5.5/32"]}` {
		t.Fatalf("routes = %s", doc)
	}

	// The egress goes: so does the route, for the policy and for the router.
	if err := h.c.Delete(ctx, egress); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	if got := approvers(); len(got["10.60.0.5/32"]) != 0 || *api.routes.Load() != `{"7":["10.20.1.0/24"]}` {
		t.Fatalf("after the egress: approvers = %v, routes = %s", got["10.60.0.5/32"], *api.routes.Load())
	}
}

func TestSiteEgressRoutes(t *testing.T) {
	site := &tnv1.TailnetSite{Spec: tnv1.TailnetSiteSpec{TailnetRef: tnv1.TailnetRef{Name: "corp"},
		Prefixes: []tnv1.GatewayPrefix{"10.20.1.0/24", "10.60.0.9/32"}, EgressTargetsWithin: []tnv1.GatewayPrefix{"10.60.0.0/16", "fd00:60::/64"}}}
	egress := func(namespace, tailnet string, addresses ...string) tnv1.TailnetEgress {
		eg := tnv1.TailnetEgress{ObjectMeta: metav1.ObjectMeta{Name: "eg", Namespace: namespace}, Spec: tnv1.TailnetEgressSpec{TailnetRef: tnv1.TailnetRef{Name: tailnet}}}
		for _, a := range addresses {
			eg.Spec.Targets = append(eg.Spec.Targets, tnv1.Target{Name: "t", Address: a, Port: 443})
		}
		return eg
	}
	deleting := egress("operator", "corp", "10.60.0.4")
	deleting.DeletionTimestamp = &metav1.Time{Time: time.Unix(1, 0)}
	reserved := parsePrefixes([]string{"10.60.8.0/24"})
	routed := parsePrefixes([]string{"10.20.1.0/24", "10.60.0.9/32", "10.60.4.0/24"}) // the last one of another site
	got, refused := siteEgressRoutes(site, "operator", []tnv1.TailnetEgress{
		egress("operator", "corp", "10.60.0.5", "10.61.0.5", "db.example.com", "10.60.0.9", "fd00:60::5", "10.60.0.5", "10.60.8.5", "10.60.4.5"),
		egress("operator", "other", "10.60.0.6"), egress("tenant", "corp", "10.60.0.7"), deleting,
		egress("operator", "corp", "10.60.0.8", "10.60.8.5"),
	}, reserved, routed)
	// Not: outside the networks, a name, inside a prefix of this or another site, a duplicate,
	// another Tailnet, another namespace, an egress that is going.
	if want := []string{"10.60.0.5/32", "fd00:60::5/128", "10.60.0.8/32"}; !slices.Equal(got, want) {
		t.Fatalf("routes = %v, want %v", got, want)
	}
	if want := []string{"10.60.8.5/32"}; !slices.Equal(refused, want) {
		t.Fatalf("refused = %v, want %v once", refused, want)
	}
	site.Spec.EgressTargetsWithin = nil
	if got, refused := siteEgressRoutes(site, "operator", []tnv1.TailnetEgress{egress("operator", "corp", "10.60.0.5", "10.60.8.5")}, reserved, routed); len(got)+len(refused) != 0 {
		t.Fatalf("without the field: routes = %v, refused = %v", got, refused)
	}
}

func TestSpokeRoutesDoc(t *testing.T) {
	byRouter := map[string][]string{"7": {"10.20.0.0/24"}}
	for routers, want := range map[string]string{
		`["7","8","7"]`: `{"7":["10.20.0.0/24"],"8":[]}`,
		`[]`:            `{}`,
		``:              `{}`,
		`{"7":true}`:    `{}`,
	} {
		if got, _, _, err := spokeRoutesDoc(routers, byRouter); err != nil || got != want {
			t.Errorf("routers %q: doc = %s, %v, want %s", routers, got, err, want)
		}
	}
}

func TestSpokeDeltaAndIntersection(t *testing.T) {
	d := spokeDelta([]byte(prod2V1), []byte(prod2V2))
	if *d != (tnv1.SpokeDelta{GrantsAdded: 1, RoutesRemoved: 1}) {
		t.Fatalf("delta = %+v", d)
	}
	got := string(intersectFragment([]byte(prod2V1), []byte(prod2V2)))
	if strings.Contains(got, "10.9.0.6/32") || strings.Contains(got, "tcp:5433") || !strings.Contains(got, "tcp:5432") || !strings.Contains(got, "tag:egress-prod-2-db") {
		t.Fatalf("intersection = %s", got)
	}
	if got := string(intersectFragment([]byte(prod2V1), []byte(`{}`))); strings.Contains(got, "grants") || strings.Contains(got, "autoApprovers") || strings.Contains(got, "tag:") {
		t.Fatalf("empty fetch must leave nothing: %s", got)
	}
}
