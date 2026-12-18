package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	authv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	"tsunaro.io/tailnet-operator/internal/broker"
	"tsunaro.io/tailnet-operator/internal/policy"
)

// spokeCluster fakes a spoke's API server for the gateway paths: discovery, the gateway list and
// the gateway Pod. forbid answers 403 as a spoke without policy.fragmentReader.restartGateways
// does, and deleted records the Pod the hub asked to remove.
type spokeCluster struct {
	srv     *httptest.Server
	forbid  atomic.Bool
	deleted atomic.Value // string
}

func newSpokeCluster(t *testing.T) *spokeCluster {
	t.Helper()
	s := &spokeCluster{}
	gateway := func(name, reason string) map[string]any {
		return map[string]any{"apiVersion": "tsunaro.io/v1alpha1", "kind": "TailnetGateway",
			"metadata": map[string]any{"name": name},
			"spec":     map[string]any{"hostname": name, "tailnetRef": map[string]any{"name": "spoke"}},
			"status": map[string]any{"conditions": []map[string]any{
				{"type": "Ready", "status": "True", "reason": "FreshRuntimeReady", "lastTransitionTime": "2026-12-01T00:00:00Z"},
				{"type": "WorkloadCurrent", "status": "False", "reason": reason, "lastTransitionTime": "2026-12-01T00:00:00Z",
					"message": "Routes not yet advertised: 172.16.12.0/24."}}}}
	}
	s.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if s.forbid.Load() && !strings.HasSuffix(r.URL.Path, "/v1alpha1") && r.URL.Path != "/api" && r.URL.Path != "/apis" && r.URL.Path != "/api/v1" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"kind":"Status","apiVersion":"v1","status":"Failure","code":403,"reason":"Forbidden"}`))
			return
		}
		switch {
		case r.URL.Path == "/api":
			_, _ = w.Write([]byte(`{"kind":"APIVersions","versions":["v1"]}`))
		case r.URL.Path == "/apis":
			_, _ = w.Write([]byte(`{"kind":"APIGroupList","apiVersion":"v1","groups":[{"name":"tsunaro.io",` +
				`"versions":[{"groupVersion":"tsunaro.io/v1alpha1","version":"v1alpha1"}],` +
				`"preferredVersion":{"groupVersion":"tsunaro.io/v1alpha1","version":"v1alpha1"}}]}`))
		case r.URL.Path == "/api/v1":
			_, _ = w.Write([]byte(`{"kind":"APIResourceList","apiVersion":"v1","groupVersion":"v1","resources":` +
				`[{"name":"pods","singularName":"pod","namespaced":true,"kind":"Pod","verbs":["get","delete"]}]}`))
		case r.URL.Path == "/apis/tsunaro.io/v1alpha1":
			_, _ = w.Write([]byte(`{"kind":"APIResourceList","apiVersion":"v1","groupVersion":"tsunaro.io/v1alpha1","resources":` +
				`[{"name":"tailnetgateways","singularName":"tailnetgateway","namespaced":false,"kind":"TailnetGateway","verbs":["get","list"]}]}`))
		case r.URL.Path == "/apis/tsunaro.io/v1alpha1/tailnetgateways":
			_ = json.NewEncoder(w).Encode(map[string]any{"apiVersion": "tsunaro.io/v1alpha1", "kind": "TailnetGatewayList",
				"metadata": map[string]any{}, "items": []map[string]any{gateway("spoke-gw", "PodTemplateStale")}})
		case r.URL.Path == "/apis/tsunaro.io/v1alpha1/tailnetgateways/spoke-gw":
			_ = json.NewEncoder(w).Encode(gateway("spoke-gw", "PodTemplateStale"))
		case r.URL.Path == "/api/v1/namespaces/tailnet-system/pods/spoke-gw-0" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"apiVersion": "v1", "kind": "Pod",
				"metadata": map[string]any{"name": "spoke-gw-0", "namespace": "tailnet-system", "uid": "spoke-pod-uid"}})
		case r.URL.Path == "/api/v1/namespaces/tailnet-system/pods/spoke-gw-0" && r.Method == http.MethodDelete:
			// The DeleteOptions arrive as protobuf, so the precondition is matched as raw bytes.
			opts, _ := io.ReadAll(r.Body)
			if !bytes.Contains(opts, []byte("spoke-pod-uid")) {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"kind":"Status","apiVersion":"v1","status":"Failure","code":409,"reason":"Conflict"}`))
				return
			}
			s.deleted.Store("spoke-gw-0")
			_, _ = w.Write([]byte(`{"kind":"Status","apiVersion":"v1","status":"Success"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *spokeCluster) kubeconfig() string {
	return (&spokeAPI{srv: s.srv}).kubeconfig(s.srv.URL)
}

// consoleSpokeFixture serves the console API over a hub with two gateways of its own and one
// Manual spoke whose fragment waits.
func consoleSpokeFixture(t *testing.T, spoke *spokeCluster, actions bool) (http.Handler, client.Client) {
	t.Helper()
	owner := []metav1.OwnerReference{{APIVersion: "tsunaro.io/v1alpha1", Kind: "Tailnet", Name: "corp", UID: "hub-uid"}}
	tn := &tnv1.Tailnet{ObjectMeta: metav1.ObjectMeta{Name: "corp", UID: "hub-uid"},
		Spec: tnv1.TailnetSpec{Server: "https://hs.example", Policy: tnv1.PolicySpec{BaseConfigMap: "base", Mode: "Apply",
			Spokes: []tnv1.SpokeRef{{Name: "prod-2", KubeconfigSecretRef: tnv1.SpokeKubeconfigRef{Name: "prod-2-kubeconfig"},
				Namespace: "tailnet-system", Approval: "Manual"}}}},
		Status: tnv1.TailnetStatus{Spokes: []tnv1.SpokeStatus{{Name: "prod-2", FetchedHash: "newhash", ApprovedHash: "oldhash",
			PendingHash: "newhash", Conditions: []metav1.Condition{{Type: "SpokeReachable", Status: metav1.ConditionTrue,
				Reason: "Reachable", LastTransitionTime: metav1.Now()}}}}}}
	stale := func(name, tailnet, reason string) *tnv1.TailnetGateway {
		return &tnv1.TailnetGateway{ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: tnv1.TailnetGatewaySpec{TailnetRef: tnv1.GatewayLocalReference{Name: tnv1.GatewayName(tailnet)}, Hostname: name},
			Status: tnv1.TailnetGatewayStatus{Conditions: []metav1.Condition{
				{Type: "Ready", Status: metav1.ConditionTrue, Reason: "FreshRuntimeReady", LastTransitionTime: metav1.Now()},
				{Type: "WorkloadCurrent", Status: metav1.ConditionFalse, Reason: reason, LastTransitionTime: metav1.Now(),
					Message: "Routes not yet advertised: 10.9.0.0/24."}}}}
	}
	objs := []client.Object{tn,
		stale("hub-gw", "corp", "PodTemplateStale"),
		stale("other-gw", "elsewhere", "PodTemplateStale"),
		stale("fresh-gw", "corp", "PodCurrent"),
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "operator", Name: "hub-gw-0", UID: "hub-pod-uid"}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "operator", Name: "prod-2-policy-fragment-approved", OwnerReferences: owner},
			Data: map[string]string{policyKey: prod2V1}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "operator", Name: "prod-2-policy-fragment-pending", OwnerReferences: owner},
			Data: map[string]string{policyKey: prod2V2}},
	}
	if spoke != nil {
		objs = append(objs, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "operator", Name: "prod-2-kubeconfig"},
			Data: map[string][]byte{"kubeconfig": []byte(spoke.kubeconfig())}})
	}
	c := fake.NewClientBuilder().WithScheme(exportScheme(t)).WithObjects(objs...).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			tr, ok := obj.(*authv1.TokenReview)
			if !ok {
				return c.Create(ctx, obj, opts...)
			}
			tr.Status = authv1.TokenReviewStatus{Authenticated: true, Audiences: []string{ConsoleAPIAudience},
				User: authv1.UserInfo{Username: consoleSubject}}
			return nil
		},
	}).Build()
	api := &ConsoleAPI{Client: c, OperatorNamespace: "operator", Subject: consoleSubject, Actions: actions}
	return api.Handler(), c
}

func consoleJSON(t *testing.T, h http.Handler, method, path, body string, out any) int {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Authorization", "Bearer console-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if out != nil && rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Fatalf("%s %s: %v\n%s", method, path, err, rec.Body)
		}
	}
	return rec.Code
}

func gatewayNamed(rows []ConsoleGateway, cluster, name string) *ConsoleGateway {
	for i := range rows {
		if rows[i].Cluster == cluster && rows[i].Name == name {
			return &rows[i]
		}
	}
	return nil
}

// The hub reports its own gateways and the spoke's, marks only a stale Pod restartable, and keeps
// a gateway of another Tailnet out.
func TestConsoleAPIGateways(t *testing.T) {
	spoke := newSpokeCluster(t)
	h, _ := consoleSpokeFixture(t, spoke, true)
	var body struct {
		Gateways []ConsoleGateway `json:"gateways"`
	}
	if code := consoleJSON(t, h, http.MethodGet, "/v1/tailnets/corp/gateways", "", &body); code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	if gatewayNamed(body.Gateways, "", "other-gw") != nil {
		t.Error("a gateway of another Tailnet is listed")
	}
	hub := gatewayNamed(body.Gateways, "", "hub-gw")
	if hub == nil || !hub.Restartable || hub.PodUID != "hub-pod-uid" || hub.Workload.Reason != "PodTemplateStale" ||
		!strings.Contains(hub.Workload.Message, "10.9.0.0/24") || hub.Ready.Status != "True" {
		t.Fatalf("hub gateway %+v", hub)
	}
	if fresh := gatewayNamed(body.Gateways, "", "fresh-gw"); fresh == nil || fresh.Restartable || fresh.PodUID != "" {
		t.Fatalf("current gateway %+v", fresh)
	}
	sp := gatewayNamed(body.Gateways, "prod-2", "spoke-gw")
	if sp == nil || !sp.Restartable || sp.PodUID != "spoke-pod-uid" || !strings.Contains(sp.Workload.Message, "172.16.12.0/24") {
		t.Fatalf("spoke gateway %+v", sp)
	}

	// A spoke that did not opt in answers 403; it contributes no row and does not fail the page.
	spoke.forbid.Store(true)
	body.Gateways = nil
	if code := consoleJSON(t, h, http.MethodGet, "/v1/tailnets/corp/gateways", "", &body); code != http.StatusOK {
		t.Fatalf("forbidden spoke: status %d", code)
	}
	if gatewayNamed(body.Gateways, "prod-2", "spoke-gw") != nil || gatewayNamed(body.Gateways, "", "hub-gw") == nil {
		t.Fatalf("forbidden spoke: %+v", body.Gateways)
	}

	// An unreachable spoke behaves the same way, and the hub's own rows still arrive.
	unreachable := newSpokeCluster(t)
	unreachable.srv.Close()
	h2, _ := consoleSpokeFixture(t, unreachable, true)
	body.Gateways = nil
	if code := consoleJSON(t, h2, http.MethodGet, "/v1/tailnets/corp/gateways", "", &body); code != http.StatusOK {
		t.Fatalf("unreachable spoke: status %d", code)
	}
	if len(body.Gateways) != 2 || gatewayNamed(body.Gateways, "", "hub-gw") == nil {
		t.Fatalf("unreachable spoke: %+v", body.Gateways)
	}
}

// Without actions the console API only reads: the write paths do not exist, and no gateway is
// restartable.
func TestConsoleAPIWithoutActions(t *testing.T) {
	h, _ := consoleSpokeFixture(t, nil, false)
	for _, path := range []string{"/v1/tailnets/corp/spokes/prod-2/approve", "/v1/tailnets/corp/gateways/hub-gw/restart", "/v1/tailnets/corp/spokes/prod-2/key"} {
		if code := consoleJSON(t, h, http.MethodPost, path, `{"hash":"newhash"}`, nil); code != http.StatusNotFound {
			t.Errorf("POST %s: %d", path, code)
		}
	}
	if code := consoleJSON(t, h, http.MethodDelete, "/v1/tailnets/corp/spokes/prod-2/key", "", nil); code != http.StatusNotFound && code != http.StatusMethodNotAllowed {
		t.Errorf("DELETE key: %d", code)
	}
	var body struct {
		Gateways []ConsoleGateway `json:"gateways"`
	}
	consoleJSON(t, h, http.MethodGet, "/v1/tailnets/corp/gateways", "", &body)
	for _, g := range body.Gateways {
		if g.Restartable || g.PodUID != "" {
			t.Errorf("gateway %s restartable without actions", g.Name)
		}
	}
}

// The diff names the entries the pending fragment adds and removes, per block.
func TestConsoleAPIFragmentDiff(t *testing.T) {
	h, _ := consoleSpokeFixture(t, nil, true)
	var frag ConsoleFragment
	if code := consoleJSON(t, h, http.MethodGet, "/v1/tailnets/corp/spokes/prod-2/fragment", "", &frag); code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	if frag.Spoke != "prod-2" || frag.Approval != "Manual" || frag.PendingHash != "newhash" || frag.ApprovedHash != "oldhash" {
		t.Fatalf("fragment %+v", frag)
	}
	if len(frag.Diff.GrantsAdded) != 1 || !strings.Contains(frag.Diff.GrantsAdded[0], "tcp:5433") {
		t.Errorf("grants added %v", frag.Diff.GrantsAdded)
	}
	if len(frag.Diff.RoutesRemoved) != 1 || !strings.Contains(frag.Diff.RoutesRemoved[0], "10.9.0.6/32") {
		t.Errorf("routes removed %v", frag.Diff.RoutesRemoved)
	}
	if !(ConsoleFragmentDiff{}).empty() || frag.Diff.empty() || (ConsoleFragmentDiff{RoutersRemoved: []string{"7"}}).empty() {
		t.Error("empty() is wrong")
	}
	// A router is an entry of the fragment like a tag or a grant.
	d := spokeDiff(policy.WithRouters([]byte(prod2V1), `["7","8"]`), policy.WithRouters([]byte(prod2V1), `["8","9"]`))
	if len(d.RoutersAdded) != 1 || d.RoutersAdded[0] != "9" || len(d.RoutersRemoved) != 1 || d.RoutersRemoved[0] != "7" || len(d.GrantsAdded) != 0 {
		t.Errorf("router diff = %+v", d)
	}
	if got := policy.Routers(intersectFragment(policy.WithRouters([]byte(prod2V1), `["7","8"]`), policy.WithRouters([]byte(prod2V1), `["8","9"]`))); len(got) != 1 || got[0] != "8" {
		t.Errorf("intersection keeps the routers both name, got %v", got)
	}
	if code := consoleJSON(t, h, http.MethodGet, "/v1/tailnets/corp/spokes/nobody/fragment", "", nil); code != http.StatusNotFound {
		t.Errorf("unknown spoke: %d", code)
	}
}

// Approval writes the annotation the policy controller waits for, and only for the hash that is
// pending right now.
func TestConsoleAPIApproveSpoke(t *testing.T) {
	h, c := consoleSpokeFixture(t, nil, true)
	for _, tc := range []struct {
		body string
		want int
	}{
		{`{"hash":"stale"}`, http.StatusConflict},
		{`{}`, http.StatusConflict},
		{"not json", http.StatusBadRequest},
	} {
		if code := consoleJSON(t, h, http.MethodPost, "/v1/tailnets/corp/spokes/prod-2/approve", tc.body, nil); code != tc.want {
			t.Errorf("approve %s: %d, want %d", tc.body, code, tc.want)
		}
	}
	var tn tnv1.Tailnet
	if err := c.Get(context.Background(), types.NamespacedName{Name: "corp"}, &tn); err != nil {
		t.Fatal(err)
	}
	if _, ok := tn.Annotations[approveAnnotationPrefix+"prod-2"]; ok {
		t.Fatal("a refused approval wrote the annotation")
	}
	if code := consoleJSON(t, h, http.MethodPost, "/v1/tailnets/corp/spokes/prod-2/approve", `{"hash":"newhash"}`, nil); code != http.StatusNoContent {
		t.Fatalf("approve: %d", code)
	}
	if err := c.Get(context.Background(), types.NamespacedName{Name: "corp"}, &tn); err != nil {
		t.Fatal(err)
	}
	if tn.Annotations[approveAnnotationPrefix+"prod-2"] != "newhash" {
		t.Fatalf("annotations %v", tn.Annotations)
	}
	if code := consoleJSON(t, h, http.MethodPost, "/v1/tailnets/corp/spokes/nobody/approve", `{"hash":"newhash"}`, nil); code != http.StatusNotFound {
		t.Errorf("unknown spoke: %d", code)
	}
}

// publishSpokeKey sets the key that the hub last read from the spoke prod-2.
func publishSpokeKey(t *testing.T, c client.Client, key string) {
	t.Helper()
	var tn tnv1.Tailnet
	if err := c.Get(context.Background(), types.NamespacedName{Name: "corp"}, &tn); err != nil {
		t.Fatal(err)
	}
	tn.Status.Spokes[0].HubKey = key
	if err := c.Update(context.Background(), &tn); err != nil {
		t.Fatal(err)
	}
}

// An approval covers the key the spoke asked with and no other. A first approval approves nothing
// yet; the final one does; a withdrawal ends it.
func TestConsoleAPISpokeKey(t *testing.T) {
	h, c := consoleSpokeFixture(t, nil, true)
	ctx := context.Background()
	publishSpokeKey(t, c, "key-a")
	record := func() broker.KeyState {
		t.Helper()
		var tn tnv1.Tailnet
		if err := c.Get(ctx, types.NamespacedName{Name: "corp"}, &tn); err != nil {
			t.Fatal(err)
		}
		return broker.ParseState(tn.Annotations[broker.Annotation])["prod-2"]
	}
	const path = "/v1/tailnets/corp/spokes/prod-2/key"
	if code := consoleJSON(t, h, http.MethodPost, path, `{"key":"key-a","step":"final"}`, nil); code != http.StatusConflict {
		t.Errorf("approval of a key nobody asked with: %d", code)
	}
	if code := consoleJSON(t, h, http.MethodDelete, path, "", nil); code != http.StatusConflict {
		t.Errorf("withdrawal without an approval: %d", code)
	}
	var tn tnv1.Tailnet
	if err := c.Get(ctx, types.NamespacedName{Name: "corp"}, &tn); err != nil {
		t.Fatal(err)
	}
	if err := changeSpokeKeys(ctx, c, &tn, func(s broker.State) bool { return s.Request("prod-2", "key-a", time.Now()) }); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path, body string
		want       int
	}{
		{path, `{"key":"key-b","step":"final"}`, http.StatusConflict},
		{path, `{"key":"key-a"}`, http.StatusBadRequest},
		{path, `{"key":"key-a","step":"both"}`, http.StatusBadRequest},
		{path, "not json", http.StatusBadRequest},
		{"/v1/tailnets/corp/spokes/nobody/key", `{"key":"key-a","step":"final"}`, http.StatusNotFound},
		{"/v1/tailnets/absent/spokes/prod-2/key", `{"key":"key-a","step":"final"}`, http.StatusNotFound},
	} {
		if code := consoleJSON(t, h, http.MethodPost, tc.path, tc.body, nil); code != tc.want {
			t.Errorf("POST %s %s: %d, want %d", tc.path, tc.body, code, tc.want)
		}
	}
	if got := record(); got.Approved != "" || got.First != "" {
		t.Fatalf("a refused approval changed the record: %+v", got)
	}
	if code := consoleJSON(t, h, http.MethodPost, path, `{"key":"key-a","step":"first"}`, nil); code != http.StatusNoContent {
		t.Fatalf("first approval: %d", code)
	}
	if got := record(); got.Approved != "" || got.First != "key-a" || got.Requested != "key-a" {
		t.Fatalf("after the first approval: %+v", got)
	}
	if code := consoleJSON(t, h, http.MethodPost, path, `{"key":"key-a","step":"final"}`, nil); code != http.StatusNoContent {
		t.Fatalf("final approval: %d", code)
	}
	if got := record(); got.Approved != "key-a" || got.Requested != "" || got.First != "" {
		t.Fatalf("after the final approval: %+v", got)
	}
	if code := consoleJSON(t, h, http.MethodDelete, path, "", nil); code != http.StatusNoContent {
		t.Fatalf("withdrawal: %d", code)
	}
	if got := record(); got.Approved != "" {
		t.Fatalf("after the withdrawal: %+v", got)
	}
}

// A restart deletes exactly the Pod the console saw, and only while the gateway reports it stale.
// The UID precondition is checked against the spoke, whose fake API server enforces it; the
// controller-runtime fake client ignores preconditions.
func TestConsoleAPIRestartGateway(t *testing.T) {
	spoke := newSpokeCluster(t)
	h, c := consoleSpokeFixture(t, spoke, true)
	for _, tc := range []struct {
		what, path, body string
		want             int
	}{
		{"no uid", "/v1/tailnets/corp/gateways/hub-gw/restart", `{}`, http.StatusConflict},
		{"current pod", "/v1/tailnets/corp/gateways/fresh-gw/restart", `{"podUID":"hub-pod-uid"}`, http.StatusConflict},
		{"other tailnet", "/v1/tailnets/corp/gateways/other-gw/restart", `{"podUID":"hub-pod-uid"}`, http.StatusNotFound},
		{"unknown spoke", "/v1/tailnets/corp/gateways/spoke-gw/restart", `{"cluster":"nope","podUID":"x"}`, http.StatusNotFound},
	} {
		if code := consoleJSON(t, h, http.MethodPost, tc.path, tc.body, nil); code != tc.want {
			t.Errorf("%s: %d, want %d", tc.what, code, tc.want)
		}
	}
	var pod corev1.Pod
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: "operator", Name: "hub-gw-0"}, &pod); err != nil {
		t.Fatalf("a refused restart deleted the Pod: %v", err)
	}
	if code := consoleJSON(t, h, http.MethodPost, "/v1/tailnets/corp/gateways/hub-gw/restart", `{"podUID":"hub-pod-uid"}`, nil); code != http.StatusNoContent {
		t.Fatalf("hub restart: %d", code)
	}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: "operator", Name: "hub-gw-0"}, &pod); err == nil {
		t.Fatal("the hub gateway Pod is still there")
	}
	if code := consoleJSON(t, h, http.MethodPost, "/v1/tailnets/corp/gateways/spoke-gw/restart",
		`{"cluster":"prod-2","podUID":"spoke-pod-uid"}`, nil); code != http.StatusNoContent {
		t.Fatalf("spoke restart: %d", code)
	}
	if got, _ := spoke.deleted.Load().(string); got != "spoke-gw-0" {
		t.Fatalf("the spoke Pod was not deleted: %q", got)
	}
	if code := consoleJSON(t, h, http.MethodPost, "/v1/tailnets/corp/gateways/spoke-gw/restart",
		`{"cluster":"prod-2","podUID":"other"}`, nil); code != http.StatusConflict {
		t.Errorf("spoke restart with a wrong UID: %d", code)
	}
}

// The spoke asked with one key and publishes another now: the first key cannot be approved, in
// either step, and the record stays as it was.
func TestConsoleAPISpokeKeyNoLongerPublished(t *testing.T) {
	h, c := consoleSpokeFixture(t, nil, true)
	ctx := context.Background()
	const path = "/v1/tailnets/corp/spokes/prod-2/key"
	record := func() broker.KeyState {
		t.Helper()
		var tn tnv1.Tailnet
		if err := c.Get(ctx, types.NamespacedName{Name: "corp"}, &tn); err != nil {
			t.Fatal(err)
		}
		return broker.ParseState(tn.Annotations[broker.Annotation])["prod-2"]
	}
	publishSpokeKey(t, c, "key-a")
	var tn tnv1.Tailnet
	if err := c.Get(ctx, types.NamespacedName{Name: "corp"}, &tn); err != nil {
		t.Fatal(err)
	}
	if err := changeSpokeKeys(ctx, c, &tn, func(s broker.State) bool { return s.Request("prod-2", "key-a", time.Now()) }); err != nil {
		t.Fatal(err)
	}
	before := record()
	for _, published := range []string{"key-b", ""} {
		publishSpokeKey(t, c, published)
		for _, step := range []string{"first", "final"} {
			if code := consoleJSON(t, h, http.MethodPost, path, `{"key":"key-a","step":"`+step+`"}`, nil); code != http.StatusConflict {
				t.Errorf("spoke publishes %q, %s approval of key-a: %d", published, step, code)
			}
		}
		if got := record(); got.Requested != before.Requested || got.First != "" || got.Approved != "" {
			t.Fatalf("spoke publishes %q: a refused approval changed the record: %+v", published, got)
		}
	}
	// The key the spoke publishes now was not asked with: nothing to approve either.
	publishSpokeKey(t, c, "key-b")
	if code := consoleJSON(t, h, http.MethodPost, path, `{"key":"key-b","step":"final"}`, nil); code != http.StatusConflict {
		t.Errorf("approval of a published key nobody asked with: %d", code)
	}
	publishSpokeKey(t, c, "key-a")
	if code := consoleJSON(t, h, http.MethodPost, path, `{"key":"key-a","step":"final"}`, nil); code != http.StatusNoContent || record().Approved != "key-a" {
		t.Errorf("the spoke publishes key-a again: %d %+v", code, record())
	}
}

// Where the console asks two admins, the operator gives the final approval only after a first
// one for the same key. A withdrawal between the two takes the first one back.
func TestConsoleAPISpokeKeyFinalAfterFirst(t *testing.T) {
	_, c := consoleSpokeFixture(t, nil, true)
	h := (&ConsoleAPI{Client: c, OperatorNamespace: "operator", Subject: consoleSubject, Actions: true, FourEyes: true}).Handler()
	ctx := context.Background()
	const path = "/v1/tailnets/corp/spokes/prod-2/key"
	record := func() broker.KeyState {
		t.Helper()
		var tn tnv1.Tailnet
		if err := c.Get(ctx, types.NamespacedName{Name: "corp"}, &tn); err != nil {
			t.Fatal(err)
		}
		return broker.ParseState(tn.Annotations[broker.Annotation])["prod-2"]
	}
	post := func(what, step string, want int) {
		t.Helper()
		if code := consoleJSON(t, h, http.MethodPost, path, `{"key":"key-a","step":"`+step+`"}`, nil); code != want {
			t.Fatalf("%s: %d, want %d", what, code, want)
		}
	}
	publishSpokeKey(t, c, "key-a")
	var tn tnv1.Tailnet
	if err := c.Get(ctx, types.NamespacedName{Name: "corp"}, &tn); err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC().Truncate(time.Second)
	if err := changeSpokeKeys(ctx, c, &tn, func(s broker.State) bool { return s.Request("prod-2", "key-a", time.Now()) }); err != nil {
		t.Fatal(err)
	}
	post("final approval without a first one", "final", http.StatusConflict)
	if got := record(); got.Approved != "" || got.First != "" || got.Requested != "key-a" {
		t.Fatalf("a refused final approval changed the record: %+v", got)
	}
	post("first approval", "first", http.StatusNoContent)
	if code := consoleJSON(t, h, http.MethodDelete, path, "", nil); code != http.StatusNoContent {
		t.Fatalf("withdrawal of the first approval: %d", code)
	}
	post("final approval after the withdrawal", "final", http.StatusConflict)
	if got := record(); got.Approved != "" || got.First != "" {
		t.Fatalf("after the withdrawal: %+v", got)
	}
	post("first approval again", "first", http.StatusNoContent)
	post("final approval", "final", http.StatusNoContent)
	// The approval counts as the newest answered request, so one signed before it gets no token.
	got := record()
	if got.Last == nil || got.Approved != "key-a" || got.Requested != "" || got.First != "" {
		t.Fatalf("after both approvals: %+v", got)
	}
	if got.Last.Before(start) {
		t.Errorf("the approval records %s, before the test started at %s", got.Last, start)
	}
	var after tnv1.Tailnet
	if err := c.Get(ctx, types.NamespacedName{Name: "corp"}, &after); err != nil {
		t.Fatal(err)
	}
	if broker.ParseState(after.Annotations[broker.Annotation]).Seen("prod-2", start) {
		t.Error("a request signed before the approval would still get a token")
	}
}
