//go:build e2e

package e2e

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	"tsunaro.io/tailnet-operator/internal/broker"
	"tsunaro.io/tailnet-operator/internal/controller"
	"tsunaro.io/tailnet-operator/internal/headscale"
)

// A spoke with spec.hub holds no Headscale API key. It waits until a console admin approved its
// key, then works through the hub: its egress gets a pre-auth key with a tag of the spoke, a tag
// outside the spoke's patterns is refused, it sees and changes nothing of another cluster, and
// after a withdrawal its token is worth nothing.
func TestHubBroker(t *testing.T) {
	ctx := testContext(t)
	hs := startHeadscale(t, ctx, "v0.29.7", "database", false)
	// Headscale tags a node only with a tag the policy declares.
	if err := hs.client().SetPolicy(ctx, `{"tagOwners":{"tag:fabric":[]},"acls":[{"action":"accept","src":["*"],"dst":["192.0.2.1:443"]}]}`); err != nil {
		t.Fatal(err)
	}
	hs.cli(t, ctx, "users", "create", "fixture", "--output", "json")
	foreign := hs.registerRouteNode(t, ctx, "hub-router", "tag:fabric")
	hub := createTailnet(t, ctx, hs)
	// The base declares tag:fabric and a tag of another cluster.
	enablePolicy(t, ctx, hub, `{"groups":{"group:ops":["ops@"]},"tagOwners":{"tag:fabric":["group:ops"],"tag:egress-prod-db":["group:ops"]},"acls":[{"action":"accept","src":["*"],"dst":["192.0.2.1:443"]}]}`, "Apply")
	updateTailnet(t, ctx, hub, func(tn *tnv1.Tailnet) { tn.Spec.Policy.TagOwners = []string{"group:ops"} })
	waitApplied(t, ctx, hub, "192.0.2.1:443", hs)

	spoke := hub + "-edge"
	tn := &tnv1.Tailnet{ObjectMeta: metav1.ObjectMeta{Name: spoke},
		Spec: tnv1.TailnetSpec{Server: "https://headscale.e2e.invalid", APIKeyLifetime: metav1.Duration{Duration: time.Hour},
			Hub:    &tnv1.TailnetHub{URL: hubBroker.URL, Spoke: "edge", Tailnet: hub},
			Policy: tnv1.PolicySpec{Mode: "Export", TagOwners: []string{"group:ops"}, RouteApprovers: []string{"tag:fabric"}}}}
	if err := kube.Create(ctx, tn); err != nil {
		t.Fatal(err)
	}
	remove := func(objs ...client.Object) {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for _, obj := range objs {
			if err := client.IgnoreNotFound(kube.Delete(cleanup, obj)); err != nil {
				t.Errorf("delete %T %s: %v", obj, obj.GetName(), err)
			}
		}
	}
	secret := func(name string) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace}}
	}
	configMap := func(name string) *corev1.ConfigMap {
		return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace}}
	}
	// envtest has no garbage collector.
	t.Cleanup(func() {
		remove(tn, secret(spoke+"-apikey"), secret(spoke+"-hubkey"), configMap(spoke+"-policy-fragment"),
			configMap("edge-policy-fragment-approved"), configMap("edge-policy-fragment-pending"))
	})
	// A spec change that means nothing wakes the spoke's Tailnet controller at once.
	poke := func() {
		updateTailnet(t, ctx, spoke, func(tn *tnv1.Tailnet) { tn.Spec.AuthKeyLifetime.Duration += time.Hour })
	}
	var workingSecret corev1.Secret
	working := func() string {
		workingSecret = corev1.Secret{}
		if err := kube.Get(ctx, types.NamespacedName{Namespace: namespace, Name: spoke + "-apikey"}, &workingSecret); err != nil {
			if apierrors.IsNotFound(err) {
				return ""
			}
			t.Fatal(err)
		}
		return string(workingSecret.Data["apiKey"])
	}

	// The spoke makes its key and publishes the public part next to its fragment. The hub does
	// not list the spoke yet: refused.
	var published string
	eventually(t, ctx, "published hub key", func() bool {
		var cm corev1.ConfigMap
		if err := kube.Get(ctx, types.NamespacedName{Namespace: namespace, Name: spoke + "-policy-fragment"}, &cm); err != nil {
			return false
		}
		published = cm.Data["hubKey"]
		return broker.KeyID(published) != ""
	})
	waitCondition(t, ctx, spoke, "ApiKeyValid", metav1.ConditionFalse, "HubRefused")

	// The hub lists the spoke and reads the key. Nobody approved it: the spoke waits.
	kubeconfig, _ := spokeReaderKubeconfig(t, ctx, spoke, spoke+"-policy-fragment")
	reader := secret(spoke + "-kubeconfig")
	reader.Data = map[string][]byte{"kubeconfig": []byte(kubeconfig)}
	if err := kube.Create(ctx, reader); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { remove(reader) })
	updateTailnet(t, ctx, hub, func(tn *tnv1.Tailnet) {
		tn.Spec.Policy.Spokes = []tnv1.SpokeRef{{Name: "edge", KubeconfigSecretRef: tnv1.SpokeKubeconfigRef{Name: reader.Name},
			ConfigMap: spoke + "-policy-fragment", TokenLifetime: &metav1.Duration{Duration: 10 * time.Minute}}}
	})
	eventually(t, ctx, "hub read the spoke's key", func() bool {
		st := spokeStatus(getTailnet(t, ctx, hub), "edge")
		return st != nil && st.HubKey == published
	})
	poke()
	waitCondition(t, ctx, spoke, "ApiKeyValid", metav1.ConditionFalse, "HubApprovalPending")
	if state := broker.ParseState(getTailnet(t, ctx, hub).Annotations[broker.Annotation]); state["edge"].Requested != published || state["edge"].Approved != "" {
		t.Fatalf("the hub's record = %+v, want the request and no approval", state)
	}
	if working() != "" {
		t.Fatal("a waiting spoke holds a bearer")
	}

	// A console admin approves exactly that key.
	api := (&controller.ConsoleAPI{Client: kube, OperatorNamespace: namespace,
		Subject: "system:serviceaccount:" + namespace + ":console", Actions: true}).Handler()
	console := serviceAccountToken(t, ctx, "console", controller.ConsoleAPIAudience)
	consoleCall := func(method, body string) int {
		req := httptest.NewRequestWithContext(ctx, method, "/v1/tailnets/"+hub+"/spokes/edge/key", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+console)
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := consoleCall(http.MethodPost, `{"key":"another","step":"final"}`); code != http.StatusConflict {
		t.Fatalf("approval of another key: %d", code)
	}
	if code := consoleCall(http.MethodPost, `{"key":"`+published+`","step":"final"}`); code != http.StatusNoContent {
		t.Fatalf("approval: %d", code)
	}
	poke()
	waitCondition(t, ctx, spoke, "ApiKeyValid", metav1.ConditionTrue, "Valid")
	token := working()
	if token == "" || strings.HasPrefix(token, "hskey-") {
		t.Fatal("the working Secret holds no hub token")
	}
	if at, err := time.Parse(time.RFC3339, workingSecret.Annotations["tsunaro.io/expires-at"]); err != nil || time.Until(at) > 10*time.Minute || time.Until(at) < 8*time.Minute {
		t.Fatalf("token expiry %q, want the hub's 10 minutes", workingSecret.Annotations["tsunaro.io/expires-at"])
	}
	if at := getTailnet(t, ctx, spoke).Status.APIKeyExpiresAt; at != nil {
		t.Fatalf("a spoke without an API key reports a key expiry: %v", at)
	}

	// The spoke's egress gets its pre-auth key through the hub.
	egress := func(name, tag string) *tnv1.TailnetEgress {
		eg := &tnv1.TailnetEgress{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
			Spec: tnv1.TailnetEgressSpec{TailnetRef: tnv1.TailnetRef{Name: spoke}, Tag: tag, ConsumerNamespaces: []string{namespace},
				Targets: []tnv1.Target{{Name: name + "-target", Address: "192.0.2.1", Port: 443}}}}
		if err := kube.Create(ctx, eg); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			remove(eg, secret(name+"-authkey"), configMap(name+"-targets"),
				&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: name + "-target", Namespace: namespace}})
		})
		return eg
	}
	keysWith := func(tag string) []headscale.PreAuthKey {
		all, err := hs.client().ListPreAuthKeys(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return slices.DeleteFunc(all, func(k headscale.PreAuthKey) bool { return !slices.Contains(k.ACLTags, tag) })
	}
	own := egress(spoke+"-db", "tag:egress-edge-db")
	// The hub reads the spoke's fragment on its own schedule; a spec change makes it read now.
	// The egress asks for its key once the live policy declares its tag.
	eventually(t, ctx, "exported egress tag", func() bool {
		var cm corev1.ConfigMap
		return kube.Get(ctx, types.NamespacedName{Namespace: namespace, Name: spoke + "-policy-fragment"}, &cm) == nil &&
			strings.Contains(cm.Data["policy"], "tag:egress-edge-db")
	})
	updateTailnet(t, ctx, hub, func(tn *tnv1.Tailnet) { tn.Spec.AuthKeyLifetime.Duration += time.Hour })
	eventually(t, ctx, "merged spoke fragment", func() bool { return strings.Contains(livePolicy(t, ctx, hs), "tag:egress-edge-db") })
	eventually(t, ctx, "pre-auth key through the hub", func() bool {
		var s corev1.Secret
		return kube.Get(ctx, types.NamespacedName{Namespace: namespace, Name: own.Name + "-authkey"}, &s) == nil && len(keysWith("tag:egress-edge-db")) == 1
	})
	// A tag of another cluster, which the live policy declares: the hub refuses the key and the
	// control server never sees the request.
	other := egress(spoke+"-other", "tag:egress-prod-db")
	eventually(t, ctx, "refused pre-auth key", func() bool {
		var eg tnv1.TailnetEgress
		if err := kube.Get(ctx, client.ObjectKeyFromObject(other), &eg); err != nil {
			return false
		}
		for _, c := range eg.Status.Conditions {
			if c.Type == "Ready" && c.Reason == "AuthKey" && strings.Contains(c.Message, "403") {
				return true
			}
		}
		return false
	})
	if got := keysWith("tag:egress-prod-db"); len(got) != 0 {
		t.Fatalf("the control server holds a key for another cluster's tag: %d", len(got))
	}

	// The same limits with the token in hand, as an attacker with the spoke's Secret has them.
	through := headscale.New(broker.BaseURL(hubBroker.URL, hub, "edge"), token)
	status := func(err error) int {
		var answer *headscale.StatusError
		if errors.As(err, &answer) {
			return answer.Code
		}
		return 0
	}
	nodes, err := through.ListNodes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		if n.ID == foreign && (n.Name != "" || n.GivenName != "" || len(n.Tags) != 0 || len(n.IPAddresses) != 0) {
			t.Fatalf("the spoke sees another cluster's node: %+v", n)
		}
	}
	if err := through.DeleteNode(ctx, foreign); status(err) != http.StatusNotFound {
		t.Fatalf("delete of another cluster's node: %v", err)
	}
	if err := through.RenameNode(ctx, foreign, "taken"); status(err) != http.StatusNotFound {
		t.Fatalf("rename of another cluster's node: %v", err)
	}
	if got := routeNode(t, ctx, hs, foreign); got.GivenName == "taken" {
		t.Fatal("the spoke renamed another cluster's node")
	}
	foreignKey, err := hs.client().CreatePreAuthKey(ctx, headscale.CreatePreAuthKeyRequest{Expiration: time.Now().Add(time.Hour), ACLTags: []string{"tag:fabric"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := through.ExpirePreAuthKey(ctx, foreignKey.ID); status(err) != http.StatusNotFound {
		t.Fatalf("expiry of another cluster's key: %v", err)
	}
	if _, err := through.CreatePreAuthKey(ctx, headscale.CreatePreAuthKeyRequest{Expiration: time.Now().Add(time.Hour), ACLTags: []string{"tag:egress-edge-db", "tag:fabric"}}); status(err) != http.StatusForbidden {
		t.Fatalf("key with a foreign tag next to an own one: %v", err)
	}
	mine, err := through.CreatePreAuthKey(ctx, headscale.CreatePreAuthKeyRequest{Expiration: time.Now().Add(time.Hour), ACLTags: []string{"tag:egress-edge-db"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := through.ExpirePreAuthKey(ctx, mine.ID); err != nil {
		t.Fatalf("expiry of an own key: %v", err)
	}
	live, err := through.GetPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(live, "ops@") || strings.Contains(live, "192.0.2.1:443") || !strings.Contains(live, "group:ops") {
		t.Fatalf("the spoke's view of the policy shows the hub's members or rules, or hides the names: %s", live)
	}
	if _, err := through.ListUsers(ctx); status(err) != http.StatusNotFound {
		t.Fatalf("user list through the hub: %v", err)
	}
	if err := through.SetPolicy(ctx, `{}`); status(err) != http.StatusNotFound {
		t.Fatalf("policy write through the hub: %v", err)
	}
	// An own node: the hub renames and deletes it at the control server.
	mineNode := hs.registerRouteNode(t, ctx, "edge-own", "tag:egress-edge-db")
	if err := through.RenameNode(ctx, mineNode, "edge-renamed"); err != nil {
		t.Fatalf("rename of an own node: %v", err)
	}
	if got := routeNode(t, ctx, hs, mineNode); got.GivenName != "edge-renamed" {
		t.Fatalf("own node not renamed at the control server: %q", got.GivenName)
	}
	if err := through.DeleteNode(ctx, mineNode); err != nil {
		t.Fatalf("delete of an own node: %v", err)
	}
	all, err := hs.client().ListNodes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range all {
		if n.ID == mineNode {
			t.Fatal("own node still at the control server after the delete")
		}
	}

	// Withdrawn: the token ends with the next call, and the spoke waits again.
	if code := consoleCall(http.MethodDelete, ""); code != http.StatusNoContent {
		t.Fatalf("withdrawal: %d", code)
	}
	if _, err := through.ListNodes(ctx); !headscale.IsUnauthorized(err) {
		t.Fatalf("a call after the withdrawal: %v", err)
	}
	poke()
	waitCondition(t, ctx, spoke, "ApiKeyValid", metav1.ConditionFalse, "HubApprovalPending")
	if working() != "" {
		t.Fatal("the token outlived the withdrawal")
	}
	if got := keysWith("tag:egress-edge-db"); len(got) == 0 {
		t.Fatal("a withdrawal must not remove the keys the spoke already got")
	}
}
