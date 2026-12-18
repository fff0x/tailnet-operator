package controller

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr/funcr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"tsunaro.io/tailnet-operator/internal/certificates"
)

const certDNSName = "ops-console-api.operator.svc"

// issuedAt makes a pair the way the operator does, but with a chosen lifetime, so a test can hold
// an expired certificate without waiting for one.
func issuedAt(t *testing.T, dnsName string, maxAge time.Duration) (certPEM, keyPEM []byte) {
	t.Helper()
	certPEM, keyPEM, err := issueServingCert(dnsName, maxAge)
	if err != nil {
		t.Fatal(err)
	}
	return certPEM, keyPEM
}

func TestConsoleAPINames(t *testing.T) {
	secret, bundle, dnsName := consoleAPINames("ops-console-api", "operator")
	if secret != "ops-console-api-tls" || bundle != "ops-console-api-ca" || dnsName != certDNSName {
		t.Errorf("names: %q, %q, %q", secret, bundle, dnsName)
	}
}

// One step of the certificate's life, without the cluster: when a pair is issued, when the next
// one is made, when it takes over, and what the bundle carries meanwhile.
func TestPlanCert(t *testing.T) {
	// Truncated, because the annotation carries whole seconds.
	now := time.Now().Truncate(time.Second)
	good, goodKey := issuedAt(t, certDNSName, certLifetime)
	short, shortKey := issuedAt(t, certDNSName, 30*time.Minute)
	other, otherKey := issuedAt(t, "other-console-api.operator.svc", certLifetime)
	goodCA := caOf(validPair(now, certDNSName, good, goodKey))
	issued := 0
	issue := func(dnsName string, maxAge time.Duration) ([]byte, []byte, error) {
		issued++
		return issueServingCert(dnsName, maxAge)
	}
	pairOf := func(data map[string][]byte, promote string, bundle []byte) certState {
		return certState{Data: data, Promote: promote, Bundle: bundle}
	}
	current := map[string][]byte{"tls.crt": good, "tls.key": goodKey}
	for name, tc := range map[string]struct {
		at    time.Time
		have  certState
		event string
	}{
		"nothing yet":   {now, certState{}, "issued"},
		"unreadable":    {now, pairOf(map[string][]byte{"tls.crt": []byte("no PEM"), "tls.key": []byte("no PEM")}, "", nil), "issued"},
		"expired":       {now.Add(time.Hour), pairOf(map[string][]byte{"tls.crt": short, "tls.key": shortKey}, "", nil), "issued"},
		"another name":  {now, pairOf(map[string][]byte{"tls.crt": other, "tls.key": otherKey}, "", nil), "issued"},
		"in good time":  {now, pairOf(current, "", goodCA), ""},
		"close to time": {now.Add(certLifetime - certRenewBefore), pairOf(current, "", goodCA), "next issued"},
	} {
		t.Run(name, func(t *testing.T) {
			before := issued
			got, event, err := planCert(tc.at, certDNSName, tc.have, issue)
			if err != nil {
				t.Fatal(err)
			}
			if event != tc.event {
				t.Fatalf("event %q, want %q", event, tc.event)
			}
			wantIssued := 0
			if tc.event != "" {
				wantIssued = 1
			}
			if issued-before != wantIssued {
				t.Fatalf("%d certificates issued for event %q", issued-before, event)
			}
			if event == "" {
				if !got.equal(tc.have) {
					t.Fatalf("nothing happened but the state changed: %+v", got)
				}
				return
			}
			if validPair(tc.at, certDNSName, got.Data["tls.crt"], got.Data["tls.key"]) == nil {
				t.Fatal("no usable pair in use")
			}
			if event == "issued" && (got.Promote != "" || got.Data["next.crt"] != nil) {
				t.Fatalf("a fresh pair needs no successor: %+v", got)
			}
		})
	}
	// The whole rotation: the next pair is made, both CAs stand in the bundle, and after the
	// hour the successor is the one in use.
	late := now.Add(certLifetime - certRenewBefore)
	rotating, _, err := planCert(late, certDNSName, pairOf(current, "", goodCA), issue)
	if err != nil {
		t.Fatal(err)
	}
	at, err := time.Parse(time.RFC3339, rotating.Promote)
	if err != nil || at.Sub(late) != certOverlap {
		t.Fatalf("promotion time %q: %v", rotating.Promote, err)
	}
	if strings.Count(string(rotating.Bundle), "BEGIN CERTIFICATE") != 2 {
		t.Fatalf("the bundle must carry both CAs:\n%s", rotating.Bundle)
	}
	if !bytesEqual(rotating.Data["tls.crt"], good) {
		t.Fatal("the pair in use changed too early")
	}
	// Before the time nothing happens.
	waiting, event, err := planCert(late.Add(certOverlap-time.Minute), certDNSName, rotating, issue)
	if err != nil || event != "" || !waiting.equal(rotating) {
		t.Fatalf("promoted too early: %q, %v", event, err)
	}
	// After it the successor takes over. The old CA stays for this step, because the replicas
	// serve the old pair until the Secret is written, and is gone one step later.
	promoted, event, err := planCert(late.Add(certOverlap), certDNSName, rotating, issue)
	if err != nil || event != "promoted" {
		t.Fatalf("promotion: %q, %v", event, err)
	}
	if !bytesEqual(promoted.Data["tls.crt"], rotating.Data["next.crt"]) || promoted.Data["next.crt"] != nil || promoted.Promote != "" {
		t.Fatalf("after the promotion: %+v", promoted)
	}
	if strings.Count(string(promoted.Bundle), "BEGIN CERTIFICATE") != 2 {
		t.Fatal("the old CA must stay for the step of the promotion")
	}
	// The certificates carry the real time, so the step after the promotion runs at now, where
	// the successor is fresh and needs no successor of its own.
	settled, event, err := planCert(now, certDNSName, promoted, issue)
	if err != nil || event != "" {
		t.Fatalf("after the promotion: %q, %v", event, err)
	}
	if want := caOf(validPair(now, certDNSName, promoted.Data["tls.crt"], promoted.Data["tls.key"])); !bytesEqual(settled.Bundle, want) {
		t.Fatalf("the bundle must carry the CA in use alone:\n%s", settled.Bundle)
	}
	// Nothing else stands in the bundle: a foreign CA and one that has expired since are gone
	// after one step, and no certificate is issued for that.
	strange, strangeKey := issuedAt(t, certDNSName, certLifetime)
	aging, agingKey := issuedAt(t, certDNSName, 90*time.Minute)
	crowded := append(append(caOf(validPair(now, certDNSName, strange, strangeKey)), caOf(validPair(now, certDNSName, aging, agingKey))...), goodCA...)
	if strings.Count(string(crowded), "BEGIN CERTIFICATE") != 3 {
		t.Fatalf("the crowded bundle needs three CAs:\n%s", crowded)
	}
	before := issued
	cleaned, event, err := planCert(now.Add(time.Hour), certDNSName, pairOf(current, "", crowded), issue)
	if err != nil || event != "" || issued != before || !bytesEqual(cleaned.Bundle, goodCA) {
		t.Fatalf("crowded bundle: %q, %v, %d issued:\n%s", event, err, issued-before, cleaned.Bundle)
	}
	// A successor whose time nobody can read gets a new one instead of taking over at once.
	broken := rotating
	broken.Promote = "not a time"
	repaired, event, err := planCert(late, certDNSName, broken, issue)
	if err != nil || event != "next rescheduled" {
		t.Fatalf("unreadable time: %q, %v", event, err)
	}
	if at, err := time.Parse(time.RFC3339, repaired.Promote); err != nil || at.Sub(late) != certOverlap {
		t.Fatalf("time not renewed: %q, %v", repaired.Promote, err)
	}
	if !bytesEqual(repaired.Data["next.crt"], rotating.Data["next.crt"]) {
		t.Fatal("the successor was replaced instead of keeping its time")
	}
}

func bytesEqual(a, b []byte) bool { return string(a) == string(b) }

// The bundle holds what the Secret serves and will serve, nothing else: a Secret that cannot
// be written leaves no CA behind, however long that lasts.
func TestConsoleAPICertBundleBounded(t *testing.T) {
	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "operator", Name: "ops-console-api", UID: "svc-uid"}}
	refuse := true
	refused := func(obj client.Object) error {
		if _, ok := obj.(*corev1.Secret); ok && refuse {
			return errors.New("refused")
		}
		return nil
	}
	c := fake.NewClientBuilder().WithScheme(exportScheme(t)).WithObjects(svc).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(ctx context.Context, w client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if err := refused(obj); err != nil {
				return err
			}
			return w.Create(ctx, obj, opts...)
		},
		Update: func(ctx context.Context, w client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if err := refused(obj); err != nil {
				return err
			}
			return w.Update(ctx, obj, opts...)
		},
	}).Build()
	ctx := context.Background()
	start := time.Now()
	now := start
	certs := &ConsoleAPICert{Client: c, Namespace: "operator", Service: "ops-console-api", Now: func() time.Time { return now }}
	// step runs one tick and returns the bundle and what the Secret holds, nil without a Secret.
	step := func(t *testing.T) (string, map[string][]byte) {
		t.Helper()
		certs.step(ctx)
		var bundle corev1.ConfigMap
		if err := c.Get(ctx, types.NamespacedName{Namespace: "operator", Name: "ops-console-api-ca"}, &bundle); err != nil {
			t.Fatal(err)
		}
		var secret corev1.Secret
		if err := c.Get(ctx, types.NamespacedName{Namespace: "operator", Name: "ops-console-api-tls"}, &secret); err != nil && !apierrors.IsNotFound(err) {
			t.Fatal(err)
		}
		return bundle.Data["ca.crt"], secret.Data
	}
	caOfPair := func(t *testing.T, data map[string][]byte, name string) string {
		t.Helper()
		ca := caOf(validPair(now, certDNSName, data[name+".crt"], data[name+".key"]))
		if ca == nil {
			t.Fatalf("no valid pair %q in the Secret", name)
		}
		return string(ca)
	}
	count := func(bundle string) int { return strings.Count(bundle, "BEGIN CERTIFICATE") }

	// No Secret, and none can be made: every tick issues a pair, and its CA replaces the last.
	for tick := range 5 {
		if bundle, data := step(t); count(bundle) != 1 || data != nil {
			t.Fatalf("tick %d without a Secret: %d CAs, Secret %v", tick, count(bundle), data != nil)
		}
	}
	refuse = false
	bundle, data := step(t)
	if bundle != caOfPair(t, data, "tls") {
		t.Fatalf("after the first write the bundle must be the CA in use:\n%s", bundle)
	}
	// The successor is due, and the Secret refuses it: the CA in use and the latest attempt.
	now = now.Add(certLifetime - certRenewBefore)
	refuse = true
	inUse := caOfPair(t, data, "tls")
	for tick := range 5 {
		if bundle, data = step(t); count(bundle) != 2 || !strings.HasPrefix(bundle, inUse) || data["next.crt"] != nil {
			t.Fatalf("tick %d of a refused successor: %d CAs, successor written %v", tick, count(bundle), data["next.crt"] != nil)
		}
	}
	refuse = false
	bundle, data = step(t)
	if bundle != inUse+caOfPair(t, data, "next") {
		t.Fatalf("with a successor the bundle must be both CAs, the one in use first:\n%s", bundle)
	}
	// The promotion is due, and the Secret refuses it: the old pair is still served and trusted.
	now = now.Add(certOverlap)
	refuse = true
	rotating, served := bundle, data["tls.crt"]
	for tick := range 3 {
		if bundle, data = step(t); bundle != rotating || !bytesEqual(data["tls.crt"], served) {
			t.Fatalf("tick %d of a refused promotion: %d CAs, pair in use changed %v", tick, count(bundle), !bytesEqual(data["tls.crt"], served))
		}
	}
	refuse = false
	successor := data["next.crt"]
	if bundle, data = step(t); count(bundle) != 2 || !bytesEqual(data["tls.crt"], successor) {
		t.Fatalf("the promotion: %d CAs, successor in use %v", count(bundle), bytesEqual(data["tls.crt"], successor))
	}
	// One tick later only the CA in use is left. The certificates carry the real time, so the
	// clock goes back to where the successor is fresh and needs no successor of its own.
	now = start
	if bundle, data = step(t); bundle != caOfPair(t, data, "tls") || data["next.crt"] != nil {
		t.Fatalf("after the promotion the bundle must be the CA in use:\n%s", bundle)
	}
}

// The run against a fake cluster: one tick creates both objects, a client that trusts the bundle
// is served over TLS in every phase of a rotation, and nothing else is.
func TestConsoleAPICertServes(t *testing.T) {
	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "operator", Name: "ops-console-api", UID: "svc-uid"}}
	c := fake.NewClientBuilder().WithScheme(exportScheme(t)).WithObjects(svc).Build()
	logs := &strings.Builder{}
	ctx := logf.IntoContext(context.Background(), funcr.New(func(prefix, args string) { logs.WriteString(prefix + args + "\n") }, funcr.Options{}))
	now := time.Now()
	certs := &ConsoleAPICert{Client: c, Namespace: "operator", Service: "ops-console-api", Now: func() time.Time { return now }}
	certs.step(ctx)

	var secret corev1.Secret
	if err := c.Get(ctx, types.NamespacedName{Namespace: "operator", Name: "ops-console-api-tls"}, &secret); err != nil {
		t.Fatal(err)
	}
	var bundle corev1.ConfigMap
	if err := c.Get(ctx, types.NamespacedName{Namespace: "operator", Name: "ops-console-api-ca"}, &bundle); err != nil {
		t.Fatal(err)
	}
	for _, obj := range []metav1.Object{&secret, &bundle} {
		owners := obj.GetOwnerReferences()
		if len(owners) != 1 || owners[0].UID != "svc-uid" || obj.GetLabels()["app.kubernetes.io/managed-by"] != fieldOwner {
			t.Errorf("%s belongs to nobody: %+v", obj.GetName(), owners)
		}
	}
	if secret.Type != corev1.SecretTypeTLS || secret.Data["tls.key"] == nil {
		t.Fatalf("secret %+v", secret.Type)
	}

	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("api"))
	})}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = srv.Serve(tls.NewListener(listener, &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: certs.GetCertificate}))
	}()
	t.Cleanup(func() { _ = srv.Close() })
	addr := listener.Addr().String()

	call := func(t *testing.T, pem []byte, serverName string) error {
		t.Helper()
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			t.Fatal("no CA in the bundle")
		}
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: serverName}}}
		defer client.CloseIdleConnections()
		resp, err := client.Get("https://" + addr + "/healthz")
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	trusted := []byte(bundle.Data["ca.crt"])
	if err := call(t, trusted, certDNSName); err != nil {
		t.Fatalf("a client with the bundle was refused: %v", err)
	}
	// Another CA and another name are refused.
	strange, strangeKey := issuedAt(t, certDNSName, certLifetime)
	if err := call(t, caOf(validPair(now, certDNSName, strange, strangeKey)), certDNSName); err == nil {
		t.Error("a client with a foreign bundle was served")
	}
	if err := call(t, trusted, "other-console-api.operator.svc"); err == nil {
		t.Error("a client expecting another name was served")
	}
	// A rotation: the successor is made, taken over, and a client with the bundle is served in
	// both phases. The hour in between is the overlap.
	now = now.Add(certLifetime - certRenewBefore)
	certs.step(ctx)
	if err := c.Get(ctx, types.NamespacedName{Namespace: "operator", Name: "ops-console-api-ca"}, &bundle); err != nil {
		t.Fatal(err)
	}
	if err := call(t, []byte(bundle.Data["ca.crt"]), certDNSName); err != nil {
		t.Fatalf("during the rotation: %v", err)
	}
	now = now.Add(certOverlap)
	certs.step(ctx)
	if err := c.Get(ctx, types.NamespacedName{Namespace: "operator", Name: "ops-console-api-ca"}, &bundle); err != nil {
		t.Fatal(err)
	}
	if err := call(t, []byte(bundle.Data["ca.crt"]), certDNSName); err != nil {
		t.Fatalf("after the rotation: %v", err)
	}
	// Without a pair there is no handshake and no plaintext answer.
	if err := c.Get(ctx, types.NamespacedName{Namespace: "operator", Name: "ops-console-api-tls"}, &secret); err != nil {
		t.Fatal(err)
	}
	secret.Data = map[string][]byte{}
	if err := c.Update(ctx, &secret); err != nil {
		t.Fatal(err)
	}
	if err := call(t, []byte(bundle.Data["ca.crt"]), certDNSName); err == nil {
		t.Error("the handshake succeeded without a certificate")
	}
	if _, err := certs.GetCertificate(&tls.ClientHelloInfo{}); err != certificates.ErrInvalid {
		t.Errorf("GetCertificate without a pair: %v", err)
	}
	plain := &http.Client{Timeout: 5 * time.Second}
	if resp, err := plain.Get("http://" + addr + "/healthz"); err == nil {
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		if strings.Contains(string(body), "api") {
			t.Error("the API answered a plaintext request")
		}
	}
	for _, leak := range []string{"BEGIN", "PRIVATE KEY"} {
		if strings.Contains(logs.String(), leak) {
			t.Errorf("the log contains %q:\n%s", leak, logs)
		}
	}
	if !strings.Contains(logs.String(), "issued") {
		t.Errorf("no log line about the certificate:\n%s", logs)
	}
}
