//go:build integration

package validation

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	"tsunaro.io/tailnet-operator/internal/manager"
	"tsunaro.io/tailnet-operator/test/internal/isolation"
)

// With a Service name the broker serves TLS with a certificate the operator issues for that
// Service, and nothing on that port answers plain HTTP. The spoke's side is covered by the unit
// tests; here the whole manager runs against a real API server.
func TestBrokerServesTLS(t *testing.T) {
	must := func(err error, message string) {
		t.Helper()
		if err != nil {
			t.Fatal(message)
		}
	}
	must(isolation.ClearEnvtestOverrides(), "isolate envtest")
	root, err := filepath.Abs(filepath.Join("..", ".."))
	must(err, "resolve repository")
	useExisting := false
	env := &envtest.Environment{
		UseExistingCluster: &useExisting, CRDDirectoryPaths: []string{filepath.Join(root, "deploy", "crds")},
		ErrorIfCRDPathMissing: true, ControlPlaneStartTimeout: 20 * time.Second, ControlPlaneStopTimeout: 10 * time.Second,
	}
	t.Cleanup(func() { must(env.Stop(), "stop isolated API server") })
	cfg, err := env.Start()
	must(err, "start isolated API server")
	admin, err := client.New(cfg, client.Options{})
	must(err, "construct isolated admin client")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)
	const namespace, service = "broker-tls-test", "tailnet-operator-broker"
	must(admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}}), "create test namespace")
	must(admin.Create(ctx, &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: service},
		Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "broker", Port: 8083}}}}), "create broker Service")

	// A port of the loopback interface that nothing else holds; the manager listens on it.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	must(err, "find a free port")
	address := probe.Addr().String()
	must(probe.Close(), "release the port")

	ctrl.SetLogger(zap.New(zap.WriteTo(io.Discard)))
	mgr, err := manager.New(cfg, manager.Options{Namespace: namespace, Image: "example.invalid/not-run:v1.0.0",
		MetricsBindAddress: "0", HealthProbeBindAddress: "0", BrokerBindAddress: address, BrokerService: service,
		SkipNameValidation: true})
	must(err, "construct the manager with a broker that speaks TLS")
	managerCtx, stopManager := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- mgr.Start(managerCtx) }()
	t.Cleanup(func() {
		stopManager()
		select {
		case err := <-done:
			must(err, "stop the manager")
		case <-time.After(20 * time.Second):
			t.Fatal("the manager did not stop")
		}
	})

	// The leader issues within a minute of its start; the ConfigMap comes before the Secret.
	pool := x509.NewCertPool()
	deadline := time.Now().Add(60 * time.Second)
	for {
		var bundle corev1.ConfigMap
		var secret corev1.Secret
		err := admin.Get(ctx, types.NamespacedName{Namespace: namespace, Name: service + "-ca"}, &bundle)
		if err == nil && pool.AppendCertsFromPEM([]byte(bundle.Data["ca.crt"])) {
			if err := admin.Get(ctx, types.NamespacedName{Namespace: namespace, Name: service + "-tls"}, &secret); err == nil &&
				len(secret.Data["tls.crt"]) > 0 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("the operator issued no certificate for the broker")
		}
		time.Sleep(time.Second)
	}

	const path = "/v1/tailnets/x/spokes/y/headscale/api/v1/node"
	https := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: service + "." + namespace + ".svc"}}}
	resp, err := https.Get("https://" + address + path)
	must(err, "call the broker over TLS")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a call without a token answered %d, want %d", resp.StatusCode, http.StatusUnauthorized)
	}

	// The same port in plain HTTP: the TLS layer refuses it, the broker never sees it.
	plain := &http.Client{Timeout: 10 * time.Second}
	switch resp, err := plain.Get("http://" + address + path); {
	case err != nil: // the connection broke before an answer
	default:
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<10))
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "HTTPS server") {
			t.Fatalf("a plain call answered %d: %s", resp.StatusCode, body)
		}
	}
}
