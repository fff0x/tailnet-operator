//go:build integration

package validation

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	"tsunaro.io/tailnet-operator/internal/manager"
	"tsunaro.io/tailnet-operator/test/internal/isolation"
)

// Without the TailnetGrant CRD the operator does not run half: the cache of the controller never
// syncs, Start fails after the sync timeout and names the missing kind. The timeout here is five
// seconds so the test sees it; in production it is the default of controller-runtime.
func TestOperatorStopsWithoutGrantCRD(t *testing.T) {
	must := func(err error, message string) {
		t.Helper()
		if err != nil {
			t.Fatal(message)
		}
	}
	must(isolation.ClearEnvtestOverrides(), "isolate envtest")
	root, err := filepath.Abs(filepath.Join("..", ".."))
	must(err, "resolve repository")

	// Every CRD of the operator but the grants, so the API server knows every other kind.
	crds := t.TempDir()
	sources, err := filepath.Glob(filepath.Join(root, "deploy", "crds", "*.yaml"))
	must(err, "list the operator's CRDs")
	if len(sources) < 2 {
		t.Fatalf("found %d CRDs, want the operator's set", len(sources))
	}
	for _, source := range sources {
		if filepath.Base(source) == "tsunaro.io_tailnetgrants.yaml" {
			continue
		}
		body, err := os.ReadFile(source)
		must(err, "read "+filepath.Base(source))
		must(os.WriteFile(filepath.Join(crds, filepath.Base(source)), body, 0o600), "copy "+filepath.Base(source))
	}

	useExisting := false
	env := &envtest.Environment{
		UseExistingCluster: &useExisting, CRDDirectoryPaths: []string{crds},
		ErrorIfCRDPathMissing: true, ControlPlaneStartTimeout: 20 * time.Second, ControlPlaneStopTimeout: 10 * time.Second,
	}
	t.Cleanup(func() { must(env.Stop(), "stop isolated API server") })
	cfg, err := env.Start()
	must(err, "start isolated API server")

	ctrl.SetLogger(zap.New(zap.WriteTo(io.Discard)))
	mgr, err := manager.New(cfg, manager.Options{Namespace: "missing-crd-test", Image: "example.invalid/not-run:v1.0.0",
		MetricsBindAddress: "0", HealthProbeBindAddress: "0", CacheSyncTimeout: 5 * time.Second,
		SkipNameValidation: true})
	must(err, "construct the manager without the grant CRD")

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- mgr.Start(ctx) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("the manager started without the grant CRD")
		}
		if took := time.Since(start); took < 5*time.Second {
			t.Errorf("the manager gave up after %v, before the sync timeout", took)
		}
		if !strings.Contains(err.Error(), "TailnetGrant") {
			t.Errorf("the error does not name the missing kind: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the manager neither started nor stopped within 30 s")
	}
}
