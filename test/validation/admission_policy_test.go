//go:build integration

package validation

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	"tsunaro.io/tailnet-operator/test/internal/isolation"
)

// The rule: with admissionPolicy.enabled, only the console's ServiceAccount and the ServiceAccounts
// in admissionPolicy.serviceAccounts may create or update a TailnetGrant and update the status of a
// TailnetAccessRequest. Deleting stays with RBAC, and the status of a grant is not covered.
//
// The test applies the chart's rendered policy to a real API server (1.31) and acts as each
// identity. Every identity is in system:masters, so RBAC allows everything and only the admission
// policy decides.
func TestGrantWriterAdmissionPolicy(t *testing.T) {
	if err := isolation.ClearEnvtestOverrides(); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Fatal("set KUBEBUILDER_ASSETS to envtest binaries for Kubernetes >= 1.31")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	// No skip: without Helm the policy the chart ships would go untested.
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Fatal("helm is required to render the admission policy")
	}
	var stderr bytes.Buffer
	cmd := exec.Command(helm, "template", "tailnet-operator", filepath.Join(root, "charts", "tailnet-operator"),
		"--namespace", "tailnet-system", "--kube-version", "1.31.0", "--show-only", "templates/admission-policy.yaml",
		"--set", "admissionPolicy.enabled=true",
		"--set", "admissionPolicy.serviceAccounts[0].namespace=gitops",
		"--set", "admissionPolicy.serviceAccounts[0].name=applier",
		"--set", "console.enabled=true", "--set", "console.url=https://console.example",
		"--set", "console.oidc.issuer=https://id.example", "--set", "console.oidc.clientID=console",
		"--set", "console.oidc.clientSecretRef.name=console-oidc", "--set", "console.oidc.adminGroup=admins")
	cmd.Stderr = &stderr
	rendered, err := cmd.Output()
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, stderr.String())
	}

	useExistingCluster := false // never a real cluster
	env := &envtest.Environment{
		UseExistingCluster:    &useExistingCluster,
		CRDDirectoryPaths:     []string{filepath.Join(root, "deploy", "crds")},
		ErrorIfCRDPathMissing: true,
	}
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Errorf("stop envtest: %v", err)
		}
	})
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	as := func(user string) client.Client {
		t.Helper()
		c := rest.CopyConfig(cfg)
		c.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: []string{"system:masters"}}
		cl, err := client.New(c, client.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return cl
	}
	admin, err := client.New(cfg, client.Options{})
	if err != nil {
		t.Fatal(err)
	}
	console := as("system:serviceaccount:tailnet-system:tailnet-operator-console")
	listed := as("system:serviceaccount:gitops:applier")
	person := as("jane@example.com")
	other := as("system:serviceaccount:gitops:other")

	kinds := 0
	for _, doc := range strings.Split(string(rendered), "\n---") {
		obj := &unstructured.Unstructured{}
		if err := yaml.Unmarshal([]byte(doc), &obj.Object); err != nil {
			t.Fatal(err)
		}
		if obj.GetKind() == "" {
			continue
		}
		if err := admin.Create(ctx, obj); err != nil {
			t.Fatalf("create %s: %v", obj.GetKind(), err)
		}
		kinds++
	}
	if kinds != 2 {
		t.Fatalf("rendered %d objects, want the policy and its binding", kinds)
	}

	grant := func(name string) *unstructured.Unstructured {
		return &unstructured.Unstructured{Object: map[string]any{"apiVersion": "tsunaro.io/v1alpha1", "kind": "TailnetGrant",
			"metadata": map[string]any{"name": name},
			"spec": map[string]any{"tailnetRef": map[string]any{"name": "corp"}, "sources": []any{"group:db-maintainers"},
				"target": map[string]any{"tag": "tag:example"}, "ports": []any{int64(5432)}}}}
	}
	const message = "TailnetGrant and request approvals are written by the console or a ServiceAccount listed in admissionPolicy.serviceAccounts"
	denied := func(err error) bool { return err != nil && strings.Contains(err.Error(), message) }

	// The API server takes a moment to start enforcing a new policy.
	deadline := time.Now().Add(time.Minute)
	for {
		err := person.Create(ctx, grant("probe"), client.DryRunAll)
		if denied(err) {
			break
		}
		if err != nil && !apierrors.IsInvalid(err) && !apierrors.IsForbidden(err) {
			t.Fatalf("probe: %v", err)
		}
		if time.Now().After(deadline) {
			t.Fatalf("policy did not refuse an unlisted writer within a minute: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}

	// Create: the console and the listed ServiceAccount may, nobody else.
	byConsole, byListed := grant("by-console"), grant("by-listed")
	if err := console.Create(ctx, byConsole); err != nil {
		t.Fatalf("console refused: %v", err)
	}
	if err := listed.Create(ctx, byListed); err != nil {
		t.Fatalf("listed ServiceAccount refused: %v", err)
	}
	for name, c := range map[string]client.Client{"person": person, "unlisted ServiceAccount": other} {
		if err := c.Create(ctx, grant("by-somebody")); !denied(err) {
			t.Fatalf("%s created a grant: %v", name, err)
		}
	}

	// Update: the same.
	widen := func(c client.Client) error {
		obj := grant("by-console")
		if err := admin.Get(ctx, client.ObjectKeyFromObject(obj), obj); err != nil {
			t.Fatal(err)
		}
		obj.Object["spec"].(map[string]any)["ports"] = []any{int64(5432), int64(22)}
		return c.Update(ctx, obj)
	}
	if err := widen(person); !denied(err) {
		t.Fatalf("person updated a grant: %v", err)
	}
	if err := widen(listed); err != nil {
		t.Fatalf("listed ServiceAccount could not update: %v", err)
	}

	// The status of a grant is not covered: the operator writes it with its own ServiceAccount.
	if err := person.Get(ctx, client.ObjectKeyFromObject(byListed), byListed); err != nil {
		t.Fatal(err)
	}
	byListed.Object["status"] = map[string]any{"observedGeneration": int64(1)}
	if err := person.Status().Update(ctx, byListed); err != nil {
		t.Fatalf("grant status update refused: %v", err)
	}

	// The status of a request is the approval: the console may write it, a person may not.
	request := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "tsunaro.io/v1alpha1", "kind": "TailnetAccessRequest",
		"metadata": map[string]any{"name": "on-call"},
		"spec": map[string]any{"tailnetRef": map[string]any{"name": "corp"}, "requester": "https://id.example.com/59ac9125",
			"requestedAs": "User", "duration": "8h", "action": "Create", "sources": []any{"https://id.example.com/59ac9125@"},
			"target": map[string]any{"tag": "tag:shop"}, "ports": []any{int64(5432)}, "description": "on call"}}}
	if err := person.Create(ctx, request); err != nil {
		t.Fatalf("creating a request is not covered, but was refused: %v", err)
	}
	approve := func(c client.Client) error {
		obj := request.DeepCopy()
		if err := admin.Get(ctx, client.ObjectKeyFromObject(obj), obj); err != nil {
			t.Fatal(err)
		}
		obj.Object["status"] = map[string]any{"phase": "Approved"}
		return c.Status().Update(ctx, obj)
	}
	if err := approve(person); !denied(err) {
		t.Fatalf("person approved a request: %v", err)
	}
	if err := approve(console); err != nil {
		t.Fatalf("console could not approve: %v", err)
	}

	// Delete stays with RBAC, and a deletion that began must be able to finish: the garbage
	// collector removes the finalizer of a foreground deletion with an update.
	held := grant("held")
	held.SetFinalizers([]string{"example.test/hold"})
	if err := console.Create(ctx, held); err != nil {
		t.Fatal(err)
	}
	if err := person.Delete(ctx, held); err != nil {
		t.Fatalf("person could not delete: %v", err)
	}
	if err := person.Get(ctx, client.ObjectKeyFromObject(held), held); err != nil {
		t.Fatal(err)
	}
	held.SetFinalizers(nil)
	if err := person.Update(ctx, held); err != nil {
		t.Fatalf("finalizer of a grant under deletion could not be removed: %v", err)
	}
	if err := person.Delete(ctx, byConsole); err != nil {
		t.Fatalf("person could not delete: %v", err)
	}
	if err := admin.Get(ctx, client.ObjectKeyFromObject(byConsole), byConsole); !apierrors.IsNotFound(err) {
		t.Fatalf("deleted grant still exists: %v", err)
	}
}
