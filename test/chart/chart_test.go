//go:build chart

// Package chart tests local Helm rendering only. It never connects to a cluster.
package chart

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/validation"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/yaml"
)

const releaseNamespace = "release-system"

type manifest struct {
	metav1.TypeMeta `json:",inline"`
	Metadata        metav1.ObjectMeta `json:"metadata"`
	data            []byte
}

type manifests []manifest

func chartPath(t *testing.T) string {
	t.Helper()
	path, err := filepath.Abs(filepath.Join("..", "..", "charts", "tailnet-operator"))
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func helmTemplate(t *testing.T, values string, releaseNames ...string) ([]byte, error) {
	t.Helper()
	return helmTemplateWithValidation(t, values, false, releaseNames...)
}

func helmTemplateWithValidation(t *testing.T, values string, skipSchema bool, releaseNames ...string) ([]byte, error) {
	t.Helper()
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Fatal("chart tests require helm on PATH; install Helm before running go test -tags=chart ./test/chart")
	}
	dir := t.TempDir()
	valuesPath := filepath.Join(dir, "values.yaml")
	if err := os.WriteFile(valuesPath, []byte(values), 0600); err != nil {
		t.Fatal(err)
	}
	// No --validate, --dry-run=server or other flags that contact Kubernetes.
	// An empty kubeconfig also prevents accidentally using the developer's context.
	kubeconfig := filepath.Join(dir, "kubeconfig")
	if err := os.WriteFile(kubeconfig, []byte("apiVersion: v1\nkind: Config\nclusters: []\ncontexts: []\nusers: []\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	release := "chart-test"
	if len(releaseNames) > 0 {
		release = releaseNames[0]
	}
	args := []string{"template", release, chartPath(t),
		"--namespace", releaseNamespace, "--kube-version", "1.31.0", "--values", valuesPath}
	if skipSchema {
		args = append(args, "--skip-schema-validation")
	}
	cmd := exec.CommandContext(ctx, helm, args...)
	cmd.Env = append(os.Environ(), "KUBECONFIG="+kubeconfig,
		"HELM_CACHE_HOME="+filepath.Join(dir, "cache"),
		"HELM_CONFIG_HOME="+filepath.Join(dir, "config"),
		"HELM_DATA_HOME="+filepath.Join(dir, "data"))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if ctx.Err() != nil {
		t.Fatalf("helm template timed out: %v\n%s", ctx.Err(), stderr.String())
	}
	if err != nil {
		return out, fmt.Errorf("helm template: %w\n%s", err, stderr.String())
	}
	return out, nil
}

func render(t *testing.T, values string, releaseNames ...string) manifests {
	t.Helper()
	out, err := helmTemplate(t, values, releaseNames...)
	if err != nil {
		t.Fatal(err)
	}
	reader := utilyaml.NewYAMLReader(bufio.NewReader(bytes.NewReader(out)))
	var result manifests
	for {
		doc, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read rendered YAML: %v", err)
		}
		jsonDoc, err := yaml.YAMLToJSONStrict(doc)
		if err != nil {
			t.Fatalf("parse rendered YAML: %v\n%s", err, doc)
		}
		var obj manifest
		if err := json.Unmarshal(jsonDoc, &obj); err != nil {
			t.Fatalf("decode rendered resource metadata: %v\n%s", err, doc)
		}
		if obj.Kind == "" {
			if len(bytes.TrimSpace(doc)) != 0 {
				t.Fatalf("rendered document has no kind:\n%s", doc)
			}
			continue
		}
		if obj.APIVersion == "" || obj.Metadata.Name == "" {
			t.Fatalf("rendered resource lacks apiVersion/name:\n%s", doc)
		}
		if obj.Kind == "Service" {
			if problems := validation.IsDNS1035Label(obj.Metadata.Name); len(problems) > 0 {
				t.Fatalf("Service name is invalid on Kubernetes 1.31: %v", problems)
			}
		}
		obj.data = doc
		result = append(result, obj)
	}
	return result
}

func (m manifests) one(t *testing.T, kind string) manifest {
	t.Helper()
	var matches []manifest
	for _, obj := range m {
		if obj.Kind == kind {
			matches = append(matches, obj)
		}
	}
	if len(matches) != 1 {
		t.Fatalf("want exactly one %s, got %d", kind, len(matches))
	}
	return matches[0]
}

func (m manifests) named(t *testing.T, kind, name string) manifest {
	t.Helper()
	var matches manifests
	for _, obj := range m {
		if obj.Kind == kind && obj.Metadata.Name == name {
			matches = append(matches, obj)
		}
	}
	return matches.one(t, kind)
}

func decode[T any](t *testing.T, obj manifest) T {
	t.Helper()
	var result T
	if err := yaml.Unmarshal(obj.data, &result); err != nil {
		t.Fatalf("decode %s/%s: %v", obj.Kind, obj.Metadata.Name, err)
	}
	return result
}

func operator(t *testing.T, m manifests) (appsv1.Deployment, corev1.Container) {
	t.Helper()
	var operators manifests
	for _, obj := range m {
		if obj.Kind == "Deployment" && obj.Metadata.Labels["app.kubernetes.io/name"] == "tailnet-operator" {
			operators = append(operators, obj)
		}
	}
	dep := decode[appsv1.Deployment](t, operators.one(t, "Deployment"))
	if len(dep.Spec.Template.Spec.Containers) != 1 {
		t.Fatalf("want one operator container, got %d", len(dep.Spec.Template.Spec.Containers))
	}
	return dep, dep.Spec.Template.Spec.Containers[0]
}

func envVar(t *testing.T, c corev1.Container, name string) corev1.EnvVar {
	t.Helper()
	var found []corev1.EnvVar
	for _, env := range c.Env {
		if env.Name == name {
			found = append(found, env)
		}
	}
	if len(found) != 1 {
		t.Fatalf("want exactly one %s variable, got %d", name, len(found))
	}
	return found[0]
}

func equal[T any](t *testing.T, what string, got, want T) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s: got %#v, want %#v", what, got, want)
	}
}

func matches(t *testing.T, selector metav1.LabelSelector, podLabels map[string]string) bool {
	t.Helper()
	s, err := metav1.LabelSelectorAsSelector(&selector)
	if err != nil {
		t.Fatalf("invalid selector: %v", err)
	}
	return s.Matches(labels.Set(podLabels))
}

func TestNativeCICapabilityGate(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", ".radicle", "native.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Shell string `json:"shell"`
	}
	if err := yaml.Unmarshal(data, &spec); err != nil {
		t.Fatal(err)
	}
	gate, _, found := strings.Cut(spec.Shell, "\nbash hack/chart-check.sh")
	if !found {
		t.Fatal("capability gate must precede chart checks and publication")
	}
	for _, tc := range []struct {
		name, marker string
		supported    bool
	}{
		{"neither", "", false},
		{"charts only", "# ci-build-capability: mixed-helm-v1\n", false},
		{"result only", "# ci-build-capability: image-result-v1\n", false},
		{"both", "# ci-build-capability: mixed-helm-v1\n# ci-build-capability: image-result-v1\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			marker := tc.marker
			invoked := filepath.Join(dir, "invoked")
			stub := "#!/bin/sh\n" + marker + "touch '" + invoked + "'\nexit 99\n"
			if err := os.WriteFile(filepath.Join(dir, "ci-build"), []byte(stub), 0700); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("bash", "-c", gate)
			cmd.Env = []string{"PATH=" + dir + ":" + os.Getenv("PATH"), "HOME=" + dir, "TMPDIR=" + dir}
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.supported {
				t.Fatalf("supported=%v, gate error=%v: %s", tc.supported, err, out)
			}
			if _, err := os.Stat(invoked); !os.IsNotExist(err) {
				t.Fatalf("capability detection executed the publisher: %v", err)
			}
		})
	}
}

func TestDefaultRender(t *testing.T) {
	m := render(t, "")
	for _, kind := range []string{"Deployment", "ServiceAccount", "Role", "RoleBinding", "Service"} {
		m.one(t, kind)
	}
	for _, kind := range []string{"ClusterRole", "ClusterRoleBinding"} {
		count := 0
		for _, obj := range m {
			if obj.Kind == kind {
				count++
			}
		}
		equal(t, kind+" count", count, 2)
		for _, suffix := range []string{"-crds", "-workloads"} {
			m.named(t, kind, "tailnet-operator"+suffix)
		}
	}
	for _, obj := range m {
		if obj.Kind == "Namespace" || obj.Kind == "PodDisruptionBudget" || obj.Kind == "NetworkPolicy" || obj.Kind == "CiliumNetworkPolicy" || obj.Kind == "ConfigMap" || obj.Kind == "GrafanaDashboard" || strings.HasPrefix(obj.APIVersion, "monitoring.coreos.com/") {
			t.Errorf("default chart unexpectedly renders %s/%s", obj.Kind, obj.Metadata.Name)
		}
	}
	dep, c := operator(t, m)
	equal(t, "deployment namespace", dep.Namespace, releaseNamespace)
	equal(t, "default election flag", c.Args, []string{"--leader-elect=true"})
	equal(t, "adoption-compatible selector", dep.Spec.Selector, &metav1.LabelSelector{MatchLabels: map[string]string{"app.kubernetes.io/name": "tailnet-operator"}})
	if len(dep.Spec.Template.Spec.TopologySpreadConstraints) != 0 {
		t.Error("topology spread must be opt-in")
	}
	sa := m.one(t, "ServiceAccount")
	equal(t, "pod service account", dep.Spec.Template.Spec.ServiceAccountName, sa.Metadata.Name)
	equal(t, "service account namespace", sa.Metadata.Namespace, releaseNamespace)
	svc := decode[corev1.Service](t, m.one(t, "Service"))
	if !labels.SelectorFromSet(svc.Spec.Selector).Matches(labels.Set(dep.Spec.Template.Labels)) || len(svc.Spec.Selector) == 0 {
		t.Error("metrics Service does not select the operator pod")
	}
	if len(svc.Spec.Ports) != 1 || svc.Spec.Ports[0].Name != "metrics" || svc.Spec.Ports[0].Port != 8080 || svc.Spec.Ports[0].TargetPort.String() != "metrics" {
		t.Errorf("unexpected metrics Service ports: %#v", svc.Spec.Ports)
	}
	ns := envVar(t, c, "POD_NAMESPACE")
	if ns.ValueFrom == nil || ns.ValueFrom.FieldRef == nil || ns.ValueFrom.FieldRef.FieldPath != "metadata.namespace" {
		t.Errorf("POD_NAMESPACE must use the downward API: %#v", ns)
	}
	equal(t, "scratch CA bundle", envVar(t, c, "SSL_CERT_FILE").Value, "/ca-certificates.crt")
	equal(t, "default inherited agent image", envVar(t, c, "OPERATOR_IMAGE").Value, c.Image)
	equal(t, "default agent pull secrets", envVar(t, c, "AGENT_IMAGE_PULL_SECRETS").Value, "[]")
	equal(t, "default agent resources", envVar(t, c, "AGENT_RESOURCES").Value, `{"limits":{"memory":"128Mi"},"requests":{"cpu":"10m","memory":"32Mi"}}`)
	equal(t, "default scrape peers", envVar(t, c, "AGENT_SCRAPE_PEERS").Value, "[]")
	// Go's soft memory limit tracks the container limit through the Downward API.
	equal(t, "GOMEMLIMIT source", envVar(t, c, "GOMEMLIMIT").ValueFrom, &corev1.EnvVarSource{ResourceFieldRef: &corev1.ResourceFieldSelector{ContainerName: "operator", Resource: "limits.memory"}})
	equal(t, "default operator memory limit", c.Resources.Limits.Memory().String(), "192Mi")
	_, c = operator(t, render(t, "monitoring: {podMonitor: {scrapeFrom: [{podSelector: {matchLabels: {app: prometheus}}}]}}"))
	equal(t, "scrape peers", envVar(t, c, "AGENT_SCRAPE_PEERS").Value, `[{"podSelector":{"matchLabels":{"app":"prometheus"}}}]`)
}

// Pin the reviewed permission set, not merely a list of expected grants. This
// rejects both widening and accidental narrowing, even if rules are regrouped.
func TestRBACPrivilegesExact(t *testing.T) {
	read := "get list watch"
	status := "get update patch"
	write := "get list watch create update patch delete"
	type grant struct{ group, resources, verbs string }
	workloads := []grant{
		{"", "secrets configmaps", write},
		{"", "pods", read},
		{"apps", "deployments", write},
		{"networking.k8s.io", "networkpolicies", write},
		{"", "events", "create patch"},
	}
	for _, election := range []bool{true, false} {
		t.Run(fmt.Sprintf("election=%t", election), func(t *testing.T) {
			m := render(t, fmt.Sprintf("leaderElection: {enabled: %t}", election))
			local := append([]grant{}, workloads...)
			local = append(local, grant{"", "services", write},
				// Fresh gateway children: create-only plus UID-preconditioned delete for
				// deletionPolicy=Delete teardown; StatefulSets also update (spec.template follows
				// the spec). Never list/watch/escalate/bind.
				grant{"", "serviceaccounts", "get create delete"},
				grant{"apps", "statefulsets", "get create update delete"},
				grant{"policy", "poddisruptionbudgets", "get create delete"},
				grant{"rbac.authorization.k8s.io", "roles rolebindings", "get create delete"},
				// patch only carries the authkey finalizer that expires the pre-auth key on delete.
				grant{"tsunaro.io", "tailnetegresses", read + " patch"},
				grant{"tsunaro.io", "tailnetegresses/status", status},
				grant{"tsunaro.io", "tailnetegresses/finalizers", "update"})
			if election {
				local = append(local, grant{"coordination.k8s.io", "leases", "get list watch create update patch"})
			}
			expected := map[string][]grant{
				"ClusterRole/tailnet-operator-crds": {
					{"tsunaro.io", "tailnets tailnetsites tailnetgrants", read},
					// patch only carries a finalizer (gateway teardown, ingress authkey expiry);
					// spec is CEL-guarded.
					{"tsunaro.io", "tailnetgateways tailnetingresses", read + " patch"},
					{"tsunaro.io", "tailnets/status tailnetingresses/status tailnetgateways/status tailnetsites/status tailnetgrants/status", status},
					{"tsunaro.io", "tailnets/finalizers tailnetingresses/finalizers", "update"},
				},
				"ClusterRole/tailnet-operator-workloads": append(append([]grant{}, workloads...),
					// Per-ingress ServiceAccount and Role/RoleBinding on its state Secret; the
					// operator holds the granted Secret verbs itself, so no escalate/bind.
					grant{"", "serviceaccounts", "get create patch"},
					grant{"rbac.authorization.k8s.io", "roles rolebindings", "get create patch"},
					grant{"cert-manager.io", "certificates", "get create patch delete"}),
				"Role/tailnet-operator": local,
			}
			roles, bindings := map[string]bool{}, map[string]bool{}
			for _, obj := range m {
				switch obj.Kind {
				case "Role", "ClusterRole":
					role := decode[rbacv1.ClusterRole](t, obj)
					key := obj.Kind + "/" + role.Name
					grants, ok := expected[key]
					if !ok || roles[key] {
						t.Fatalf("unexpected or duplicate role %s", key)
					}
					roles[key] = true
					wantNamespace := ""
					if obj.Kind == "Role" {
						wantNamespace = releaseNamespace
					}
					equal(t, key+" namespace", role.Namespace, wantNamespace)
					if role.AggregationRule != nil {
						t.Error("default roles must not aggregate external privileges")
					}
					want, got := map[string]bool{}, map[string]bool{}
					for _, g := range grants {
						for _, resource := range strings.Fields(g.resources) {
							for _, verb := range strings.Fields(g.verbs) {
								want[g.group+"/"+resource+"/"+verb] = true
							}
						}
					}
					for _, rule := range role.Rules {
						if len(rule.ResourceNames) != 0 || len(rule.NonResourceURLs) != 0 {
							t.Error("default permissions must remain unrestricted by name and have no non-resource URLs")
						}
						for _, field := range [][]string{rule.APIGroups, rule.Resources, rule.Verbs, rule.ResourceNames, rule.NonResourceURLs} {
							for _, value := range field {
								if strings.Contains(value, "*") {
									t.Errorf("wildcard permission in %s: %q", key, value)
								}
							}
						}
						for _, group := range rule.APIGroups {
							for _, resource := range rule.Resources {
								for _, verb := range rule.Verbs {
									got[group+"/"+resource+"/"+verb] = true
								}
							}
						}
					}
					equal(t, key+" exact privileges", got, want)
				case "RoleBinding", "ClusterRoleBinding":
					binding := decode[rbacv1.RoleBinding](t, obj)
					roleKind := strings.TrimSuffix(obj.Kind, "Binding")
					key := roleKind + "/" + binding.Name
					if _, ok := expected[key]; !ok || bindings[key] {
						t.Fatalf("unexpected or duplicate binding %s", key)
					}
					bindings[key] = true
					wantNamespace := ""
					if obj.Kind == "RoleBinding" {
						wantNamespace = releaseNamespace
					}
					equal(t, key+" binding namespace", binding.Namespace, wantNamespace)
					equal(t, key+" roleRef", binding.RoleRef, rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: roleKind, Name: binding.Name})
					equal(t, key+" subjects", binding.Subjects, []rbacv1.Subject{{Kind: "ServiceAccount", Name: "tailnet-operator", Namespace: releaseNamespace}})
				}
			}
			equal(t, "role count", len(roles), len(expected))
			equal(t, "binding count", len(bindings), len(expected))
		})
	}
}

func TestNamespaceAndFullnameOverrides(t *testing.T) {
	m := render(t, `namespace: operator-system
fullnameOverride: custom-operator
monitoring:
  serviceMonitor: {enabled: true}
  rules:
    enabled: true
    groups: [{name: custom, rules: [{record: operator:up, expr: "up"}]}]
  dashboard:
    enabled: true
    kind: ConfigMap
    json: '{"title":"Operator","panels":[]}'
networkPolicy:
  enabled: true
  kubeAPICIDRs: [10.96.0.1/32]
  headscaleCIDRs: [192.0.2.1/32]
`)
	for _, obj := range m {
		if obj.Kind == "Namespace" {
			t.Error("chart must not create a Namespace")
		}
		if obj.Kind != "ClusterRole" && obj.Kind != "ClusterRoleBinding" && obj.Kind != "CustomResourceDefinition" {
			equal(t, obj.Kind+" namespace", obj.Metadata.Namespace, "operator-system")
		}
		if obj.Kind != "CustomResourceDefinition" && obj.Metadata.Name != "custom-operator" && !strings.HasPrefix(obj.Metadata.Name, "custom-operator-") {
			t.Errorf("fullnameOverride not propagated to %s/%s", obj.Kind, obj.Metadata.Name)
		}
	}
	dep, _ := operator(t, m)
	equal(t, "deployment name", dep.Name, "custom-operator")
	equal(t, "service account name", m.one(t, "ServiceAccount").Metadata.Name, "custom-operator")
	equal(t, "pod service account", dep.Spec.Template.Spec.ServiceAccountName, "custom-operator")
	for _, obj := range m {
		if obj.Kind != "RoleBinding" && obj.Kind != "ClusterRoleBinding" {
			continue
		}
		binding := decode[rbacv1.RoleBinding](t, obj)
		equal(t, obj.Kind+" subjects", binding.Subjects, []rbacv1.Subject{{Kind: "ServiceAccount", Name: "custom-operator", Namespace: "operator-system"}})
		equal(t, obj.Kind+" role name", binding.RoleRef.Name, obj.Metadata.Name)
		roleKind := strings.TrimSuffix(obj.Kind, "Binding")
		equal(t, obj.Kind+" role kind", binding.RoleRef.Kind, roleKind)
		equal(t, obj.Kind+" role reference", m.named(t, roleKind, binding.RoleRef.Name).Metadata.Name, binding.RoleRef.Name)
	}
	svc := decode[corev1.Service](t, m.one(t, "Service"))
	if !labels.SelectorFromSet(svc.Spec.Selector).Matches(labels.Set(dep.Spec.Template.Labels)) {
		t.Error("overridden Service selector does not match operator pod")
	}
}

func TestScalarLookingNames(t *testing.T) {
	m := render(t, "fullnameOverride: 'true'\nnamespace: '123'\nmonitoring: {serviceMonitor: {enabled: true}}", "false")
	dep, _ := operator(t, m)
	equal(t, "boolean deployment name", dep.Name, "true")
	equal(t, "numeric namespace", dep.Namespace, "123")
	equal(t, "boolean release label", dep.Labels["app.kubernetes.io/instance"], "false")
	equal(t, "boolean service account", dep.Spec.Template.Spec.ServiceAccountName, "true")
	for _, tc := range []struct{ kind, name string }{
		{"RoleBinding", "true"}, {"ClusterRoleBinding", "true-crds"}, {"ClusterRoleBinding", "true-workloads"},
	} {
		binding := decode[rbacv1.RoleBinding](t, m.named(t, tc.kind, tc.name))
		equal(t, tc.kind+" roleRef", binding.RoleRef.Name, tc.name)
		equal(t, tc.kind+" subjects", binding.Subjects, []rbacv1.Subject{{Kind: "ServiceAccount", Name: "true", Namespace: "123"}})
	}
}

func TestImageResolution(t *testing.T) {
	chartData, err := os.ReadFile(filepath.Join(chartPath(t), "Chart.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var metadata struct {
		AppVersion string `json:"appVersion"`
	}
	if err := yaml.Unmarshal(chartData, &metadata); err != nil || metadata.AppVersion == "" {
		t.Fatalf("read chart appVersion: %v", err)
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	agentDigest := "sha256:" + strings.Repeat("b", 64)
	for _, tc := range []struct{ name, image, agent, wantOperator, wantAgent string }{
		{"tag inheritance", "{repository: example.com/operator, tag: custom}", "{}", "example.com/operator:custom", "example.com/operator:custom"},
		{"digest precedence and exact inheritance", "{repository: example.com/operator, tag: ignored, digest: " + digest + "}", "{repository: '', tag: '', digest: ''}", "example.com/operator@" + digest, "example.com/operator@" + digest},
		{"appVersion fallback", "{repository: example.com/operator}", "{}", "example.com/operator:" + metadata.AppVersion, "example.com/operator:" + metadata.AppVersion},
		{"repository only uses appVersion", "{repository: example.com/operator, tag: custom, digest: " + digest + "}", "{repository: example.com/agent}", "example.com/operator@" + digest, "example.com/agent:" + metadata.AppVersion},
		{"tag only inherits repository not digest", "{repository: example.com/operator, digest: " + digest + "}", "{tag: agent-tag}", "example.com/operator@" + digest, "example.com/operator:agent-tag"},
		{"digest only inherits repository", "{repository: example.com/operator, tag: custom}", "{digest: " + agentDigest + "}", "example.com/operator:custom", "example.com/operator@" + agentDigest},
		{"independent repository and tag", "{repository: example.com/operator, tag: custom}", "{repository: example.com/agent, tag: agent-tag}", "example.com/operator:custom", "example.com/agent:agent-tag"},
		{"agent digest wins over tag", "{repository: example.com/operator, digest: " + digest + "}", "{repository: example.com/agent, tag: ignored, digest: " + agentDigest + "}", "example.com/operator@" + digest, "example.com/agent@" + agentDigest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, c := operator(t, render(t, "image: "+tc.image+"\nagentImage: "+tc.agent+"\n"))
			equal(t, "operator image", c.Image, tc.wantOperator)
			equal(t, "agent image", envVar(t, c, "OPERATOR_IMAGE").Value, tc.wantAgent)
		})
	}
}

func TestPullSecretsAndExtraEnv(t *testing.T) {
	dep, c := operator(t, render(t, `imagePullSecrets: [{name: operator-registry}, {name: mirror.example}]
agent:
  imagePullSecrets: [tenant-registry, tenant-mirror]
env:
  extra:
    - {name: EXTRA_SETTING, value: custom}
    - name: EXTRA_SECRET
      valueFrom:
        secretKeyRef: {name: extra-config, key: value}
`))
	equal(t, "operator pull secrets", dep.Spec.Template.Spec.ImagePullSecrets, []corev1.LocalObjectReference{{Name: "operator-registry"}, {Name: "mirror.example"}})
	v := envVar(t, c, "AGENT_IMAGE_PULL_SECRETS")
	var names []string
	if err := json.Unmarshal([]byte(v.Value), &names); err != nil {
		t.Fatalf("AGENT_IMAGE_PULL_SECRETS must be a JSON string array: %v", err)
	}
	equal(t, "agent pull secrets", names, []string{"tenant-registry", "tenant-mirror"})
	equal(t, "extra env", envVar(t, c, "EXTRA_SETTING").Value, "custom")
	equal(t, "extra env valueFrom", envVar(t, c, "EXTRA_SECRET").ValueFrom, &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "extra-config"}, Key: "value"}})
}

// TestHeadscaleCATrust: headscale.caConfigMapRef mounts a PEM bundle and points SSL_CERT_DIR at it,
// which Go merges with the SSL_CERT_FILE roots. Unset, the Deployment carries no volume at all.
func TestHeadscaleCATrust(t *testing.T) {
	dep, c := operator(t, render(t, ""))
	equal(t, "default volumes", len(dep.Spec.Template.Spec.Volumes), 0)
	equal(t, "default mounts", len(c.VolumeMounts), 0)
	for _, env := range c.Env {
		if env.Name == "SSL_CERT_DIR" {
			t.Errorf("SSL_CERT_DIR rendered without a CA ConfigMap")
		}
	}

	dep, c = operator(t, render(t, "headscale: {caConfigMapRef: {name: site-ca, key: bundle.pem}}\n"))
	equal(t, "public roots stay", envVar(t, c, "SSL_CERT_FILE").Value, "/ca-certificates.crt")
	equal(t, "cert dir", envVar(t, c, "SSL_CERT_DIR").Value, "/etc/tailnet-operator/ca")
	equal(t, "mounts", c.VolumeMounts, []corev1.VolumeMount{{Name: "headscale-ca", MountPath: "/etc/tailnet-operator/ca", ReadOnly: true}})
	equal(t, "volumes", dep.Spec.Template.Spec.Volumes, []corev1.Volume{{Name: "headscale-ca", VolumeSource: corev1.VolumeSource{
		ConfigMap: &corev1.ConfigMapVolumeSource{
			LocalObjectReference: corev1.LocalObjectReference{Name: "site-ca"},
			Items:                []corev1.KeyToPath{{Key: "bundle.pem", Path: "ca.crt"}},
		},
	}}})
}

func TestAgentResourceValues(t *testing.T) {
	for _, tc := range []struct{ name, values, want string }{
		{"override", "agent: {resources: {requests: {cpu: 25m, memory: 64Mi}, limits: {memory: 256Mi}}}", `{"limits":{"memory":"256Mi"},"requests":{"cpu":"25m","memory":"64Mi"}}`},
		{"null disables", "agent: {resources: null}", `{}`},
		{"empty object retains Helm defaults", "agent: {resources: {}}", `{"limits":{"memory":"128Mi"},"requests":{"cpu":"10m","memory":"32Mi"}}`},
		{"empty maps retain Helm defaults", "agent: {resources: {requests: {}, limits: {}}}", `{"limits":{"memory":"128Mi"},"requests":{"cpu":"10m","memory":"32Mi"}}`},
		{"partial override retains Helm defaults", "agent: {resources: {requests: {cpu: 25m}}}", `{"limits":{"memory":"128Mi"},"requests":{"cpu":"25m","memory":"32Mi"}}`},
		{"remove limit", "agent: {resources: {limits: null}}", `{"requests":{"cpu":"10m","memory":"32Mi"}}`},
		{"remove request key", "agent: {resources: {requests: {cpu: null}}}", `{"limits":{"memory":"128Mi"},"requests":{"memory":"32Mi"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, c := operator(t, render(t, tc.values))
			value := envVar(t, c, "AGENT_RESOURCES").Value
			equal(t, "agent resources JSON", value, tc.want)
			var resources corev1.ResourceRequirements
			if err := json.Unmarshal([]byte(value), &resources); err != nil {
				t.Fatalf("AGENT_RESOURCES must decode as ResourceRequirements: %v", err)
			}
		})
	}
}

func TestHardenedSingletonDefaults(t *testing.T) {
	dep, c := operator(t, render(t, ""))
	if dep.Spec.Replicas == nil || *dep.Spec.Replicas != 1 {
		t.Errorf("operator must have exactly one replica: %v", dep.Spec.Replicas)
	}
	equal(t, "deployment strategy", dep.Spec.Strategy.Type, appsv1.RollingUpdateDeploymentStrategyType)
	if dep.Spec.Template.Spec.TerminationGracePeriodSeconds == nil || *dep.Spec.Template.Spec.TerminationGracePeriodSeconds <= 20 {
		t.Error("pod termination grace must exceed the manager's 20-second drain budget")
	}
	pod := dep.Spec.Template.Spec
	if pod.SecurityContext == nil {
		t.Fatal("pod securityContext is missing")
	}
	psc := pod.SecurityContext
	if psc.RunAsNonRoot == nil || !*psc.RunAsNonRoot || psc.RunAsUser == nil || *psc.RunAsUser <= 0 || psc.RunAsGroup == nil || *psc.RunAsGroup <= 0 {
		t.Errorf("pod must run as an explicit non-root UID/GID: %#v", psc)
	}
	if psc.SeccompProfile == nil || psc.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
		t.Errorf("pod must use RuntimeDefault seccomp: %#v", psc.SeccompProfile)
	}
	if pod.HostNetwork || pod.HostPID || pod.HostIPC {
		t.Error("operator must not share host namespaces")
	}
	sc := c.SecurityContext
	if sc == nil {
		t.Fatal("container securityContext is missing")
	}
	if sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation || sc.ReadOnlyRootFilesystem == nil || !*sc.ReadOnlyRootFilesystem || (sc.Privileged != nil && *sc.Privileged) {
		t.Errorf("container must disable privilege escalation and use a read-only root filesystem: %#v", sc)
	}
	if sc.Capabilities == nil || !reflect.DeepEqual(sc.Capabilities.Drop, []corev1.Capability{"ALL"}) || len(sc.Capabilities.Add) != 0 {
		t.Errorf("container must drop ALL capabilities and add none: %#v", sc.Capabilities)
	}
	if c.LivenessProbe == nil || c.ReadinessProbe == nil {
		t.Error("operator must have liveness and readiness probes")
	}
}

func TestLeaderElectionContracts(t *testing.T) {
	for _, tc := range []struct {
		name     string
		replicas int32
		election bool
	}{
		{"singleton elected", 1, true},
		{"singleton unelected", 1, false},
		{"two replicas", 2, true},
		{"three replicas", 3, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := render(t, fmt.Sprintf("replicas: %d\nleaderElection: {enabled: %t}\nnamespace: operator-ha\nfullnameOverride: custom-operator", tc.replicas, tc.election))
			dep, c := operator(t, m)
			equal(t, "election flag", c.Args, []string{fmt.Sprintf("--leader-elect=%t", tc.election)})
			equal(t, "replicas", *dep.Spec.Replicas, tc.replicas)
			equal(t, "immutable selector", dep.Spec.Selector, &metav1.LabelSelector{MatchLabels: map[string]string{"app.kubernetes.io/name": "tailnet-operator"}})
			if tc.election {
				equal(t, "strategy", dep.Spec.Strategy.Type, appsv1.RollingUpdateDeploymentStrategyType)
				ru := dep.Spec.Strategy.RollingUpdate
				if ru == nil || ru.MaxSurge == nil || ru.MaxUnavailable == nil {
					t.Fatal("rolling update must specify surge and availability budgets")
				}
				equal(t, "max surge", *ru.MaxSurge, intstr.FromInt32(1))
				equal(t, "max unavailable", *ru.MaxUnavailable, intstr.FromInt32(0))
			} else {
				equal(t, "strategy", dep.Spec.Strategy.Type, appsv1.RecreateDeploymentStrategyType)
				if dep.Spec.Strategy.RollingUpdate != nil {
					t.Error("Recreate must not include rolling update settings")
				}
			}
			role := decode[rbacv1.Role](t, m.one(t, "Role"))
			equal(t, "Lease RBAC namespace", role.Namespace, "operator-ha")
			var leaseRules []rbacv1.PolicyRule
			for _, rule := range role.Rules {
				for _, group := range rule.APIGroups {
					if group == "coordination.k8s.io" {
						leaseRules = append(leaseRules, rule)
					}
				}
			}
			if tc.election {
				equal(t, "Lease RBAC", leaseRules, []rbacv1.PolicyRule{{
					APIGroups: []string{"coordination.k8s.io"}, Resources: []string{"leases"},
					Verbs: []string{"get", "list", "watch", "create", "update", "patch"},
				}})
			} else if len(leaseRules) != 0 {
				t.Error("disabled election must not grant Lease permissions")
			}
			for _, obj := range m {
				if obj.Kind != "ClusterRole" {
					continue
				}
				clusterRole := decode[rbacv1.ClusterRole](t, obj)
				for _, rule := range clusterRole.Rules {
					for _, group := range rule.APIGroups {
						if group == "coordination.k8s.io" || group == "*" {
							t.Error("Lease permissions must not be cluster scoped")
						}
					}
				}
			}
			if tc.replicas > 1 {
				pdb := decode[policyv1.PodDisruptionBudget](t, m.one(t, "PodDisruptionBudget"))
				equal(t, "PDB API", pdb.APIVersion, "policy/v1")
				equal(t, "PDB namespace", pdb.Namespace, dep.Namespace)
				equal(t, "PDB name", pdb.Name, dep.Name)
				if pdb.Spec.MinAvailable == nil || pdb.Spec.Selector == nil {
					t.Fatal("PDB must specify minAvailable and selector")
				}
				equal(t, "PDB budget", *pdb.Spec.MinAvailable, intstr.FromInt32(1))
				equal(t, "PDB selector", pdb.Spec.Selector, dep.Spec.Selector)
				if pdb.Spec.MaxUnavailable != nil || !matches(t, *pdb.Spec.Selector, dep.Spec.Template.Labels) {
					t.Error("invalid PDB budget or selector")
				}
			} else {
				for _, obj := range m {
					if obj.Kind == "PodDisruptionBudget" {
						t.Error("singleton must not get a PDB")
					}
				}
			}
		})
	}
}

func TestLeaderElectionTemplateGuard(t *testing.T) {
	// Keep the safety check even when callers explicitly bypass Helm's JSON schema.
	for _, values := range []string{"replicas: 0", "replicas: 2\nleaderElection: {enabled: false}"} {
		_, err := helmTemplateWithValidation(t, values, true)
		if err == nil || !strings.Contains(err.Error(), "replicas") {
			t.Fatalf("template guard failed for %q: %v", values, err)
		}
	}
}

func TestTopologySpreadConstraints(t *testing.T) {
	values, err := os.ReadFile(filepath.Join(chartPath(t), "ci", "full-values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	m := render(t, string(values))
	dep, _ := operator(t, m)
	m.one(t, "PodDisruptionBudget")
	equal(t, "topology spread", dep.Spec.Template.Spec.TopologySpreadConstraints, []corev1.TopologySpreadConstraint{{
		MaxSkew: 1, TopologyKey: "kubernetes.io/hostname", WhenUnsatisfiable: corev1.ScheduleAnyway,
		LabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app.kubernetes.io/name": "tailnet-operator"}},
	}})
}

// The right to write Cilium egress policies is cluster-wide and therefore opt-in.
func TestCiliumEgressPolicyRight(t *testing.T) {
	cilium := func(values string) []rbacv1.PolicyRule {
		var rules []rbacv1.PolicyRule
		for _, obj := range render(t, values) {
			if obj.Kind != "ClusterRole" && obj.Kind != "Role" {
				continue
			}
			for _, rule := range decode[rbacv1.ClusterRole](t, obj).Rules {
				if slices.Contains(rule.APIGroups, "cilium.io") {
					rules = append(rules, rule)
				}
			}
		}
		return rules
	}
	equal(t, "default", len(cilium("")), 0)
	equal(t, "opt-in", cilium("gateway: {ciliumEgressPolicy: true}"), []rbacv1.PolicyRule{
		{APIGroups: []string{"cilium.io"}, Resources: []string{"ciliumegressgatewaypolicies"}, Verbs: []string{"get", "create", "patch", "delete"}}})
}

func TestInvalidValues(t *testing.T) {
	cases := []struct{ name, values, diagnostic string }{
		{"nonboolean egress policy right", "gateway: {ciliumEgressPolicy: 'true'}", "ciliumEgressPolicy"},
		{"zero replicas", "replicas: 0", "replicas"},
		{"numeric fullname", "fullnameOverride: '123'", "fullnameOverride"},
		{"digit-leading fullname", "fullnameOverride: '1operator'", "fullnameOverride"},
		{"multiple replicas without election", "replicas: 2\nleaderElection: {enabled: false}", "leaderElection"},
		{"nonboolean election", "leaderElection: {enabled: 'false'}", "leaderElection"},
		{"invalid topology spread", "topologySpreadConstraints: [{maxSkew: 0, topologyKey: '', whenUnsatisfiable: invalid}]", "topologySpreadConstraints"},
		{"operator secret strings", "imagePullSecrets: [registry]", "imagePullSecrets"},
		{"operator secret scalar", "imagePullSecrets: registry", "imagePullSecrets"},
		{"operator duplicate secrets", "imagePullSecrets: [{name: registry}, {name: registry}]", "imagePullSecrets"},
		{"agent duplicate secrets", "agent: {imagePullSecrets: [registry, registry]}", "imagePullSecrets"},
		{"operator secret missing name", "imagePullSecrets: [{}]", "imagePullSecrets"},
		{"operator secret numeric name", "imagePullSecrets: [{name: 123}]", "imagePullSecrets"},
		{"agent secret objects", "agent: {imagePullSecrets: [{name: registry}]}", "imagePullSecrets"},
		{"agent secret scalar", "agent: {imagePullSecrets: registry}", "imagePullSecrets"},
		{"agent secret number", "agent: {imagePullSecrets: [123]}", "imagePullSecrets"},
		{"agent resources scalar", "agent: {resources: invalid}", "resources"},
		{"agent resources array", "agent: {resources: []}", "resources"},
		{"agent resources unknown field", "agent: {resources: {request: {cpu: 10m}}}", "resources"},
		{"agent requests scalar", "agent: {resources: {requests: invalid}}", "requests"},
		{"agent limits array", "agent: {resources: {limits: []}}", "limits"},
		{"agent quantity object", "agent: {resources: {requests: {cpu: {value: 1}}}}", "cpu"},
		{"agent quantity bool", "agent: {resources: {limits: {memory: false}}}", "memory"},
		{"agent quantity negative number", "agent: {resources: {requests: {cpu: -1}}}", "cpu"},
		{"dashboard invalid kind", "monitoring: {dashboard: {enabled: true, kind: Secret}}", "kind"},
		{"podMonitor empty scrape peer", "monitoring: {podMonitor: {scrapeFrom: [{}]}}", "scrapeFrom"},
		{"podMonitor invalid interval", "monitoring: {podMonitor: {enabled: true, interval: invalid}}", "interval"},
		{"podMonitor invalid selector", "monitoring: {podMonitor: {namespaceSelector: {matchLabels: {team: ops}}}}", "namespaceSelector"},
		{"dashboard invalid JSON", "monitoring: {dashboard: {enabled: true, json: 'not JSON'}}", ""},
		{"network policy without CIDRs", "networkPolicy: {enabled: true}", "CIDRs"},
		{"network policy without API CIDRs", "networkPolicy: {enabled: true, headscaleCIDRs: [192.0.2.1/32]}", "kubeAPICIDRs"},
		{"network policy without Headscale CIDRs", "networkPolicy: {enabled: true, kubeAPICIDRs: [10.96.0.1/32]}", "headscaleCIDRs"},
		{"network policy unknown provider", "networkPolicy: {enabled: true, provider: calico}", "provider"},
		{"cilium policy with ipBlock peer", "networkPolicy: {enabled: true, provider: cilium, dnsPeers: [{ipBlock: {cidr: 10.0.0.0/8}}]}", "ipBlock"},
		{"cilium policy with ipBlock spoke peer", "networkPolicy: {enabled: true, provider: cilium, spokePeers: [{ipBlock: {cidr: 192.0.2.0/24}}]}", "ipBlock"},
		{"cilium policy without any Headscale egress", "networkPolicy: {enabled: true, provider: cilium, cilium: {headscalePeers: []}}", "headscaleCIDRs"},
	}
	for _, name := range []string{"POD_NAMESPACE", "OPERATOR_IMAGE", "AGENT_IMAGE_PULL_SECRETS", "AGENT_RESOURCES", "SSL_CERT_FILE"} {
		cases = append(cases, struct{ name, values, diagnostic string }{"reserved " + name, "env: {extra: [{name: " + name + ", value: override}]}", name})
	}
	for _, name := range []string{"", "Invalid", "bad_name", "-leading", "trailing-", "bad..name", strings.Repeat("a", 254)} {
		cases = append(cases,
			struct{ name, values, diagnostic string }{"operator invalid secret " + name, fmt.Sprintf("imagePullSecrets: [{name: %q}]", name), "imagePullSecrets"},
			struct{ name, values, diagnostic string }{"agent invalid secret " + name, fmt.Sprintf("agent: {imagePullSecrets: [%q]}", name), "imagePullSecrets"})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := helmTemplate(t, tc.values)
			if err == nil {
				t.Fatalf("helm template accepted invalid values:\n%s", tc.values)
			}
			if tc.diagnostic != "" && !strings.Contains(err.Error(), tc.diagnostic) {
				t.Errorf("failure should identify %q: %v", tc.diagnostic, err)
			}
		})
	}
}

func TestMonitoringOptIns(t *testing.T) {
	t.Run("ServiceMonitor alone", func(t *testing.T) {
		m := render(t, "monitoring: {serviceMonitor: {enabled: true}}")
		m.one(t, "ServiceMonitor")
		for _, obj := range m {
			if obj.Kind == "PrometheusRule" || obj.Kind == "ConfigMap" || obj.Kind == "GrafanaDashboard" || obj.Kind == "PodMonitor" {
				t.Errorf("ServiceMonitor opt-in must not enable %s", obj.Kind)
			}
		}
	})
	m := render(t, `monitoring:
  serviceMonitor:
    enabled: true
    interval: 45s
    labels: {prometheus: platform}
  rules:
    enabled: true
    groups:
      - name: custom
        rules:
          - alert: OperatorDown
            expr: up == 0
            for: 5m
  dashboard:
    enabled: true
    kind: ConfigMap
    json: '{"title":"Tailnet operator","panels":[]}'
    labels: {grafana_dashboard: "1", team: platform}
`)
	var monitor struct {
		Spec struct {
			Selector  metav1.LabelSelector `json:"selector"`
			Endpoints []struct {
				Port     string `json:"port"`
				Interval string `json:"interval"`
			} `json:"endpoints"`
		} `json:"spec"`
	}
	sm := m.one(t, "ServiceMonitor")
	if err := yaml.Unmarshal(sm.data, &monitor); err != nil {
		t.Fatal(err)
	}
	equal(t, "ServiceMonitor API", sm.APIVersion, "monitoring.coreos.com/v1")
	equal(t, "ServiceMonitor labels", sm.Metadata.Labels["prometheus"], "platform")
	if !matches(t, monitor.Spec.Selector, m.one(t, "Service").Metadata.Labels) {
		t.Error("ServiceMonitor does not select the metrics Service")
	}
	if len(monitor.Spec.Endpoints) != 1 || monitor.Spec.Endpoints[0].Port != "metrics" || monitor.Spec.Endpoints[0].Interval != "45s" {
		t.Errorf("unexpected ServiceMonitor endpoints: %#v", monitor.Spec.Endpoints)
	}
	var rules struct {
		Spec struct {
			Groups []struct {
				Name  string `json:"name"`
				Rules []struct {
					Alert string `json:"alert"`
					Expr  string `json:"expr"`
					For   string `json:"for"`
				} `json:"rules"`
			} `json:"groups"`
		} `json:"spec"`
	}
	pr := m.one(t, "PrometheusRule")
	if err := yaml.Unmarshal(pr.data, &rules); err != nil {
		t.Fatal(err)
	}
	equal(t, "PrometheusRule API", pr.APIVersion, "monitoring.coreos.com/v1")
	if len(rules.Spec.Groups) != 1 || rules.Spec.Groups[0].Name != "custom" || len(rules.Spec.Groups[0].Rules) != 1 {
		t.Fatalf("custom rule groups not preserved: %#v", rules.Spec.Groups)
	}
	rule := rules.Spec.Groups[0].Rules[0]
	if rule.Alert != "OperatorDown" || rule.Expr != "up == 0" || rule.For != "5m" {
		t.Errorf("custom rule not preserved: %#v", rule)
	}
	cm := decode[corev1.ConfigMap](t, m.one(t, "ConfigMap"))
	equal(t, "dashboard sidecar label", cm.Labels["grafana_dashboard"], "1")
	equal(t, "dashboard extra label", cm.Labels["team"], "platform")
	equal(t, "dashboard JSON", cm.Data["tailnet-operator.json"], `{"title":"Tailnet operator","panels":[]}`)
}

// ciliumPolicy decodes the fields the chart renders; no Cilium module is imported.
type ciliumPolicy struct {
	Spec struct {
		EndpointSelector metav1.LabelSelector `json:"endpointSelector"`
		Egress           []struct {
			ToEntities  []string               `json:"toEntities"`
			ToEndpoints []metav1.LabelSelector `json:"toEndpoints"`
			ToCIDR      []string               `json:"toCIDR"`
			ToPorts     []struct {
				Ports []struct{ Port, Protocol string } `json:"ports"`
			} `json:"toPorts"`
		} `json:"egress"`
		Ingress []struct {
			FromEntities  []string               `json:"fromEntities"`
			FromEndpoints []metav1.LabelSelector `json:"fromEndpoints"`
			ToPorts       []struct {
				Ports []struct{ Port, Protocol string } `json:"ports"`
			} `json:"toPorts"`
		} `json:"ingress"`
	} `json:"spec"`
}

// ingressPorts lists the ports of one Cilium ingress rule.
func (p ciliumPolicy) ingressPorts(i int) []string {
	var out []string
	for _, tp := range p.Spec.Ingress[i].ToPorts {
		for _, port := range tp.Ports {
			out = append(out, port.Port+"/"+port.Protocol)
		}
	}
	return out
}

func TestCiliumNetworkPolicy(t *testing.T) {
	// No CIDRs: the cilium provider needs identities, not addresses.
	m := render(t, `networkPolicy:
  enabled: true
  provider: cilium
  headscalePorts: [8443]
  dnsPeers:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: dns-system}}
      podSelector: {matchLabels: {app: dns}}
`)
	for _, obj := range m {
		if obj.Kind == "NetworkPolicy" {
			t.Error("provider cilium must not render a NetworkPolicy")
		}
	}
	cnp := decode[ciliumPolicy](t, m.one(t, "CiliumNetworkPolicy"))
	dep, _ := operator(t, m)
	if !matches(t, cnp.Spec.EndpointSelector, dep.Spec.Template.Labels) || reflect.DeepEqual(cnp.Spec.EndpointSelector, metav1.LabelSelector{}) {
		t.Error("CiliumNetworkPolicy must specifically select the operator pod")
	}
	if len(cnp.Spec.Ingress) != 0 {
		t.Error("provider cilium is egress-only; ingress must stay open")
	}
	// Exactly four rules: the spoke dial (spokePeers/spokeCIDRs) adds nothing unless configured.
	equal(t, "egress rule count", len(cnp.Spec.Egress), 4)
	hasPort := func(i int, port, protocol string) bool {
		for _, tp := range cnp.Spec.Egress[i].ToPorts {
			for _, p := range tp.Ports {
				if p.Port == port && p.Protocol == protocol {
					return true
				}
			}
		}
		return false
	}
	equal(t, "kube-apiserver entity", cnp.Spec.Egress[0].ToEntities, []string{"kube-apiserver"})
	dns := cnp.Spec.Egress[1].ToEndpoints
	if len(dns) != 1 || dns[0].MatchLabels["app"] != "dns" || dns[0].MatchLabels["k8s:io.cilium.k8s.namespace.labels.kubernetes.io/metadata.name"] != "dns-system" || !hasPort(1, "53", "UDP") || !hasPort(1, "53", "TCP") {
		t.Errorf("DNS peer not translated into Cilium namespace labels: %#v", dns)
	}
	hs := cnp.Spec.Egress[2].ToEndpoints
	if len(hs) != 1 || hs[0].MatchLabels["app.kubernetes.io/name"] != "headscale" || len(hs[0].MatchExpressions) != 0 || !hasPort(2, "8443", "TCP") {
		t.Errorf("Headscale peer must stay scoped to the operator namespace: %#v", hs)
	}
	agents := map[string]bool{}
	for _, sel := range cnp.Spec.Egress[3].ToEndpoints {
		name := sel.MatchLabels["app.kubernetes.io/name"]
		anyNamespace := false
		for _, e := range sel.MatchExpressions {
			anyNamespace = anyNamespace || e.Key == "k8s:io.kubernetes.pod.namespace" && e.Operator == metav1.LabelSelectorOpExists
		}
		agents[name] = anyNamespace
	}
	if _, ok := agents["tailnet-egress"]; !ok || !agents["tailnet-ingress"] || !hasPort(3, "9080", "TCP") {
		t.Errorf("agent scrape rule must cover egress agents and ingress agents in every namespace: %#v", agents)
	}
	// Default cilium render must not add a toCIDR egress — spoke clusters opt
	// in explicitly via headscaleCIDRs; stability for existing hub clusters is
	// what makes the operator upgrade safe.
	for i, e := range cnp.Spec.Egress {
		if len(e.ToCIDR) != 0 {
			t.Errorf("default cilium render leaked a toCIDR egress at index %d: %v", i, e.ToCIDR)
		}
	}
}

func TestCiliumNetworkPolicyRemoteHeadscale(t *testing.T) {
	// Spoke cluster: the Headscale control plane lives outside the cluster. The
	// in-cluster label peer is empty, Headscale is reached by IP via a toCIDR
	// egress on the same headscalePorts. Covers the spoke-cluster gap closed in
	// v0.16.0 (a separately maintained CiliumNetworkPolicy was needed before).
	m := render(t, `networkPolicy:
  enabled: true
  provider: cilium
  headscalePorts: [443]
  cilium:
    headscalePeers: []
  headscaleCIDRs: [203.0.113.30/32]
  dnsPeers:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: kube-system}}
      podSelector: {matchLabels: {k8s-app: kube-dns}}
`)
	cnp := decode[ciliumPolicy](t, m.one(t, "CiliumNetworkPolicy"))
	var cidrEgress, labelHeadscale int
	var cidrs []string
	for _, e := range cnp.Spec.Egress {
		if len(e.ToCIDR) != 0 {
			cidrEgress++
			cidrs = append(cidrs, e.ToCIDR...)
		}
		for _, sel := range e.ToEndpoints {
			if sel.MatchLabels["app.kubernetes.io/name"] == "headscale" {
				labelHeadscale++
			}
		}
	}
	if cidrEgress != 1 || !reflect.DeepEqual(cidrs, []string{"203.0.113.30/32"}) {
		t.Errorf("expected exactly one toCIDR egress with [203.0.113.30/32], got %d rules %v", cidrEgress, cidrs)
	}
	if labelHeadscale != 0 {
		t.Error("empty cilium.headscalePeers must not render an in-cluster Headscale toEndpoints rule")
	}
	// Port parity: the toCIDR egress carries headscalePorts.
	for _, e := range cnp.Spec.Egress {
		if len(e.ToCIDR) == 0 {
			continue
		}
		found := false
		for _, tp := range e.ToPorts {
			for _, p := range tp.Ports {
				if p.Port == "443" && p.Protocol == "TCP" {
					found = true
				}
			}
		}
		if !found {
			t.Errorf("toCIDR egress missing TCP/443: %#v", e.ToPorts)
		}
	}
}

func TestCiliumNetworkPolicySpokePeers(t *testing.T) {
	// Hub with policy.spokes[]: one spoke API server is reached through the agent pod of a
	// TailnetEgress on its listen port, another one directly by address.
	m := render(t, `networkPolicy:
  enabled: true
  provider: cilium
  spokePeers:
    - podSelector: {matchLabels: {app.kubernetes.io/name: tailnet-egress, app.kubernetes.io/instance: spoke-corp}}
  spokeCIDRs: [192.0.2.10/32]
  spokePorts: [10000]
`)
	cnp := decode[ciliumPolicy](t, m.one(t, "CiliumNetworkPolicy"))
	equal(t, "egress rule count", len(cnp.Spec.Egress), 6)
	port := func(i int) bool {
		for _, tp := range cnp.Spec.Egress[i].ToPorts {
			for _, p := range tp.Ports {
				if p.Port == "10000" && p.Protocol == "TCP" {
					return true
				}
			}
		}
		return false
	}
	peers := cnp.Spec.Egress[4].ToEndpoints
	if len(peers) != 1 || peers[0].MatchLabels["app.kubernetes.io/instance"] != "spoke-corp" || peers[0].MatchLabels["app.kubernetes.io/name"] != "tailnet-egress" || len(peers[0].MatchExpressions) != 0 || !port(4) {
		t.Errorf("spoke peer must select the egress agent in the operator namespace on spokePorts: %#v", peers)
	}
	if !reflect.DeepEqual(cnp.Spec.Egress[5].ToCIDR, []string{"192.0.2.10/32"}) || !port(5) {
		t.Errorf("spoke CIDR egress must carry the address on spokePorts: %#v", cnp.Spec.Egress[5])
	}
}

func TestNetworkPolicy(t *testing.T) {
	t.Run("metrics denied by default", func(t *testing.T) {
		m := render(t, "networkPolicy: {enabled: true, kubeAPICIDRs: [10.96.0.1/32], headscaleCIDRs: [192.0.2.1/32]}")
		np := decode[networkingv1.NetworkPolicy](t, m.one(t, "NetworkPolicy"))
		if len(np.Spec.Ingress) != 0 {
			t.Fatalf("metrics ingress unexpectedly allowed: %#v", np.Spec.Ingress)
		}
	})
	m := render(t, `networkPolicy:
  enabled: true
  kubeAPICIDRs: [10.96.0.1/32]
  kubeAPIPorts: [6443]
  headscaleCIDRs: [192.0.2.1/32]
  headscalePorts: [8443]
  dnsPeers:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: dns-system}}
      podSelector: {matchLabels: {app: dns}}
  metricsPeers:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: monitoring}}
      podSelector: {matchLabels: {app: prometheus}}
`)
	np := decode[networkingv1.NetworkPolicy](t, m.one(t, "NetworkPolicy"))
	dep, _ := operator(t, m)
	if !matches(t, np.Spec.PodSelector, dep.Spec.Template.Labels) || reflect.DeepEqual(np.Spec.PodSelector, metav1.LabelSelector{}) {
		t.Error("NetworkPolicy must specifically select the operator pod")
	}
	types := map[networkingv1.PolicyType]bool{}
	for _, typ := range np.Spec.PolicyTypes {
		types[typ] = true
	}
	if !types[networkingv1.PolicyTypeIngress] || !types[networkingv1.PolicyTypeEgress] {
		t.Error("NetworkPolicy must isolate both ingress and egress")
	}
	portsContain := func(ports []networkingv1.NetworkPolicyPort, protocol corev1.Protocol, port int32) bool {
		for _, p := range ports {
			if p.Port != nil && p.Port.IntVal == port && (p.Protocol == nil && protocol == corev1.ProtocolTCP || p.Protocol != nil && *p.Protocol == protocol) {
				return true
			}
		}
		return false
	}
	for _, endpoint := range []struct {
		cidr string
		port int32
	}{{"10.96.0.1/32", 6443}, {"192.0.2.1/32", 8443}} {
		found := false
		for _, rule := range np.Spec.Egress {
			for _, peer := range rule.To {
				if peer.IPBlock != nil && peer.IPBlock.CIDR == endpoint.cidr && portsContain(rule.Ports, corev1.ProtocolTCP, endpoint.port) {
					found = true
				}
			}
		}
		if !found {
			t.Errorf("missing egress to %s:%d", endpoint.cidr, endpoint.port)
		}
	}
	// These are the actual agent labels from internal/controller/resources{,_ingress}.go.
	// Test selector behavior rather than prescribing matchLabels versus matchExpressions.
	for _, name := range []string{"tailnet-egress", "tailnet-ingress"} {
		found := false
		for _, rule := range np.Spec.Egress {
			if !portsContain(rule.Ports, corev1.ProtocolTCP, 9080) {
				continue
			}
			for _, peer := range rule.To {
				if peer.NamespaceSelector == nil || peer.PodSelector == nil {
					continue
				}
				if !reflect.DeepEqual(*peer.NamespaceSelector, metav1.LabelSelector{}) {
					continue
				}
				agentLabels := map[string]string{"app.kubernetes.io/name": name, "app.kubernetes.io/instance": "any-cr", "app.kubernetes.io/managed-by": "tailnet-operator"}
				if matches(t, *peer.PodSelector, agentLabels) && !matches(t, *peer.PodSelector, map[string]string{"app.kubernetes.io/name": "unrelated"}) {
					found = true
				}
			}
		}
		if !found {
			t.Errorf("missing pod-selected TCP/9080 egress to %s agents across all namespaces", name)
		}
	}
	for _, protocol := range []corev1.Protocol{corev1.ProtocolUDP, corev1.ProtocolTCP} {
		found := false
		for _, rule := range np.Spec.Egress {
			for _, peer := range rule.To {
				if peer.NamespaceSelector != nil && peer.PodSelector != nil && matches(t, *peer.NamespaceSelector, map[string]string{"kubernetes.io/metadata.name": "dns-system"}) && matches(t, *peer.PodSelector, map[string]string{"app": "dns"}) && portsContain(rule.Ports, protocol, 53) {
					found = true
				}
			}
		}
		if !found {
			t.Errorf("missing configured DNS egress on %s/53", protocol)
		}
	}
	metrics := false
	for _, rule := range np.Spec.Ingress {
		for _, peer := range rule.From {
			if peer.NamespaceSelector != nil && peer.PodSelector != nil && matches(t, *peer.NamespaceSelector, map[string]string{"kubernetes.io/metadata.name": "monitoring"}) && matches(t, *peer.PodSelector, map[string]string{"app": "prometheus"}) && portsContain(rule.Ports, corev1.ProtocolTCP, 8080) {
				metrics = true
			}
		}
	}
	if !metrics {
		t.Error("missing configured metrics ingress on TCP/8080")
	}
	t.Run("spoke dial", func(t *testing.T) {
		m := render(t, `networkPolicy:
  enabled: true
  kubeAPICIDRs: [10.96.0.1/32]
  headscaleCIDRs: [192.0.2.1/32]
  spokePeers:
    - podSelector: {matchLabels: {app.kubernetes.io/name: tailnet-egress, app.kubernetes.io/instance: spoke-corp}}
  spokeCIDRs: [192.0.2.10/32]
  spokePorts: [10000]
`)
		np := decode[networkingv1.NetworkPolicy](t, m.one(t, "NetworkPolicy"))
		var peer, cidr bool
		for _, rule := range np.Spec.Egress {
			if !portsContain(rule.Ports, corev1.ProtocolTCP, 10000) {
				continue
			}
			for _, p := range rule.To {
				peer = peer || p.PodSelector != nil && p.NamespaceSelector == nil && matches(t, *p.PodSelector, map[string]string{"app.kubernetes.io/name": "tailnet-egress", "app.kubernetes.io/instance": "spoke-corp"})
				cidr = cidr || p.IPBlock != nil && p.IPBlock.CIDR == "192.0.2.10/32"
			}
		}
		if !peer || !cidr {
			t.Errorf("spoke dial egress incomplete: peer=%v cidr=%v", peer, cidr)
		}
	})
}

const consoleValues = `console:
  enabled: true
  url: https://console.tail.example
  oidc:
    issuer: https://id.example
    clientID: tsunaro-console
    clientSecretRef: {name: console-oidc}
    adminGroup: admins
`

// The broker is off by default. With broker.enabled the operator listens on :8083 behind its own
// Service, may patch Tailnets for its record of spoke keys, and only the named peers reach it.
func TestBroker(t *testing.T) {
	tailnetVerbs := func(m manifests) []string {
		t.Helper()
		for _, rule := range decode[rbacv1.ClusterRole](t, m.named(t, "ClusterRole", "tailnet-operator-crds")).Rules {
			if slices.Equal(rule.Resources, []string{"tailnets"}) {
				return rule.Verbs
			}
		}
		t.Fatal("no tailnets rule")
		return nil
	}
	m := render(t, "")
	_, c := operator(t, m)
	for _, e := range c.Env {
		if e.Name == "BROKER_ENABLED" {
			t.Error("the default operator runs the broker")
		}
	}
	for _, obj := range m {
		if strings.Contains(obj.Metadata.Name, "broker") || obj.Kind == "HTTPRoute" {
			t.Errorf("default chart renders broker object %s/%s", obj.Kind, obj.Metadata.Name)
		}
	}
	equal(t, "default tailnets verbs", tailnetVerbs(m), []string{"get", "list", "watch"})

	m = render(t, "broker: {enabled: true}\n")
	dep, c := operator(t, m)
	equal(t, "broker env", envVar(t, c, "BROKER_ENABLED").Value, "true")
	// TLS is the default: the operator gets the name of the Service its certificate is for.
	equal(t, "broker service", envVar(t, c, "BROKER_SERVICE").Value, "tailnet-operator-broker")
	if !slices.Contains(c.Ports, corev1.ContainerPort{Name: "broker", ContainerPort: 8083}) {
		t.Errorf("operator ports %v lack the broker", c.Ports)
	}
	svc := decode[corev1.Service](t, m.named(t, "Service", "tailnet-operator-broker"))
	equal(t, "broker port", svc.Spec.Ports, []corev1.ServicePort{{Name: "broker", Port: 8083, TargetPort: intstr.FromString("broker")}})
	if !labels.SelectorFromSet(svc.Spec.Selector).Matches(labels.Set(dep.Spec.Template.Labels)) {
		t.Error("the broker Service does not select the operator")
	}
	if svc.Labels["app.kubernetes.io/name"] == "tailnet-operator" {
		t.Error("the ServiceMonitor would select the broker Service")
	}
	equal(t, "tailnets verbs with the broker", tailnetVerbs(m), []string{"get", "list", "watch", "patch"})
	for _, obj := range m {
		if obj.Kind == "HTTPRoute" {
			t.Error("an HTTPRoute without parents")
		}
	}

	m = render(t, `broker:
  enabled: true
  httpRoute:
    parentRefs: [{name: public, namespace: gateway-system}]
    hostnames: [hub.tail.example]
`)
	route := decode[struct {
		Spec struct {
			ParentRefs []struct{ Name, Namespace string } `json:"parentRefs"`
			Hostnames  []string                           `json:"hostnames"`
			Rules      []struct {
				Matches []struct {
					Path struct{ Type, Value string } `json:"path"`
				} `json:"matches"`
				BackendRefs []struct {
					Name string `json:"name"`
					Port int32  `json:"port"`
				} `json:"backendRefs"`
			} `json:"rules"`
		} `json:"spec"`
	}](t, m.named(t, "HTTPRoute", "tailnet-operator-broker"))
	equal(t, "route hostnames", route.Spec.Hostnames, []string{"hub.tail.example"})
	if len(route.Spec.ParentRefs) != 1 || route.Spec.ParentRefs[0].Name != "public" || len(route.Spec.Rules) != 1 ||
		len(route.Spec.Rules[0].Matches) != 1 || route.Spec.Rules[0].Matches[0].Path.Value != "/v1/tailnets/" ||
		route.Spec.Rules[0].Matches[0].Path.Type != "PathPrefix" || len(route.Spec.Rules[0].BackendRefs) != 1 ||
		route.Spec.Rules[0].BackendRefs[0].Name != "tailnet-operator-broker" || route.Spec.Rules[0].BackendRefs[0].Port != 8083 {
		t.Errorf("route %+v", route.Spec)
	}

	policy := decode[struct {
		Spec struct {
			TargetRefs []struct{ Group, Kind, Name, SectionName string } `json:"targetRefs"`
			Validation struct {
				Hostname          string                               `json:"hostname"`
				CACertificateRefs []struct{ Group, Kind, Name string } `json:"caCertificateRefs"`
			} `json:"validation"`
		} `json:"spec"`
	}](t, m.named(t, "BackendTLSPolicy", "tailnet-operator-broker"))
	if len(policy.Spec.TargetRefs) != 1 || policy.Spec.TargetRefs[0].Name != "tailnet-operator-broker" ||
		policy.Spec.TargetRefs[0].Kind != "Service" || policy.Spec.TargetRefs[0].SectionName != "broker" ||
		policy.Spec.Validation.Hostname != "tailnet-operator-broker."+releaseNamespace+".svc" ||
		len(policy.Spec.Validation.CACertificateRefs) != 1 || policy.Spec.Validation.CACertificateRefs[0].Name != "tailnet-operator-broker-ca" ||
		policy.Spec.Validation.CACertificateRefs[0].Kind != "ConfigMap" {
		t.Errorf("backend TLS policy %+v", policy.Spec)
	}

	// Without TLS the broker speaks plain HTTP: no variable, and the Gateway needs no policy.
	plain := render(t, `broker:
  enabled: true
  tls: false
  httpRoute:
    parentRefs: [{name: public, namespace: gateway-system}]
`)
	_, c = operator(t, plain)
	if slices.ContainsFunc(c.Env, func(e corev1.EnvVar) bool { return e.Name == "BROKER_SERVICE" }) {
		t.Error("the operator gets a Service name without broker.tls")
	}
	for _, obj := range plain {
		if obj.Kind == "BackendTLSPolicy" {
			t.Error("a backend TLS policy without broker.tls")
		}
	}

	// Isolation: nobody reaches the broker until brokerPeers names the Gateway.
	const isolated = "networkPolicy: {enabled: true, kubeAPICIDRs: [10.96.0.1/32], headscaleCIDRs: [192.0.2.1/32]"
	const peers = ", brokerPeers: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: gateway-system}}}]"
	np := decode[networkingv1.NetworkPolicy](t, render(t, "broker: {enabled: true}\n"+isolated+"}\n").one(t, "NetworkPolicy"))
	if len(np.Spec.Ingress) != 0 {
		t.Errorf("broker ingress without peers: %#v", np.Spec.Ingress)
	}
	np = decode[networkingv1.NetworkPolicy](t, render(t, isolated+peers+"}\n").one(t, "NetworkPolicy"))
	if len(np.Spec.Ingress) != 0 {
		t.Errorf("broker ingress without a broker: %#v", np.Spec.Ingress)
	}
	np = decode[networkingv1.NetworkPolicy](t, render(t, "broker: {enabled: true}\n"+isolated+peers+"}\n").one(t, "NetworkPolicy"))
	if len(np.Spec.Ingress) != 1 || len(np.Spec.Ingress[0].From) != 1 || len(np.Spec.Ingress[0].Ports) != 1 || np.Spec.Ingress[0].Ports[0].Port.IntValue() != 8083 ||
		np.Spec.Ingress[0].From[0].NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] != "gateway-system" {
		t.Errorf("broker ingress: %#v", np.Spec.Ingress)
	}
	const cilium = "networkPolicy: {enabled: true, provider: cilium"
	cnp := decode[ciliumPolicy](t, render(t, "broker: {enabled: true}\n"+cilium+"}\n").one(t, "CiliumNetworkPolicy"))
	if len(cnp.Spec.Ingress) != 1 || !slices.Equal(cnp.ingressPorts(0), []string{"8080/TCP", "8081/TCP"}) {
		t.Errorf("cilium ingress with a broker and no peers must open metrics and health only: %#v", cnp.Spec.Ingress)
	}
	cnp = decode[ciliumPolicy](t, render(t, "broker: {enabled: true}\n"+cilium+peers+"}\n").one(t, "CiliumNetworkPolicy"))
	if len(cnp.Spec.Ingress) != 2 || !slices.Equal(cnp.ingressPorts(0), []string{"8083/TCP"}) || len(cnp.Spec.Ingress[0].FromEndpoints) != 1 ||
		cnp.Spec.Ingress[0].FromEndpoints[0].MatchLabels["k8s:io.cilium.k8s.namespace.labels.kubernetes.io/metadata.name"] != "gateway-system" ||
		!slices.Equal(cnp.ingressPorts(1), []string{"8080/TCP", "8081/TCP"}) {
		t.Errorf("cilium broker ingress: %#v", cnp.Spec.Ingress)
	}
	if _, err := helmTemplate(t, "env: {extra: [{name: BROKER_ENABLED, value: 'true'}]}\n"); err == nil {
		t.Error("env.extra may switch the broker on")
	}
}

func TestConsoleOffByDefault(t *testing.T) {
	m := render(t, "")
	for _, obj := range m {
		if strings.Contains(obj.Metadata.Name, "-console") || strings.HasPrefix(obj.Metadata.Labels["app.kubernetes.io/name"], "tailnet-console") {
			t.Errorf("default chart renders console object %s/%s", obj.Kind, obj.Metadata.Name)
		}
	}
	_, c := operator(t, m)
	for _, e := range c.Env {
		if e.Name == "CONSOLE_API_SUBJECT" || e.Name == "CONSOLE_API_SERVICE" {
			t.Errorf("default operator carries %s", e.Name)
		}
	}
	for _, p := range c.Ports {
		if p.ContainerPort == 8082 {
			t.Error("default operator exposes the console API port")
		}
	}
}

func TestConsoleObjects(t *testing.T) {
	m := render(t, consoleValues)
	var got []string
	for _, obj := range m {
		if obj.Metadata.Labels["app.kubernetes.io/name"] == "tailnet-console" {
			got = append(got, obj.Kind+"/"+obj.Metadata.Name)
		}
	}
	equal(t, "console objects", got, []string{"ServiceAccount/tailnet-operator-console", "ClusterRole/tailnet-operator-console",
		"ClusterRoleBinding/tailnet-operator-console", "Service/tailnet-operator-console", "Deployment/tailnet-operator-console"})

	role := decode[rbacv1.ClusterRole](t, m.named(t, "ClusterRole", "tailnet-operator-console"))
	equal(t, "console rules", role.Rules, []rbacv1.PolicyRule{{APIGroups: []string{"tsunaro.io"},
		Resources: []string{"tailnets", "tailnetingresses", "tailnetegresses", "tailnetsites", "tailnetgrants"}, Verbs: []string{"get", "list", "watch"}}})
	binding := decode[rbacv1.ClusterRoleBinding](t, m.named(t, "ClusterRoleBinding", "tailnet-operator-console"))
	equal(t, "console binding subjects", binding.Subjects, []rbacv1.Subject{{Kind: "ServiceAccount", Name: "tailnet-operator-console", Namespace: releaseNamespace}})
	equal(t, "console binding role", binding.RoleRef.Name, "tailnet-operator-console")

	dep := decode[appsv1.Deployment](t, m.named(t, "Deployment", "tailnet-operator-console"))
	opDep, _ := operator(t, m)
	pod := dep.Spec.Template
	if matches(t, *opDep.Spec.Selector, pod.Labels) {
		t.Error("operator selector matches the console pod")
	}
	if matches(t, *dep.Spec.Selector, opDep.Spec.Template.Labels) {
		t.Error("console selector matches the operator pod")
	}
	equal(t, "console replicas", *dep.Spec.Replicas, int32(1))
	equal(t, "console strategy", dep.Spec.Strategy.Type, appsv1.RecreateDeploymentStrategyType)
	equal(t, "console service account", pod.Spec.ServiceAccountName, "tailnet-operator-console")
	c := pod.Spec.Containers[0]
	equal(t, "console command", c.Command, []string{"/tailnet-console"})
	equal(t, "console image", c.Image, opDep.Spec.Template.Spec.Containers[0].Image)
	equal(t, "console secret", envVar(t, c, "OIDC_CLIENT_SECRET").ValueFrom, &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
		LocalObjectReference: corev1.LocalObjectReference{Name: "console-oidc"}, Key: "clientSecret"}})
	equal(t, "console scopes", envVar(t, c, "OIDC_SCOPES").Value, "openid profile email groups")
	equal(t, "console URL", envVar(t, c, "CONSOLE_URL").Value, "https://console.tail.example")
	equal(t, "console user group", envVar(t, c, "CONSOLE_USER_GROUP").Value, "")
	equal(t, "console CA bundle", envVar(t, c, "SSL_CERT_FILE").Value, "/ca-certificates.crt")
	equal(t, "console GOMEMLIMIT", envVar(t, c, "GOMEMLIMIT").ValueFrom, &corev1.EnvVarSource{ResourceFieldRef: &corev1.ResourceFieldSelector{ContainerName: "console", Resource: "limits.memory"}})
	if c.SecurityContext == nil || c.SecurityContext.ReadOnlyRootFilesystem == nil || !*c.SecurityContext.ReadOnlyRootFilesystem ||
		pod.Spec.SecurityContext == nil || pod.Spec.SecurityContext.RunAsNonRoot == nil || !*pod.Spec.SecurityContext.RunAsNonRoot {
		t.Error("console is not hardened like the operator")
	}
	for _, e := range c.Env {
		if e.Value != "" && strings.Contains(strings.ToLower(e.Name), "secret") {
			t.Errorf("%s carries a literal value", e.Name)
		}
	}
	svc := decode[corev1.Service](t, m.named(t, "Service", "tailnet-operator-console"))
	if !labels.SelectorFromSet(svc.Spec.Selector).Matches(labels.Set(pod.Labels)) ||
		labels.SelectorFromSet(svc.Spec.Selector).Matches(labels.Set(opDep.Spec.Template.Labels)) {
		t.Error("console Service selects the wrong pods")
	}

	// Console API: the projected token, the operator's listener and its TokenReview right.
	equal(t, "console token volume", pod.Spec.Volumes, []corev1.Volume{{Name: "console-api-token", VolumeSource: corev1.VolumeSource{
		Projected: &corev1.ProjectedVolumeSource{Sources: []corev1.VolumeProjection{{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{
			Audience: "tailnet-operator", ExpirationSeconds: new(int64(600)), Path: "token"}}}}}},
		{Name: "console-api-ca", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
			LocalObjectReference: corev1.LocalObjectReference{Name: "tailnet-operator-console-api-ca"}, Optional: new(true)}}}})
	equal(t, "console token mount", c.VolumeMounts, []corev1.VolumeMount{
		{Name: "console-api-token", MountPath: "/var/run/secrets/tsunaro.io/console-api", ReadOnly: true},
		{Name: "console-api-ca", MountPath: "/var/run/secrets/tsunaro.io/console-api-ca", ReadOnly: true}})
	equal(t, "console token file", envVar(t, c, "CONSOLE_API_TOKEN_FILE").Value, "/var/run/secrets/tsunaro.io/console-api/token")
	equal(t, "console CA file", envVar(t, c, "CONSOLE_OPERATOR_CA_FILE").Value, "/var/run/secrets/tsunaro.io/console-api-ca/ca.crt")
	// The host of the address is the name of the console API Service, which is the one name in
	// the certificate the operator issues for it.
	_, opc := operator(t, m)
	service := envVar(t, opc, "CONSOLE_API_SERVICE").Value
	equal(t, "console API service", service, "tailnet-operator-console-api")
	equal(t, "console operator URL", envVar(t, c, "CONSOLE_OPERATOR_URL").Value, "https://"+service+"."+releaseNamespace+".svc:8082")
	equal(t, "console API subject", envVar(t, opc, "CONSOLE_API_SUBJECT").Value, "system:serviceaccount:"+releaseNamespace+":tailnet-operator-console")
	if !slices.Contains(opc.Ports, corev1.ContainerPort{Name: "console-api", ContainerPort: 8082}) {
		t.Errorf("operator ports %v lack console-api", opc.Ports)
	}
	api := decode[corev1.Service](t, m.named(t, "Service", "tailnet-operator-console-api"))
	if !labels.SelectorFromSet(api.Spec.Selector).Matches(labels.Set(opDep.Spec.Template.Labels)) ||
		labels.SelectorFromSet(api.Spec.Selector).Matches(labels.Set(pod.Labels)) {
		t.Error("console API Service selects the wrong pods")
	}
	equal(t, "console API port", api.Spec.Ports, []corev1.ServicePort{{Name: "console-api", Port: 8082, TargetPort: intstr.FromString("console-api")}})
	if api.Labels["app.kubernetes.io/name"] == "tailnet-operator" {
		t.Error("the ServiceMonitor would select the console API Service")
	}
	apiRole := decode[rbacv1.ClusterRole](t, m.named(t, "ClusterRole", "tailnet-operator-console-api"))
	equal(t, "console API rules", apiRole.Rules, []rbacv1.PolicyRule{{APIGroups: []string{"authentication.k8s.io"},
		Resources: []string{"tokenreviews"}, Verbs: []string{"create"}}})
	apiBinding := decode[rbacv1.ClusterRoleBinding](t, m.named(t, "ClusterRoleBinding", "tailnet-operator-console-api"))
	equal(t, "console API binding", apiBinding.Subjects, []rbacv1.Subject{{Kind: "ServiceAccount", Name: opDep.Spec.Template.Spec.ServiceAccountName, Namespace: releaseNamespace}})
	equal(t, "console API binding role", apiBinding.RoleRef.Name, "tailnet-operator-console-api")
}

func TestConsoleAccessManagement(t *testing.T) {
	// Off (the default): no write right, no audit objects, no audit env, no fsGroup.
	off := decode[appsv1.Deployment](t, render(t, consoleValues).named(t, "Deployment", "tailnet-operator-console")).Spec.Template.Spec
	if off.SecurityContext.FSGroup != nil {
		t.Error("read-only console sets fsGroup")
	}
	for _, e := range off.Containers[0].Env {
		if strings.HasPrefix(e.Name, "CONSOLE_AUDIT") || e.Name == "POD_NAMESPACE" || e.Name == "CONSOLE_FOUR_EYES" || e.Name == "CONSOLE_RETENTION_DAYS" {
			t.Errorf("read-only console has %s", e.Name)
		}
	}
	if len(off.Containers[0].Ports) != 1 {
		t.Errorf("read-only console ports %+v", off.Containers[0].Ports)
	}
	for _, obj := range render(t, consoleValues+"monitoring: {serviceMonitor: {enabled: true}}\n") {
		if obj.Kind == "ServiceMonitor" && obj.Metadata.Name != "tailnet-operator" {
			t.Errorf("read-only console renders %s", obj.Metadata.Name)
		}
	}

	m := render(t, consoleValues+"  accessManagement: {enabled: true}\n")
	var got []string
	for _, obj := range m {
		if obj.Metadata.Labels["app.kubernetes.io/name"] == "tailnet-console" {
			got = append(got, obj.Kind+"/"+obj.Metadata.Name)
		}
	}
	const audit = "tailnet-operator-console-audit"
	equal(t, "console objects", got, []string{"ServiceAccount/tailnet-operator-console", "ConfigMap/" + audit, "PersistentVolumeClaim/" + audit,
		"ClusterRole/tailnet-operator-console", "ClusterRoleBinding/tailnet-operator-console", "Role/" + audit,
		"RoleBinding/" + audit, "Service/tailnet-operator-console", "Deployment/tailnet-operator-console"})
	role := decode[rbacv1.ClusterRole](t, m.named(t, "ClusterRole", "tailnet-operator-console"))
	equal(t, "console rules", role.Rules, []rbacv1.PolicyRule{
		{APIGroups: []string{"tsunaro.io"}, Resources: []string{"tailnets", "tailnetingresses", "tailnetegresses", "tailnetsites", "tailnetgrants"}, Verbs: []string{"get", "list", "watch"}},
		{APIGroups: []string{"tsunaro.io"}, Resources: []string{"tailnetgrants"}, Verbs: []string{"create", "update", "patch"}},
		{APIGroups: []string{"tsunaro.io"}, Resources: []string{"tailnetaccessrequests"}, Verbs: []string{"get", "list", "watch", "create"}},
		{APIGroups: []string{"tsunaro.io"}, Resources: []string{"tailnetaccessrequests/status"}, Verbs: []string{"update", "patch"}},
		{APIGroups: []string{"tsunaro.io"}, Resources: []string{"tailnetgrants", "tailnetaccessrequests"}, Verbs: []string{"delete"}}})
	// Without a retention the console deletes nothing and gets no delete right.
	noDelete := decode[rbacv1.ClusterRole](t, render(t, consoleValues+"  accessManagement: {enabled: true, retentionDays: 0}\n").named(t, "ClusterRole", "tailnet-operator-console"))
	equal(t, "console rules without retention", noDelete.Rules, role.Rules[:4])
	for _, bad := range []string{"-1", "3651", "1.5", `"30"`} {
		if _, err := helmTemplate(t, consoleValues+"  accessManagement: {enabled: true, retentionDays: "+bad+"}\n"); err == nil {
			t.Errorf("retentionDays %s accepted", bad)
		}
	}
	// The limits of a person's requests and those over everybody reach the console as set;
	// 0 switches a limit off.
	for values, want := range map[string][4]string{
		"": {"15", "3", "150", "30"},
		", requestLimits: {open: 0, per15Minutes: 20, openTotal: 500, per15MinutesTotal: 0}": {"0", "20", "500", "0"},
	} {
		dep := decode[appsv1.Deployment](t, render(t, consoleValues+"  accessManagement: {enabled: true"+values+"}\n").named(t, "Deployment", "tailnet-operator-console"))
		c := dep.Spec.Template.Spec.Containers[0]
		equal(t, "open requests with"+values, envVar(t, c, "CONSOLE_REQUEST_LIMIT_OPEN").Value, want[0])
		equal(t, "requests in 15 minutes with"+values, envVar(t, c, "CONSOLE_REQUEST_LIMIT_PER_15M").Value, want[1])
		equal(t, "open requests of everybody with"+values, envVar(t, c, "CONSOLE_REQUEST_LIMIT_OPEN_TOTAL").Value, want[2])
		equal(t, "requests of everybody in 15 minutes with"+values, envVar(t, c, "CONSOLE_REQUEST_LIMIT_PER_15M_TOTAL").Value, want[3])
	}
	for _, bad := range []string{"{open: -1}", "{open: 1001}", "{per15Minutes: 1.5}", `{per15Minutes: "3"}`, "{perHour: 3}",
		"{openTotal: -1}", "{openTotal: 100001}", `{per15MinutesTotal: "30"}`} {
		if _, err := helmTemplate(t, consoleValues+"  accessManagement: {enabled: true, requestLimits: "+bad+"}\n"); err == nil {
			t.Errorf("requestLimits %s accepted", bad)
		}
	}
	anchorRole := decode[rbacv1.Role](t, m.named(t, "Role", audit))
	equal(t, "anchor rules", anchorRole.Rules, []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"configmaps"},
		ResourceNames: []string{audit}, Verbs: []string{"get", "update", "patch"}}})
	equal(t, "anchor role namespace", anchorRole.Namespace, releaseNamespace)
	binding := decode[rbacv1.RoleBinding](t, m.named(t, "RoleBinding", audit))
	equal(t, "anchor binding", binding.Subjects, []rbacv1.Subject{{Kind: "ServiceAccount", Name: "tailnet-operator-console", Namespace: releaseNamespace}})
	equal(t, "anchor binding role", binding.RoleRef, rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: audit})

	pvc := decode[corev1.PersistentVolumeClaim](t, m.named(t, "PersistentVolumeClaim", audit))
	equal(t, "audit volume keep", pvc.Annotations["helm.sh/resource-policy"], "keep")
	equal(t, "audit volume modes", pvc.Spec.AccessModes, []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce})
	equal(t, "audit volume size", pvc.Spec.Resources.Requests.Storage().String(), "1Gi")
	if pvc.Spec.StorageClassName != nil {
		t.Errorf("audit volume storage class %q, want the default", *pvc.Spec.StorageClassName)
	}
	cm := decode[corev1.ConfigMap](t, m.named(t, "ConfigMap", audit))
	if cm.Data != nil || cm.Annotations["helm.sh/resource-policy"] != "keep" || cm.Annotations["helm.toolkit.fluxcd.io/driftDetection"] != "disabled" {
		t.Errorf("anchor ConfigMap %+v", cm)
	}

	pod := decode[appsv1.Deployment](t, m.named(t, "Deployment", "tailnet-operator-console")).Spec.Template.Spec
	c := pod.Containers[0]
	equal(t, "audit dir", envVar(t, c, "CONSOLE_AUDIT_DIR").Value, "/var/lib/tsunaro-console")
	equal(t, "audit anchor", envVar(t, c, "CONSOLE_AUDIT_ANCHOR").Value, audit)
	equal(t, "pod namespace", envVar(t, c, "POD_NAMESPACE").ValueFrom, &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.namespace"}})
	equal(t, "four-eyes off", envVar(t, c, "CONSOLE_FOUR_EYES").Value, "false")
	equal(t, "retention", envVar(t, c, "CONSOLE_RETENTION_DAYS").Value, "30")
	equal(t, "console ports", c.Ports, []corev1.ContainerPort{{Name: "http", ContainerPort: 8080}, {Name: "metrics", ContainerPort: 8081}})
	svc := decode[corev1.Service](t, m.named(t, "Service", "tailnet-operator-console"))
	equal(t, "console service ports", len(svc.Spec.Ports), 2)
	if p := svc.Spec.Ports[1]; p.Name != "metrics" || p.Port != 8081 || p.TargetPort.String() != "metrics" {
		t.Errorf("metrics service port %+v", p)
	}
	if !slices.ContainsFunc(c.VolumeMounts, func(v corev1.VolumeMount) bool {
		return reflect.DeepEqual(v, corev1.VolumeMount{Name: "audit", MountPath: "/var/lib/tsunaro-console"})
	}) {
		t.Errorf("mounts %+v", c.VolumeMounts)
	}
	if !slices.ContainsFunc(pod.Volumes, func(v corev1.Volume) bool {
		return v.Name == "audit" && v.PersistentVolumeClaim != nil && v.PersistentVolumeClaim.ClaimName == audit
	}) {
		t.Errorf("volumes %+v", pod.Volumes)
	}
	if sc := pod.SecurityContext; sc.FSGroup == nil || *sc.FSGroup != 65532 || sc.RunAsUser == nil || *sc.RunAsUser != 65532 ||
		sc.FSGroupChangePolicy == nil || *sc.FSGroupChangePolicy != corev1.FSGroupChangeOnRootMismatch {
		t.Errorf("pod security context %+v", sc)
	}

	// An existing claim replaces the chart's; a storage class is passed through.
	m = render(t, consoleValues+"  accessManagement: {enabled: true, audit: {existingClaim: restored-audit, storageClassName: fast}}\n")
	for _, obj := range m {
		if obj.Kind == "PersistentVolumeClaim" {
			t.Errorf("existingClaim still renders %s", obj.Metadata.Name)
		}
	}
	pod = decode[appsv1.Deployment](t, m.named(t, "Deployment", "tailnet-operator-console")).Spec.Template.Spec
	if !slices.ContainsFunc(pod.Volumes, func(v corev1.Volume) bool {
		return v.Name == "audit" && v.PersistentVolumeClaim != nil && v.PersistentVolumeClaim.ClaimName == "restored-audit"
	}) {
		t.Errorf("volumes with existingClaim %+v", pod.Volumes)
	}
	m = render(t, consoleValues+"  accessManagement: {enabled: true, audit: {storageClassName: fast, size: 5Gi}}\n")
	pvc = decode[corev1.PersistentVolumeClaim](t, m.named(t, "PersistentVolumeClaim", audit))
	if pvc.Spec.StorageClassName == nil || *pvc.Spec.StorageClassName != "fast" || pvc.Spec.Resources.Requests.Storage().String() != "5Gi" {
		t.Errorf("audit volume %+v", pvc.Spec)
	}
	if _, err := helmTemplate(t, consoleValues+"  accessManagement: {enabled: true, audit: {size: 1G}}\n"); err == nil {
		t.Error("audit size 1G accepted")
	}

	m = render(t, consoleValues+"  accessManagement: {enabled: true, fourEyes: true}\nmonitoring: {serviceMonitor: {enabled: true, labels: {prometheus: site}}}\n")
	pod = decode[appsv1.Deployment](t, m.named(t, "Deployment", "tailnet-operator-console")).Spec.Template.Spec
	equal(t, "four-eyes on", envVar(t, pod.Containers[0], "CONSOLE_FOUR_EYES").Value, "true")
	// The console's ServiceMonitor scrapes only the console; the operator's does not select it.
	sm := decode[struct {
		Metadata metav1.ObjectMeta `json:"metadata"`
		Spec     struct {
			Selector  metav1.LabelSelector `json:"selector"`
			Endpoints []struct {
				Port string `json:"port"`
			} `json:"endpoints"`
		} `json:"spec"`
	}](t, m.named(t, "ServiceMonitor", "tailnet-operator-console"))
	consoleSvc := decode[corev1.Service](t, m.named(t, "Service", "tailnet-operator-console"))
	opSvc := decode[corev1.Service](t, m.named(t, "Service", "tailnet-operator-metrics"))
	if !matches(t, sm.Spec.Selector, consoleSvc.Labels) || matches(t, sm.Spec.Selector, opSvc.Labels) || len(sm.Spec.Endpoints) != 1 ||
		sm.Spec.Endpoints[0].Port != "metrics" || sm.Metadata.Labels["prometheus"] != "site" {
		t.Errorf("console ServiceMonitor %+v", sm)
	}
	opSM := decode[struct {
		Spec struct {
			Selector metav1.LabelSelector `json:"selector"`
		} `json:"spec"`
	}](t, m.named(t, "ServiceMonitor", "tailnet-operator"))
	if matches(t, opSM.Spec.Selector, consoleSvc.Labels) {
		t.Error("operator ServiceMonitor selects the console")
	}
}

// The two write paths of the console API cost the operator two permissions and an env flag; all
// three appear only with access management. A spoke hands out the gateway rights separately.
func TestConsoleSpokesAndGateways(t *testing.T) {
	verbs := func(m manifests) (tailnets, pods []string) {
		t.Helper()
		for _, rule := range decode[rbacv1.ClusterRole](t, m.named(t, "ClusterRole", "tailnet-operator-crds")).Rules {
			if slices.Equal(rule.Resources, []string{"tailnets"}) {
				tailnets = rule.Verbs
			}
		}
		for _, rule := range decode[rbacv1.Role](t, m.named(t, "Role", "tailnet-operator")).Rules {
			if slices.Equal(rule.Resources, []string{"pods"}) {
				pods = rule.Verbs
			}
		}
		return tailnets, pods
	}
	read := []string{"get", "list", "watch"}
	for _, tc := range []struct{ what, values, actions string }{
		{"default", "", ""},
		{"read-only console", consoleValues, "false"},
	} {
		m := render(t, tc.values)
		tailnets, pods := verbs(m)
		equal(t, tc.what+" tailnets verbs", tailnets, read)
		equal(t, tc.what+" pods verbs", pods, read)
		dep, _ := operator(t, m)
		c := dep.Spec.Template.Spec.Containers[0]
		if tc.actions == "" {
			for _, e := range c.Env {
				if e.Name == "CONSOLE_API_ACTIONS" || e.Name == "CONSOLE_API_FOUR_EYES" {
					t.Errorf("the operator has %s without a console", e.Name)
				}
			}
			continue
		}
		equal(t, tc.what+" actions", envVar(t, c, "CONSOLE_API_ACTIONS").Value, tc.actions)
		equal(t, tc.what+" four eyes", envVar(t, c, "CONSOLE_API_FOUR_EYES").Value, "false")
	}
	m := render(t, consoleValues+"  accessManagement: {enabled: true}\n")
	tailnets, pods := verbs(m)
	equal(t, "tailnets verbs with access management", tailnets, append(slices.Clone(read), "patch"))
	equal(t, "pods verbs with access management", pods, append(slices.Clone(read), "delete"))
	dep, _ := operator(t, m)
	equal(t, "actions", envVar(t, dep.Spec.Template.Spec.Containers[0], "CONSOLE_API_ACTIONS").Value, "true")
	equal(t, "four eyes", envVar(t, dep.Spec.Template.Spec.Containers[0], "CONSOLE_API_FOUR_EYES").Value, "false")
	// Four-eyes approval reaches the operator only with access management: without it the
	// console has no approvals to give.
	for values, want := range map[string]string{
		"  accessManagement: {enabled: true, fourEyes: true}\n":  "true",
		"  accessManagement: {enabled: false, fourEyes: true}\n": "false",
	} {
		dep, _ := operator(t, render(t, consoleValues+values))
		equal(t, "four eyes with"+values, envVar(t, dep.Spec.Template.Spec.Containers[0], "CONSOLE_API_FOUR_EYES").Value, want)
	}

	// On a spoke, the fragment reader sees gateways only where the chart names them, and may
	// delete exactly those gateways' Pods.
	const reader = "policy:\n  fragmentReader:\n    enabled: true\n    configMaps: [prod-2-policy-fragment]\n"
	plain := render(t, reader)
	for _, obj := range plain {
		if strings.HasSuffix(obj.Metadata.Name, "-fragment-reader-gateways") {
			t.Errorf("a reader without restartGateways renders %s/%s", obj.Kind, obj.Metadata.Name)
		}
	}
	equal(t, "reader rules", decode[rbacv1.Role](t, plain.named(t, "Role", "tailnet-operator-fragment-reader")).Rules,
		[]rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"configmaps"},
			ResourceNames: []string{"prod-2-policy-fragment"}, Verbs: []string{"get", "list", "watch"}}})

	withGateways := render(t, reader+"    restartGateways: [site-gw, edge-gw]\n")
	equal(t, "reader rules with restartGateways",
		decode[rbacv1.Role](t, withGateways.named(t, "Role", "tailnet-operator-fragment-reader")).Rules[1],
		rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"pods"},
			ResourceNames: []string{"edge-gw-0", "site-gw-0"}, Verbs: []string{"get", "delete"}})
	const gateways = "tailnet-operator-fragment-reader-gateways"
	equal(t, "reader gateway rules", decode[rbacv1.ClusterRole](t, withGateways.named(t, "ClusterRole", gateways)).Rules,
		[]rbacv1.PolicyRule{{APIGroups: []string{"tsunaro.io"}, Resources: []string{"tailnetgateways"}, Verbs: []string{"get", "list", "watch"}}})
	binding := decode[rbacv1.ClusterRoleBinding](t, withGateways.named(t, "ClusterRoleBinding", gateways))
	equal(t, "reader gateway binding", binding.Subjects,
		[]rbacv1.Subject{{Kind: "ServiceAccount", Name: "tailnet-operator-fragment-reader", Namespace: releaseNamespace}})
	for _, bad := range []string{"[Site-GW]", "[site_gw]", `[""]`} {
		if _, err := helmTemplate(t, reader+"    restartGateways: "+bad+"\n"); err == nil {
			t.Errorf("restartGateways %s accepted", bad)
		}
	}

	// The reader may write a ConfigMap only where the chart names it, and never create one.
	withRoutes := decode[rbacv1.Role](t, render(t, reader+"    routeConfigMaps: [site-hub-routes, edge-hub-routes]\n").
		named(t, "Role", "tailnet-operator-fragment-reader")).Rules
	equal(t, "reader rules with routeConfigMaps", withRoutes[len(withRoutes)-1],
		rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"configmaps"},
			ResourceNames: []string{"edge-hub-routes", "site-hub-routes"}, Verbs: []string{"get", "update"}})
	if _, err := helmTemplate(t, reader+"    routeConfigMaps: [Site_Routes]\n"); err == nil {
		t.Error("routeConfigMaps [Site_Routes] accepted")
	}
}

func TestConsoleNetworkPolicy(t *testing.T) {
	const isolation = "networkPolicy:\n  enabled: true\n  kubeAPICIDRs: [10.96.0.1/32]\n  headscaleCIDRs: [192.0.2.1/32]\n"
	values := consoleValues + "  networkPolicy: {idpCIDRs: [203.0.113.10/32]}\n" + isolation
	m := render(t, values)
	opDep, _ := operator(t, m)
	console := decode[appsv1.Deployment](t, m.named(t, "Deployment", "tailnet-operator-console")).Spec.Template.Labels
	np := decode[networkingv1.NetworkPolicy](t, m.named(t, "NetworkPolicy", "tailnet-operator-console"))
	if !matches(t, np.Spec.PodSelector, console) || matches(t, np.Spec.PodSelector, opDep.Spec.Template.Labels) {
		t.Error("console NetworkPolicy selects the wrong pods")
	}
	tcp := corev1.ProtocolTCP
	port := func(p int) networkingv1.NetworkPolicyPort {
		v := intstr.FromInt32(int32(p))
		return networkingv1.NetworkPolicyPort{Protocol: &tcp, Port: &v}
	}
	equal(t, "console ingress", np.Spec.Ingress, []networkingv1.NetworkPolicyIngressRule{{Ports: []networkingv1.NetworkPolicyPort{port(8080)},
		From: []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app.kubernetes.io/name": "tailnet-ingress"}}}}}})
	if len(np.Spec.Egress) != 4 {
		t.Fatalf("console egress = %+v", np.Spec.Egress)
	}
	if op := np.Spec.Egress[2]; len(op.To) != 1 || !matches(t, *op.To[0].PodSelector, opDep.Spec.Template.Labels) || !reflect.DeepEqual(op.Ports, []networkingv1.NetworkPolicyPort{port(8082)}) {
		t.Errorf("console egress to the operator = %+v", op)
	}
	equal(t, "console egress to the IdP", np.Spec.Egress[3], networkingv1.NetworkPolicyEgressRule{Ports: []networkingv1.NetworkPolicyPort{port(443)},
		To: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "203.0.113.10/32"}}}})
	opNP := decode[networkingv1.NetworkPolicy](t, m.named(t, "NetworkPolicy", "tailnet-operator"))
	if len(opNP.Spec.Ingress) != 1 || !reflect.DeepEqual(opNP.Spec.Ingress[0].Ports, []networkingv1.NetworkPolicyPort{port(8082)}) ||
		!matches(t, *opNP.Spec.Ingress[0].From[0].PodSelector, console) {
		t.Errorf("operator ingress from the console = %+v", opNP.Spec.Ingress)
	}

	m = render(t, values+"  provider: cilium\n")
	cnp := decode[ciliumPolicy](t, m.named(t, "CiliumNetworkPolicy", "tailnet-operator-console"))
	if !matches(t, cnp.Spec.EndpointSelector, console) || len(cnp.Spec.Ingress) != 2 || len(cnp.Spec.Egress) != 4 {
		t.Fatalf("console CiliumNetworkPolicy = %+v", cnp.Spec)
	}
	// Console ingress: the ingress agent (release namespace) and the node's probes, on 8080 only.
	if in := cnp.Spec.Ingress[0]; len(in.FromEndpoints) != 1 || in.FromEndpoints[0].MatchLabels["app.kubernetes.io/name"] != "tailnet-ingress" ||
		len(in.FromEndpoints[0].MatchExpressions) != 0 || !slices.Equal(cnp.ingressPorts(0), []string{"8080/TCP"}) {
		t.Errorf("console ingress from the agent = %+v", in)
	}
	if !slices.Equal(cnp.Spec.Ingress[1].FromEntities, []string{"host"}) || !slices.Equal(cnp.ingressPorts(1), []string{"8080/TCP"}) {
		t.Errorf("console ingress for probes = %+v", cnp.Spec.Ingress[1])
	}
	// Operator ingress with the console: only the console on 8082; metrics and health stay open.
	op := decode[ciliumPolicy](t, m.named(t, "CiliumNetworkPolicy", "tailnet-operator"))
	if len(op.Spec.Ingress) != 2 || len(op.Spec.Ingress[0].FromEndpoints) != 1 || !matches(t, op.Spec.Ingress[0].FromEndpoints[0], console) ||
		matches(t, op.Spec.Ingress[0].FromEndpoints[0], opDep.Spec.Template.Labels) || !slices.Equal(op.ingressPorts(0), []string{"8082/TCP"}) ||
		!slices.Equal(op.Spec.Ingress[1].FromEntities, []string{"all"}) || !slices.Equal(op.ingressPorts(1), []string{"8080/TCP", "8081/TCP"}) {
		t.Errorf("operator cilium ingress = %+v", op.Spec.Ingress)
	}
	ports := map[string]bool{}
	for i := range op.Spec.Ingress {
		for _, p := range op.ingressPorts(i) {
			ports[p] = true
		}
	}
	for _, c := range opDep.Spec.Template.Spec.Containers[0].Ports {
		if !ports[fmt.Sprintf("%d/TCP", c.ContainerPort)] {
			t.Errorf("operator port %s (%d) has no cilium ingress rule", c.Name, c.ContainerPort)
		}
	}
	// Access management opens the console's metrics port: to metricsPeers, under cilium to all.
	am := consoleValues + "  accessManagement: {enabled: true}\n  networkPolicy: {idpCIDRs: [203.0.113.10/32]}\n" + isolation +
		"  metricsPeers: [{podSelector: {matchLabels: {app: prometheus}}}]\n"
	amNP := decode[networkingv1.NetworkPolicy](t, render(t, am).named(t, "NetworkPolicy", "tailnet-operator-console"))
	if len(amNP.Spec.Ingress) != 2 || !reflect.DeepEqual(amNP.Spec.Ingress[1].Ports, []networkingv1.NetworkPolicyPort{port(8081)}) ||
		amNP.Spec.Ingress[1].From[0].PodSelector.MatchLabels["app"] != "prometheus" {
		t.Errorf("console metrics ingress = %+v", amNP.Spec.Ingress)
	}
	amCNP := decode[ciliumPolicy](t, render(t, am+"  provider: cilium\n").named(t, "CiliumNetworkPolicy", "tailnet-operator-console"))
	if len(amCNP.Spec.Ingress) != 3 || !slices.Equal(amCNP.Spec.Ingress[2].FromEntities, []string{"all"}) || !slices.Equal(amCNP.ingressPorts(2), []string{"8081/TCP"}) {
		t.Errorf("console cilium metrics ingress = %+v", amCNP.Spec.Ingress)
	}
	ipBlock := consoleValues + "  networkPolicy: {idpCIDRs: [203.0.113.10/32], ingressPeers: [{ipBlock: {cidr: 10.0.0.0/8}}]}\n" + isolation
	if _, err := helmTemplate(t, ipBlock+"  provider: cilium\n"); err == nil || !strings.Contains(err.Error(), "ipBlock") {
		t.Errorf("ipBlock ingress peer under cilium: %v", err)
	}
	e := cnp.Spec.Egress
	if !slices.Equal(e[0].ToEntities, []string{"kube-apiserver"}) || !matches(t, e[2].ToEndpoints[0], opDep.Spec.Template.Labels) ||
		e[2].ToPorts[0].Ports[0].Port != "8082" || !slices.Equal(e[3].ToCIDR, []string{"203.0.113.10/32"}) || e[3].ToPorts[0].Ports[0].Port != "443" {
		t.Errorf("console cilium egress = %+v", e)
	}
	for _, obj := range m {
		if obj.Kind == "NetworkPolicy" {
			t.Error("provider cilium must not render a NetworkPolicy")
		}
	}

	if _, err := helmTemplate(t, consoleValues+isolation); err == nil ||
		!strings.Contains(err.Error(), "console.networkPolicy.idpCIDRs") {
		t.Errorf("missing idpCIDRs: %v", err)
	}
}

func TestConsoleInvalidValues(t *testing.T) {
	for name, tc := range map[string]struct{ set, diagnostic string }{
		"no URL":           {"url: ''", "console.url"},
		"http URL":         {"url: http://console.example", "url"},
		"URL with path":    {"url: https://console.example/console", "url"},
		"no issuer":        {"oidc: {issuer: ''}", "console.oidc.issuer"},
		"http issuer":      {"oidc: {issuer: http://id.example}", "issuer"},
		"no client ID":     {"oidc: {clientID: ''}", "console.oidc.clientID"},
		"no secret name":   {"oidc: {clientSecretRef: {name: ''}}", "console.oidc.clientSecretRef.name"},
		"no admin group":   {"oidc: {adminGroup: ''}", "console.oidc.adminGroup"},
		"no openid scope":  {"oidc: {scopes: [profile]}", "scopes"},
		"unknown field":    {"replicas: 2", "replicas"},
		"bad secret name":  {"oidc: {clientSecretRef: {name: Bad_Name}}", "name"},
		"scope with space": {"oidc: {scopes: [openid, 'a b']}", "scopes"},
	} {
		t.Run(name, func(t *testing.T) {
			var base map[string]any
			var patch map[string]any
			if err := yaml.Unmarshal([]byte(consoleValues), &base); err != nil {
				t.Fatal(err)
			}
			if err := yaml.Unmarshal([]byte(tc.set), &patch); err != nil {
				t.Fatal(err)
			}
			mergeValues(base["console"].(map[string]any), patch)
			values, _ := yaml.Marshal(base)
			_, err := helmTemplate(t, string(values))
			if err == nil {
				t.Fatalf("helm template accepted:\n%s", values)
			}
			if !strings.Contains(err.Error(), tc.diagnostic) {
				t.Errorf("failure should identify %q: %v", tc.diagnostic, err)
			}
		})
	}
}

func mergeValues(dst, src map[string]any) {
	for k, v := range src {
		if sub, ok := v.(map[string]any); ok {
			if d, ok := dst[k].(map[string]any); ok {
				mergeValues(d, sub)
				continue
			}
		}
		dst[k] = v
	}
}
