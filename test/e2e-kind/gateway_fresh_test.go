//go:build e2e_kind

package e2ekind

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	"tsunaro.io/tailnet-operator/internal/controller"
	"tsunaro.io/tailnet-operator/internal/gateway"
	"tsunaro.io/tailnet-operator/internal/headscale"
	operatormetrics "tsunaro.io/tailnet-operator/internal/metrics"
	probe "tsunaro.io/tailnet-operator/test/internal/gatewayprobe"
	"tsunaro.io/tailnet-operator/test/internal/kindfixture"
)

//go:embed gateway-images.json
var gatewayImageLock []byte

func gatewayFixtureImages(t *testing.T) map[string]string {
	t.Helper()
	root := os.Getenv("E2E_KIND_NET_EVIDENCE")
	var lock struct {
		Images map[string]struct {
			Repository string            `json:"repository"`
			Platforms  map[string]string `json:"platforms"`
		} `json:"images"`
	}
	var report struct {
		Architecture string `json:"architecture"`
		Images       map[string]struct {
			Reference string `json:"reference"`
		} `json:"images"`
	}
	read := func(name string, dst any) {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(root, name))
		if err != nil || len(b) > 1<<20 || json.Unmarshal(b, dst) != nil {
			t.Fatal("gateway image evidence unavailable")
		}
	}
	if json.Unmarshal(gatewayImageLock, &lock) != nil {
		t.Fatal("gateway image lock invalid")
	}
	read("gateway-assets.json", &report)
	if report.Architecture != runtime.GOARCH || len(report.Images) != 2 {
		t.Fatal("gateway image platform mismatch")
	}
	images := make(map[string]string)
	for _, role := range []string{"tailscale", "coredns"} {
		pin := lock.Images[role]
		ref := pin.Repository + "@" + pin.Platforms[runtime.GOARCH]
		if pin.Platforms[runtime.GOARCH] == "" || report.Images[role].Reference != ref {
			t.Fatal("gateway image pin mismatch")
		}
		var verified struct {
			Pinned  bool `json:"pinnedConfigAndReference"`
			Aliases bool `json:"allCRIReferencesExistLiterally"`
		}
		read("gateway-"+role+"-import-verified.json", &verified)
		if !verified.Pinned || !verified.Aliases {
			t.Fatal("gateway image import not verified")
		}
		images[role] = ref
	}
	return images
}

func verifiedGatewayImageIDs(ref, config, actualConfig string, digests []string) ([]string, bool) {
	if config == "" || config != actualConfig || len(digests) == 0 || len(digests) > 8 || !slices.Contains(digests, ref) {
		return nil, false
	}
	repo, _, found := strings.Cut(ref, "@")
	if !found {
		return nil, false
	}
	pattern := regexp.MustCompile(`^` + regexp.QuoteMeta(repo) + `@sha256:[0-9a-f]{64}$`)
	seen := map[string]bool{}
	for _, digest := range digests {
		if seen[digest] || !pattern.MatchString(digest) {
			return nil, false
		}
		seen[digest] = true
	}
	return slices.Clone(digests), true
}

func gatewayFixtureImageIDs(t *testing.T, images map[string]string) map[string][]string {
	t.Helper()
	root := os.Getenv("E2E_KIND_NET_EVIDENCE")
	read := func(name string, dst any) {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(root, name))
		if err != nil || len(b) > 1<<20 || json.Unmarshal(b, dst) != nil {
			t.Fatal("gateway CRI identity evidence unavailable")
		}
	}
	var report struct {
		Images map[string]struct {
			Config string `json:"configDigest"`
		} `json:"images"`
	}
	read("gateway-assets.json", &report)
	out := map[string][]string{}
	for _, role := range []string{"tailscale", "coredns"} {
		var cri struct {
			Status struct {
				ID      string   `json:"id"`
				Digests []string `json:"repoDigests"`
			} `json:"status"`
		}
		read("gateway-"+role+"-cri-image.json", &cri)
		ids, ok := verifiedGatewayImageIDs(images[role], report.Images[role].Config, cri.Status.ID, cri.Status.Digests)
		if !ok {
			t.Fatal("gateway runtime image aliases are not config-bound")
		}
		out[role] = ids
	}
	if agent, ok := images["flow-enforcer"]; ok {
		out["flow-enforcer"] = agentImageIDs(t, agent)
	}
	return out
}

// agentImageIDs binds the agent image that the runner loaded to the locally built archive and
// returns the digests the runtime may report for it.
func agentImageIDs(t *testing.T, agentImage string) []string {
	t.Helper()
	root := os.Getenv("E2E_KIND_NET_EVIDENCE")
	var local []struct {
		ID string `json:"Id"`
	}
	var cri struct {
		Status struct {
			ID      string   `json:"id"`
			Tags    []string `json:"repoTags"`
			Digests []string `json:"repoDigests"`
		} `json:"status"`
	}
	lb, le := os.ReadFile(filepath.Join(root, "agent-image.json"))
	cb, ce := os.ReadFile(filepath.Join(root, "agent-cri-image.json"))
	if le != nil || ce != nil || json.Unmarshal(lb, &local) != nil || json.Unmarshal(cb, &cri) != nil || len(local) != 1 ||
		cri.Status.ID != "sha256:"+strings.TrimPrefix(local[0].ID, "sha256:") || !slices.Contains(cri.Status.Tags, agentImage) ||
		len(cri.Status.Digests) == 0 || len(cri.Status.Digests) > 8 {
		t.Fatal("agent image identity for the flow enforcer differs")
	}
	return cri.Status.Digests
}

// Headscale CLI v0.29.7 uses encoding/json on protobuf structs: numeric IDs
// and snake_case fields. Kept for the unchanged independent forwarding proof.
func decodeGatewayCLINodes(b []byte) ([]headscale.Node, bool) {
	var rows []struct {
		ID              uint64   `json:"id"`
		MachineKey      string   `json:"machine_key"`
		NodeKey         string   `json:"node_key"`
		GivenName       string   `json:"given_name"`
		Online          bool     `json:"online"`
		IPAddresses     []string `json:"ip_addresses"`
		Tags            []string `json:"tags"`
		AvailableRoutes []string `json:"available_routes"`
		ApprovedRoutes  []string `json:"approved_routes"`
		PreAuthKey      *struct {
			ID        uint64 `json:"id"`
			Ephemeral bool   `json:"ephemeral"`
		} `json:"pre_auth_key"`
	}
	if len(b) == 0 || len(b) > 1<<20 || json.Unmarshal(b, &rows) != nil {
		return nil, false
	}
	out := make([]headscale.Node, 0, len(rows))
	for _, row := range rows {
		if row.ID == 0 {
			return nil, false
		}
		n := headscale.Node{ID: strconv.FormatUint(row.ID, 10), MachineKey: row.MachineKey, NodeKey: row.NodeKey, GivenName: row.GivenName, Online: row.Online, IPAddresses: row.IPAddresses, Tags: row.Tags, AvailableRoutes: row.AvailableRoutes, ApprovedRoutes: row.ApprovedRoutes}
		if row.PreAuthKey != nil {
			if row.PreAuthKey.ID == 0 {
				return nil, false
			}
			n.PreAuthKey = &headscale.NodeAuthKey{ID: strconv.FormatUint(row.PreAuthKey.ID, 10), Ephemeral: row.PreAuthKey.Ephemeral}
		}
		out = append(out, n)
	}
	return out, true
}

// This wrapper is test-only: production creates every resource. Only the
// StatefulSet payload receives the same fixture changes as the former
// manually created Pod — on Create and on every template rewrite (Update),
// like a mutating webhook would. Its admitted payload/UID is returned to the
// real writer and therefore covered by the production completion fingerprint.
type gatewayFixtureClient struct {
	client.Client
	gatewayName         string
	gatewayUID          types.UID
	publicCA, gateImage string
	// agentImage replaces the flow-enforcer image: admission does not accept the local tag of the
	// agent image that the runner loaded into the node.
	agentImage string
}

func (c *gatewayFixtureClient) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	if err := c.wire(obj); err != nil {
		return err
	}
	return c.Client.Create(ctx, obj, opts...)
}

func (c *gatewayFixtureClient) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	if err := c.wire(obj); err != nil {
		return err
	}
	return c.Client.Update(ctx, obj, opts...)
}

func (c *gatewayFixtureClient) wire(obj client.Object) error {
	sts, ok := obj.(*appsv1.StatefulSet)
	if !ok {
		return nil
	}
	if sts.Name != c.gatewayName || sts.Namespace != namespace || sts.Labels["tsunaro.io/gateway-uid"] != string(c.gatewayUID) {
		return fmt.Errorf("gateway fixture StatefulSet scope rejected")
	}
	p := &corev1.Pod{ObjectMeta: *sts.Spec.Template.ObjectMeta.DeepCopy(), Spec: *sts.Spec.Template.Spec.DeepCopy()}
	enforced := len(p.Spec.Containers) == 3 && p.Spec.Containers[2].Name == "flow-enforcer" && c.agentImage != ""
	if p.Spec.SecurityContext == nil || len(p.Spec.Containers) != 2 && !enforced || p.Spec.Containers[0].Name != "tailscale" || len(p.Spec.InitContainers) != 1 {
		return fmt.Errorf("gateway fixture Pod shape rejected")
	}
	if enforced {
		p.Spec.Containers[2].Image = c.agentImage
	}
	p.Spec.SecurityContext.Sysctls = []corev1.Sysctl{{Name: "net.ipv4.ip_forward", Value: "1"}}
	p.Spec.SecurityContext.FSGroup = ptr.To(int64(65532))
	p.Spec.TerminationGracePeriodSeconds = ptr.To(int64(1))
	for i := range p.Spec.Containers {
		p.Spec.Containers[i].ImagePullPolicy = corev1.PullNever
	}
	p.Spec.InitContainers[0].ImagePullPolicy = corev1.PullNever
	p.Spec.Containers[0].Env = append(p.Spec.Containers[0].Env, corev1.EnvVar{Name: "SSL_CERT_FILE", Value: "/control-ca/ca.pem"}, corev1.EnvVar{Name: "TS_NO_LOGS_NO_SUPPORT", Value: "1"})
	p.Spec.Containers[0].VolumeMounts = append(p.Spec.Containers[0].VolumeMounts, corev1.VolumeMount{Name: "control-ca", MountPath: "/control-ca", ReadOnly: true})
	p.Spec.Volumes = append(p.Spec.Volumes, fixtureConfigVolume("control-ca", c.publicCA))
	if err := kindfixture.AddGatewayNetworkGate(p, c.gateImage); err != nil {
		return fmt.Errorf("gateway fixture startup wiring rejected")
	}
	sts.Spec.Template.Spec = p.Spec
	return nil
}

// Loopback HTTP is a test-only trust bridge for the unmodified production REST
// client. The upstream HTTPS connection verifies the public fixture CA and DNS
// identity; no global transport, system trust, or insecure TLS is used.
func gatewayFixtureAPI(t *testing.T, ctx context.Context, pf *httpPeerFixture) string {
	t.Helper()
	raw, err := clientcmd.LoadFromFile(pf.f.config)
	if err != nil || validateConfig(raw, pf.f.cluster) != nil {
		t.Fatal("owned port-forward kubeconfig rejected")
	}
	current := &corev1.Pod{}
	if pf.f.kube.Get(ctx, client.ObjectKeyFromObject(pf.hs), current) != nil || current.UID != pf.hs.UID || current.DeletionTimestamp != nil {
		t.Fatal("owned Headscale Pod changed before port-forward")
	}
	forwardCtx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(forwardCtx, "kubectl", "--kubeconfig", pf.f.config, "--context", pf.f.context, "--request-timeout=0", "-n", namespace,
		"port-forward", "--address=127.0.0.1", "--pod-running-timeout=30s", "pod/"+pf.hs.Name, ":8443")
	cleanup, err := configureCommandLifecycle(cmd)
	if err != nil {
		t.Fatal("owned port-forward lifecycle unavailable")
	}
	t.Cleanup(cleanup)
	// No inherited proxies, alternate kubeconfigs or credential helpers.
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + pf.f.work, "TMPDIR=" + pf.f.work, "LANG=C.UTF-8"}
	cmd.Stderr = io.Discard
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal("owned port-forward output unavailable")
	}
	if cmd.Start() != nil {
		t.Fatal("owned port-forward start failed")
	}
	ready, done := make(chan string, 1), make(chan struct{})
	go func() {
		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 1024), 1024)
		if scanner.Scan() {
			if endpoint, ok := gatewayForwardEndpoint(scanner.Text()); ok {
				ready <- endpoint
			}
		}
		_, _ = io.Copy(io.Discard, stdout)
		_ = cmd.Wait()
		close(done)
	}()
	t.Cleanup(func() { cancel(); <-done })
	var endpoint string
	select {
	case endpoint = <-ready:
	case <-done:
		t.Fatal("owned port-forward failed")
	case <-time.After(30 * time.Second):
		t.Fatal("owned port-forward readiness timed out")
	case <-ctx.Done():
		t.Fatal("owned port-forward timed out")
	}
	upstream, _ := url.Parse(endpoint)
	proxy := gatewayFixtureProxy(t, upstream, pf.ca.PublicPEM())
	server := httptest.NewServer(proxy)
	t.Cleanup(server.Close)
	return server.URL
}

func gatewayForwardEndpoint(line string) (string, bool) {
	match := regexp.MustCompile(`^Forwarding from 127\.0\.0\.1:([0-9]+) -> 8443$`).FindStringSubmatch(line)
	if len(match) != 2 {
		return "", false
	}
	port, err := strconv.ParseUint(match[1], 10, 16)
	if err != nil || port == 0 {
		return "", false
	}
	return "https://127.0.0.1:" + strconv.FormatUint(port, 10), true
}

func gatewayFixtureProxy(t *testing.T, upstream *url.URL, publicCA []byte) *httputil.ReverseProxy {
	t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(publicCA) {
		t.Fatal("gateway fixture public CA rejected")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "fixture-headscale.tailnet-system.svc", MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 15 * time.Second}
	t.Cleanup(transport.CloseIdleConnections)
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	proxy.Transport = transport
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) {
		http.Error(w, "fixture control API unavailable", http.StatusBadGateway)
	}
	return proxy
}

type gatewayCompletionEvidence struct {
	StateUID types.UID                  `json:"stateUID"`
	Auth     gateway.GatewayAuthReceipt `json:"auth"`
	Routes   []string                   `json:"routes"`
	Objects  []struct {
		Kind string    `json:"kind"`
		Name string    `json:"name"`
		UID  types.UID `json:"uid"`
	} `json:"objects"`
}

func gatewayFixtureReceipt(completed, auth *corev1.ConfigMap, g *tnv1.TailnetGateway) (gatewayCompletionEvidence, bool) {
	var receipt gatewayCompletionEvidence
	for _, cm := range []*corev1.ConfigMap{completed, auth} {
		if cm == nil || cm.UID == "" || cm.Namespace != namespace || cm.Immutable == nil || !*cm.Immutable || cm.DeletionTimestamp != nil ||
			cm.Labels["tsunaro.io/gateway-uid"] != string(g.UID) || cm.Labels["app.kubernetes.io/managed-by"] != "tailnet-operator" {
			return receipt, false
		}
	}
	if completed.Name != g.Name+"-fresh" || auth.Name != g.Name+"-auth-receipt" || len(completed.Data["receipt.json"]) > 1<<20 ||
		json.Unmarshal([]byte(completed.Data["receipt.json"]), &receipt) != nil || receipt.StateUID == "" || len(receipt.Objects) != 10 ||
		receipt.Auth.SecretName != g.Name+"-auth" || receipt.Auth.UID == "" || receipt.Auth.Version == "" ||
		receipt.Auth.KeyID != auth.Data["keyID"] || string(receipt.Auth.UID) != auth.Data["secretUID"] ||
		receipt.Auth.SecretName != auth.Data["secretName"] || receipt.Auth.Version != auth.Data["secretVersion"] ||
		receipt.Auth.Expires.UTC().Format(time.RFC3339) != auth.Data["expires"] {
		return receipt, false
	}
	id, err := strconv.ParseUint(receipt.Auth.KeyID, 10, 64)
	if err != nil || id == 0 || !receipt.Auth.Expires.After(time.Now().Add(23*time.Hour)) || receipt.Auth.Expires.After(time.Now().Add(24*time.Hour+time.Minute)) {
		return receipt, false
	}
	for _, obj := range receipt.Objects {
		if obj.Kind == "ConfigMap" && obj.Name == auth.Name && obj.UID == auth.UID {
			return receipt, true
		}
	}
	return receipt, false
}

func (r gatewayCompletionEvidence) ownsStatefulSet(sts *appsv1.StatefulSet) bool {
	for _, obj := range r.Objects {
		if obj.Kind == "StatefulSet" && obj.Name == sts.Name && obj.UID != "" && obj.UID == sts.UID {
			return true
		}
	}
	return false
}

func TestGatewayFreshPod(t *testing.T) {
	if os.Getenv("E2E_KIND_HTTP_NETWORK_GATE") == "" {
		t.Skip("requires isolated gateway runner")
	}
	images := gatewayFixtureImages(t)
	pf := newPeerFixture(t, nil, "gateway-fresh")
	f := pf.f
	if rbacv1.AddToScheme(f.kube.Scheme()) != nil || policyv1.AddToScheme(f.kube.Scheme()) != nil {
		t.Fatal("gateway resource scheme unavailable")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
	defer cancel()
	dataPlane := newGatewayDataPlane(t, pf)
	create := func(obj client.Object) {
		t.Helper()
		if err := f.kube.Create(ctx, obj); err != nil {
			t.Fatalf("gateway fixture create failed (invalid=%t notFound=%t forbidden=%t noMatch=%t)", apierrors.IsInvalid(err), apierrors.IsNotFound(err), apierrors.IsForbidden(err), meta.IsNoMatchError(err))
		}
	}
	// Only the disposable API receives CRDs. The real gateway reconciler writes
	// the runtime and Kubernetes' StatefulSet controller creates both Pods.
	f.child(t, "", "kubectl", "--kubeconfig", f.config, "--context", f.context, "apply", "-f", "../../deploy/crds")
	for _, resource := range []string{"tailnets", "tailnetgateways"} {
		f.child(t, "", "kubectl", "--kubeconfig", f.config, "--context", f.context, "wait", "--for=condition=Established", "--timeout=30s", "crd/"+resource+".tsunaro.io")
	}
	apiURL := gatewayFixtureAPI(t, ctx, pf)
	tn := &tnv1.Tailnet{ObjectMeta: metav1.ObjectMeta{Name: "gateway-fixture"}, Spec: tnv1.TailnetSpec{Server: "https://fixture-headscale.tailnet-system.svc:8443", APIURL: apiURL, APISecretRef: &tnv1.SecretKeyRef{Name: "unused-bootstrap"}, APIKeyLifetime: metav1.Duration{Duration: 24 * time.Hour}, DNS: tnv1.DNSSpec{HostsConfigMap: "gateway-hosts"}}}
	create(tn)
	var apiKey string
	if json.Unmarshal(pf.cli("apikeys", "create", "--expiration", "1h", "--output", "json"), &apiKey) != nil || apiKey == "" {
		t.Fatal("gateway working API credential unavailable")
	}
	create(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: tn.Name + "-apikey", Namespace: namespace}, Data: map[string][]byte{"apiKey": []byte(apiKey)}})
	hs := headscale.New(apiURL, apiKey)
	apiKey = ""
	// Seed with a different address than the probe expects; the DNS live
	// reconciler must update the derived zone to the probe target below.
	hosts := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: tn.Spec.DNS.HostsConfigMap, Namespace: namespace,
		Labels:          map[string]string{"app.kubernetes.io/managed-by": "tailnet-operator", "tsunaro.io/role": "dns-hosts"},
		OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(tn, tnv1.GroupVersion.WithKind("Tailnet"))}},
		Data: map[string]string{"hosts": "198.51.100.7 app.tail.example\n"}}
	create(hosts)
	g := &tnv1.TailnetGateway{ObjectMeta: metav1.ObjectMeta{Name: "gateway-fixture"}, Spec: tnv1.TailnetGatewaySpec{
		TailnetRef: tnv1.GatewayLocalReference{Name: tnv1.GatewayName(tn.Name)}, Hostname: "gateway-fixture", Suspend: ptr.To(false),
		StateSecretRef: tnv1.GatewayLocalReference{Name: "gateway-state"},
		Image:          tnv1.GatewayImage(images["tailscale"]), Tags: []string{"tag:fabric"},
		Routes:  tnv1.GatewayRoutes{LAN: []tnv1.GatewayPrefix{tnv1.GatewayPrefix(dataPlane.prefix)}},
		Service: tnv1.GatewayService{LoadBalancerIP: "198.51.100.17", TailnetLBCIDR: "198.51.100.0/24"},
		DNS:     tnv1.GatewayDNS{Zone: "tail.example", ServiceName: "gateway-dns", ServiceClusterIP: "10.96.0.54", Image: tnv1.GatewayImage(images["coredns"])},
	}}
	create(g)
	if g.Spec.Suspend == nil || *g.Spec.Suspend || g.Spec.AuthKeySecretRef != nil {
		t.Fatal("fresh gateway admission changed controller-mint intent")
	}
	agentImage := os.Getenv("E2E_KIND_AGENT_IMAGE")
	if agentImage != "localhost/tailnet-operator-e2e:"+f.cluster {
		t.Fatal("owned agent image required for flow enforcement")
	}
	c := &gatewayFixtureClient{Client: f.kube, gatewayName: g.Name, gatewayUID: g.UID, publicCA: pf.public.Name, gateImage: pf.image, agentImage: agentImage}
	r := &controller.TailnetGatewayReconciler{Client: c, RuntimeClient: c, OperatorNamespace: namespace}
	reconcile := func() {
		t.Helper()
		if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(g)}); err != nil {
			t.Fatal("real gateway reconciliation failed")
		}
		if f.kube.Get(ctx, client.ObjectKeyFromObject(g), g) != nil {
			t.Fatal("gateway status unavailable")
		}
		if ready := meta.FindStatusCondition(g.Status.Conditions, "Ready"); ready == nil || ready.Reason != "Provisioning" && ready.Reason != "FreshRuntimeReady" {
			t.Fatal("real gateway reconciliation blocked")
		}
	}
	reconcile()
	// The immutable completion record retains Create-response UIDs. Never
	// manufacture initial provenance from a Get of the current state Secret.
	completed, authRecord := &corev1.ConfigMap{}, &corev1.ConfigMap{}
	if f.kube.Get(ctx, client.ObjectKey{Namespace: namespace, Name: g.Name + "-fresh"}, completed) != nil ||
		f.kube.Get(ctx, client.ObjectKey{Namespace: namespace, Name: g.Name + "-auth-receipt"}, authRecord) != nil {
		t.Fatal("controller completion receipts missing")
	}
	receipt, ok := gatewayFixtureReceipt(completed, authRecord, g)
	if !ok {
		t.Fatal("controller completion provenance rejected")
	}
	expectedRoutes := []string{dataPlane.prefix, string(g.Spec.Service.TailnetLBCIDR)}
	slices.Sort(expectedRoutes)
	if !slices.Equal(receipt.Routes, expectedRoutes) {
		t.Fatal("controller route plan differs from fixture inputs")
	}
	stateUID, keyID := receipt.StateUID, receipt.Auth.KeyID
	state := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: string(g.Spec.StateSecretRef.Name), Namespace: namespace}}
	sts := &appsv1.StatefulSet{}
	if f.kube.Get(ctx, client.ObjectKey{Namespace: namespace, Name: g.Name}, sts) != nil || !receipt.ownsStatefulSet(sts) {
		t.Fatal("controller-created StatefulSet provenance rejected")
	}
	// The reconciler must stamp a template-hash annotation so later reconciles
	// (annotation-keyed CAS) can short-circuit, and the rendered template MUST
	// opt the tailscale sidecar into Prometheus metrics (TS_ENABLE_METRICS=true,
	// served on the existing TS_LOCAL_ADDR_PORT) and expose the CoreDNS
	// Prometheus listener on tcp/9153 so a PodMonitor can scrape it.
	gatewayFixtureAssertTemplateSurface(t, sts)
	// Upgrade path: a pre-v0.11.0 StatefulSet carries no template-hash
	// annotation. Dropping it must trigger the operator to re-stamp it WITHOUT
	// recreating the StatefulSet (OnDelete) or rolling the running Pod.
	gatewayFixtureAssertAnnotationUpgrade(t, ctx, f, sts, reconcile)

	var first gateway.GatewayStateBinding
	var previousUID types.UID
	// wantRoutes is what a Pod advertises: the receipt's plan, then the spec after the route update.
	wantRoutes := slices.Clone(receipt.Routes)
	for _, phase := range []string{"initial", "recreated", "enforced"} {
		p := &corev1.Pod{}
		eventually(t, "distinct StatefulSet-created gateway Pod", func() bool {
			reconcile()
			if f.kube.Get(ctx, client.ObjectKey{Namespace: namespace, Name: g.Name + "-0"}, p) != nil || p.UID == "" || p.UID == previousUID || p.DeletionTimestamp != nil {
				return false
			}
			owner := metav1.GetControllerOf(p)
			if owner == nil || owner.Kind != "StatefulSet" || owner.Name != sts.Name || owner.UID != sts.UID {
				return false
			}
			if meta.IsStatusConditionTrue(g.Status.Conditions, "Ready") {
				t.Fatal("gateway Ready before fixture startup release")
			}
			return true
		})
		// Capture only bounded private diagnostics; never read or log the state
		// Secret's data or Headscale credential responses during cleanup.
		t.Cleanup(func() {
			if !t.Failed() {
				return
			}
			cleanup, stop := context.WithTimeout(context.Background(), 15*time.Second)
			defer stop()
			current := &corev1.Pod{}
			if f.kube.Get(cleanup, client.ObjectKeyFromObject(p), current) == nil && current.UID == p.UID {
				pf.save("failed-gateway-"+phase+"-pod.json", current)
				if phase == "enforced" {
					args := []string{"--kubeconfig", f.config, "--context", f.context, "--request-timeout=5s", "-n", namespace, "logs", p.Name, "-c", "flow-enforcer", "--tail=100", "--limit-bytes=16384"}
					if b, err := f.command(cleanup, "", "kubectl", args...); err == nil {
						if file, openErr := os.OpenFile(filepath.Join(pf.root, "failed-gateway-flow-enforcer.private.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600); openErr == nil {
							_, _ = file.Write(b)
							_ = file.Close()
						}
					}
				}
				for _, previous := range []bool{false, true} {
					args := []string{"--kubeconfig", f.config, "--context", f.context, "--request-timeout=5s", "-n", namespace, "logs", p.Name, "-c", "tailscale", "--tail=100", "--limit-bytes=16384"}
					if previous {
						args = append(args, "--previous")
					}
					b, err := f.command(cleanup, "", "kubectl", args...)
					// Raw fixture diagnostics stay private, like the existing
					// Headscale fixture logs. Never print them or Secret data.
					if err == nil {
						file, openErr := os.OpenFile(filepath.Join(pf.root, "failed-gateway-"+phase+"-tailscale-previous-"+strconv.FormatBool(previous)+".private.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
						if openErr == nil {
							_, _ = file.Write(b)
							_ = file.Close()
						}
					}
					categories := map[string]bool{"logReadSucceeded": err == nil}
					for _, category := range []string{"permission denied", "operation not permitted", "read-only file system", "no such file or directory", "x509", "forbidden", "context deadline exceeded", "failed to create tun", "network is unreachable", "no route to host", "tailscale up failed", "kubernetes", "nftables", "iptables"} {
						categories[category] = strings.Contains(strings.ToLower(string(b)), category)
					}
					pf.save("failed-gateway-"+phase+"-tailscale-previous-"+strconv.FormatBool(previous)+"-categories.json", categories)
				}
			}
		})
		phaseImages := maps.Clone(images)
		if phase == "enforced" {
			phaseImages["flow-enforcer"] = agentImage
		}
		releaseGatewayFixturePod(t, f, p, phaseImages)
		released := p.DeepCopy()
		var binding gateway.GatewayStateBinding
		eventually(t, "gateway persistent state bound to real Headscale node", func() bool {
			reconcile()
			if !meta.IsStatusConditionTrue(g.Status.Conditions, "Ready") || g.Status.ObservedGeneration != g.Generation {
				return false
			}
			if f.kube.Get(ctx, client.ObjectKeyFromObject(p), p) != nil || !gatewayProcessesStable(released, p) {
				return false
			}
			if f.kube.Get(ctx, client.ObjectKeyFromObject(state), state) != nil {
				return false
			}
			nodes, err := hs.ListNodes(ctx)
			if err != nil {
				t.Fatal("Headscale REST node observation failed")
			}
			binding, err = gateway.VerifyGatewayState(g, tn, state, namespace, stateUID, nodes, keyID)
			if err != nil || g.Status.NodeID != binding.NodeID || g.Status.IPv4 != binding.IPv4 {
				return false
			}
			for _, n := range nodes {
				if n.ID == binding.NodeID {
					routes := slices.Clone(n.AvailableRoutes)
					slices.Sort(routes)
					if !slices.Equal(routes, wantRoutes) {
						return false
					}
				}
			}
			for _, c := range p.Status.ContainerStatuses {
				if !c.Ready {
					return false
				}
			}
			return true
		})
		if phase == "initial" {
			first = binding
		} else if binding.NodeID != first.NodeID || binding.IPv4 != first.IPv4 || binding.StateUID != first.StateUID {
			t.Fatal("gateway identity changed after Pod recreation")
		}
		if phase == "initial" {
			// Live DNS against a running Pod: CoreDNS started with the 198.51.100.7 seed. The
			// hosts change must advance the derived zone's SOA serial through the public
			// UpdateDNSRevision path without touching any other receipt child, and the
			// following prove() (pinned to .8) then shows the running CoreDNS reloaded it.
			coreDNSBefore := &corev1.ConfigMap{}
			if f.kube.Get(ctx, client.ObjectKey{Namespace: namespace, Name: g.Name + "-coredns"}, coreDNSBefore) != nil || coreDNSBefore.Annotations["tsunaro.io/dns-serial"] != "1" {
				t.Fatal("initial derived zone did not record CAS annotations")
			}
			if f.kube.Get(ctx, client.ObjectKey{Namespace: namespace, Name: tn.Spec.DNS.HostsConfigMap}, hosts) != nil {
				t.Fatal("hosts source disappeared before live DNS update")
			}
			hosts.Data = map[string]string{"hosts": "198.51.100.8 app.tail.example\n"}
			if f.kube.Update(ctx, hosts) != nil {
				t.Fatal("hosts source update rejected")
			}
			coreDNSAfter := &corev1.ConfigMap{}
			eventually(t, "live DNS reconcile advances the derived zone", func() bool {
				reconcile()
				if f.kube.Get(ctx, client.ObjectKey{Namespace: namespace, Name: g.Name + "-coredns"}, coreDNSAfter) != nil {
					return false
				}
				if dns := meta.FindStatusCondition(g.Status.Conditions, "DNSReady"); dns == nil || dns.Reason != "DNSInSync" {
					return false
				}
				return coreDNSAfter.Annotations["tsunaro.io/dns-serial"] == "2" && strings.Contains(coreDNSAfter.Data["zone.db"], "198.51.100.8")
			})
			pf.save("gateway-dns-live.json", map[string]any{
				"source":  map[string]string{"name": hosts.Name, "uid": string(hosts.UID), "resourceVersion": hosts.ResourceVersion},
				"before":  map[string]string{"serial": coreDNSBefore.Annotations["tsunaro.io/dns-serial"], "hash": coreDNSBefore.Annotations["tsunaro.io/dns-content-sha256"], "uid": string(coreDNSBefore.UID), "resourceVersion": coreDNSBefore.ResourceVersion},
				"after":   map[string]string{"serial": coreDNSAfter.Annotations["tsunaro.io/dns-serial"], "hash": coreDNSAfter.Annotations["tsunaro.io/dns-content-sha256"], "uid": string(coreDNSAfter.UID), "resourceVersion": coreDNSAfter.ResourceVersion},
				"zoneHas": strings.Contains(coreDNSAfter.Data["zone.db"], "198.51.100.8"),
				"podUID":  p.UID, "podRunningBeforeUpdate": true,
			})
			if coreDNSBefore.UID != coreDNSAfter.UID {
				t.Fatal("live reconcile replaced the derived ConfigMap")
			}
		}
		dataPlane.prove(t, phase, p, binding)
		if phase != "initial" {
			if c := meta.FindStatusCondition(g.Status.Conditions, "WorkloadCurrent"); c == nil || c.Status != metav1.ConditionTrue || c.Reason != "PodCurrent" {
				t.Fatal("recreated Pod does not match the reconciled template")
			}
		}
		pf.save("gateway-"+phase+"-result.json", map[string]any{"controllerReady": true, "statefulSetOwned": true, "stateBound": true, "stateUIDRetained": binding.StateUID == stateUID, "nodeID": binding.NodeID, "ipv4": binding.IPv4, "podUID": p.UID, "kernelPreflightPassed": true, "imagesBound": true, "routesAdvertised": wantRoutes, "routesForwarded": true, "knownLocalDNSVerified": true})
		if phase == "initial" {
			// RoutesInSync reads the real Headscale approvals of this isolated node: nothing, a
			// strict subset (only the LB CIDR), then everything approved, then revoked again.
			// The controller never writes them; the CLI stands in for the policy replay here.
			lb := string(g.Spec.Service.TailnetLBCIDR)
			observed := map[string]string{}
			expectRoutes := func(step string, approve []string, status metav1.ConditionStatus, reason string, mentions, omits []string) {
				t.Helper()
				pf.cli("nodes", "approve-routes", "--identifier", binding.NodeID, "--routes", strings.Join(approve, ","), "--output", "json")
				eventually(t, "RoutesInSync "+step, func() bool {
					reconcile()
					c := meta.FindStatusCondition(g.Status.Conditions, "RoutesInSync")
					if c == nil || c.Status != status || c.Reason != reason || !meta.IsStatusConditionTrue(g.Status.Conditions, "Ready") {
						return false
					}
					for _, m := range mentions {
						if !strings.Contains(c.Message, m) {
							return false
						}
					}
					for _, o := range omits {
						if strings.Contains(c.Message, o) {
							return false
						}
					}
					observed[step] = c.Message
					return true
				})
			}
			expectRoutes("none approved", nil, metav1.ConditionFalse, "NotApproved", []string{dataPlane.prefix, lb}, nil)
			expectRoutes("only LB CIDR approved", []string{lb}, metav1.ConditionFalse, "NotApproved", []string{dataPlane.prefix}, []string{lb})
			expectRoutes("all approved", receipt.Routes, metav1.ConditionTrue, "Approved", nil, nil)
			expectRoutes("revoked", nil, metav1.ConditionFalse, "NotApproved", []string{dataPlane.prefix, lb}, nil)
			pf.save("gateway-routes-insync.json", observed)

			// Spec update on a Ready gateway: the template follows spec.image, but
			// under OnDelete the running Pod is neither restarted nor replaced. The
			// alias (tag + same digest) is only a spec change; the startup gate
			// binds the exact pinned reference, so no Pod is rolled onto it here.
			original, aliased := g.Spec.Image, tnv1.GatewayImage(strings.Replace(images["tailscale"], "@", ":v9.9.9@", 1))
			setImage := func(image tnv1.GatewayImage) {
				t.Helper()
				if f.kube.Get(ctx, client.ObjectKeyFromObject(g), g) != nil {
					t.Fatal("gateway unavailable before image update")
				}
				g.Spec.Image = image
				if f.kube.Update(ctx, g) != nil {
					t.Fatal("gateway image update rejected")
				}
			}
			runningBefore := p.DeepCopy()
			setImage(aliased)
			current := &appsv1.StatefulSet{}
			eventually(t, "StatefulSet template follows spec.image while the Pod keeps running", func() bool {
				reconcile()
				stale := meta.FindStatusCondition(g.Status.Conditions, "WorkloadCurrent")
				return f.kube.Get(ctx, client.ObjectKeyFromObject(sts), current) == nil && current.Spec.Template.Spec.Containers[0].Image == string(aliased) &&
					stale != nil && stale.Status == metav1.ConditionFalse && stale.Reason == "PodTemplateStale" && meta.IsStatusConditionTrue(g.Status.Conditions, "Ready")
			})
			after := &corev1.Pod{}
			if f.kube.Get(ctx, client.ObjectKeyFromObject(p), after) != nil || after.UID != runningBefore.UID || current.UID != sts.UID || len(after.Status.ContainerStatuses) != len(runningBefore.Status.ContainerStatuses) {
				t.Fatal("image update replaced the StatefulSet or the running Pod")
			}
			for i, status := range after.Status.ContainerStatuses {
				if status.RestartCount != runningBefore.Status.ContainerStatuses[i].RestartCount || status.ContainerID != runningBefore.Status.ContainerStatuses[i].ContainerID {
					t.Fatal("image update restarted a running container")
				}
			}
			pf.save("gateway-workload-update.json", map[string]any{"templateImage": current.Spec.Template.Spec.Containers[0].Image, "podUID": after.UID, "statefulSetUID": current.UID, "workloadCurrent": "PodTemplateStale", "ready": true, "restarted": false})
			setImage(original)
			eventually(t, "template and Pod converge again after reverting spec.image", func() bool {
				reconcile()
				fresh := meta.FindStatusCondition(g.Status.Conditions, "WorkloadCurrent")
				return f.kube.Get(ctx, client.ObjectKeyFromObject(sts), current) == nil && current.Spec.Template.Spec.Containers[0].Image == string(original) &&
					fresh != nil && fresh.Status == metav1.ConditionTrue && meta.IsStatusConditionTrue(g.Status.Conditions, "Ready")
			})
			// Routes and pool labels follow the spec on a running gateway: the template and the
			// LB Service change, the Pod keeps serving what it started with until it is deleted.
			const extraRoute = "192.0.2.0/24"
			lbService := &corev1.Service{}
			if f.kube.Get(ctx, client.ObjectKey{Namespace: namespace, Name: g.Name}, lbService) != nil {
				t.Fatal("LoadBalancer Service unavailable before route update")
			}
			if f.kube.Get(ctx, client.ObjectKeyFromObject(g), g) != nil {
				t.Fatal("gateway unavailable before route update")
			}
			g.Spec.Routes.LAN = append(g.Spec.Routes.LAN, extraRoute)
			g.Spec.Service.PoolLabels = map[string]tnv1.GatewayLabelValue{"pool": "e2e"}
			if f.kube.Update(ctx, g) != nil {
				t.Fatal("gateway route update rejected")
			}
			routeSts, routeSvc := &appsv1.StatefulSet{}, &corev1.Service{}
			eventually(t, "template routes and Service pool labels follow the spec while the Pod keeps running", func() bool {
				reconcile()
				stale := meta.FindStatusCondition(g.Status.Conditions, "WorkloadCurrent")
				if f.kube.Get(ctx, client.ObjectKeyFromObject(sts), routeSts) != nil || f.kube.Get(ctx, client.ObjectKeyFromObject(lbService), routeSvc) != nil {
					return false
				}
				return slices.Contains(strings.Split(templateRoutes(routeSts), ","), extraRoute) && routeSvc.Labels["pool"] == "e2e" && stale != nil && stale.Status == metav1.ConditionFalse && stale.Reason == "PodTemplateStale" &&
					strings.Contains(stale.Message, extraRoute) && meta.IsStatusConditionTrue(g.Status.Conditions, "Ready")
			})
			stillRunning := &corev1.Pod{}
			if f.kube.Get(ctx, client.ObjectKeyFromObject(p), stillRunning) != nil || stillRunning.UID != p.UID || routeSvc.UID != lbService.UID || routeSts.UID != sts.UID {
				t.Fatal("route update replaced the Pod, the StatefulSet or the Service")
			}
			pf.save("gateway-route-reconcile.json", map[string]any{"templateRoutes": templateRoutes(routeSts), "serviceLabels": routeSvc.Labels, "serviceUID": routeSvc.UID, "podUID": stillRunning.UID, "workloadCurrent": "PodTemplateStale", "ready": true, "restarted": false})
			wantRoutes = append(wantRoutes, extraRoute)
			slices.Sort(wantRoutes)
			if err := f.kube.Delete(ctx, p, client.Preconditions{UID: &p.UID}); err != nil {
				t.Fatal("remove only owned gateway Pod")
			}
			previousUID = p.UID // StatefulSet controller, not this test, recreates it.
		}
		if phase == "recreated" {
			pf.save("gateway-flow-control.json", dataPlane.holdAcrossRevoke(t, binding.NodeID, false))
			// Flow enforcement is a template change: under OnDelete it reaches only the next Pod.
			if f.kube.Get(ctx, client.ObjectKeyFromObject(g), g) != nil {
				t.Fatal("gateway unavailable before enabling flow enforcement")
			}
			g.Spec.FlowEnforcement = &tnv1.GatewayFlowEnforcement{Image: "localhost/tailnet-operator-e2e:v0.0.0"}
			if f.kube.Update(ctx, g) != nil {
				t.Fatal("flowEnforcement update rejected")
			}
			eventually(t, "template gains the flow enforcer while the Pod keeps running", func() bool {
				reconcile()
				current := &appsv1.StatefulSet{}
				stale := meta.FindStatusCondition(g.Status.Conditions, "WorkloadCurrent")
				return f.kube.Get(ctx, client.ObjectKeyFromObject(sts), current) == nil && len(current.Spec.Template.Spec.Containers) == 3 &&
					stale != nil && stale.Status == metav1.ConditionFalse && stale.Reason == "PodTemplateStale" && meta.IsStatusConditionTrue(g.Status.Conditions, "Ready")
			})
			if err := f.kube.Delete(ctx, p, client.Preconditions{UID: &p.UID}); err != nil {
				t.Fatal("remove only owned gateway Pod")
			}
			previousUID = p.UID
		}
		if phase == "enforced" {
			if len(p.Spec.Containers) != 3 || p.Spec.Containers[2].Name != "flow-enforcer" {
				t.Fatal("enforced gateway Pod has no flow enforcer")
			}
			evidence := dataPlane.holdAcrossRevoke(t, binding.NodeID, true)
			now := &corev1.Pod{}
			if f.kube.Get(ctx, client.ObjectKeyFromObject(p), now) != nil || !gatewayProcessesStable(released, now) {
				t.Fatal("gateway Pod restarted during flow enforcement")
			}
			evidence["podUID"], evidence["nodeID"] = p.UID, binding.NodeID
			pf.save("gateway-flow-enforced.json", evidence)
			pf.save("gateway-user-grant.json", proveUserGrant(t, ctx, pf, dataPlane, tn, released))
		}
	}

	// Teardown: deletionPolicy=Delete is the only consent and the finalizer records
	// it. The real StatefulSet controller and garbage collector remove the Pod.
	gatewayUID := g.UID
	if f.kube.Get(ctx, client.ObjectKeyFromObject(g), g) != nil {
		t.Fatal("gateway unavailable before teardown")
	}
	g.Spec.DeletionPolicy = tnv1.GatewayDeletionPolicyDelete
	if f.kube.Update(ctx, g) != nil {
		t.Fatal("deletionPolicy=Delete rejected")
	}
	teardown := func() bool {
		t.Helper()
		if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(g)}); err != nil {
			t.Fatal("real gateway teardown reconciliation failed")
		}
		err := f.kube.Get(ctx, client.ObjectKeyFromObject(g), g)
		if apierrors.IsNotFound(err) {
			return true
		}
		if err != nil {
			t.Fatal("gateway status unavailable")
		}
		return false
	}
	if teardown() || !controllerutil.ContainsFinalizer(g, gateway.TeardownFinalizer) {
		t.Fatal("Delete consent did not record the teardown finalizer")
	}
	if !meta.IsStatusConditionTrue(g.Status.Conditions, "Ready") {
		t.Fatal("deletionPolicy flip blocked a running gateway")
	}
	if f.kube.Delete(ctx, g, client.Preconditions{UID: &gatewayUID}) != nil {
		t.Fatal("gateway delete rejected")
	}
	eventually(t, "gateway torn down and finalizer released", teardown)
	for _, list := range []client.ObjectList{&corev1.PodList{}, &appsv1.StatefulSetList{}, &policyv1.PodDisruptionBudgetList{}, &corev1.ServiceList{}, &corev1.ServiceAccountList{}, &rbacv1.RoleList{}, &rbacv1.RoleBindingList{}, &corev1.ConfigMapList{}, &corev1.SecretList{}} {
		if f.kube.List(ctx, list, client.InNamespace(namespace), client.MatchingLabels{"tsunaro.io/gateway-uid": string(gatewayUID)}) != nil {
			t.Fatal("gateway inventory unavailable after teardown")
		}
		if meta.LenList(list) != 0 {
			t.Fatalf("teardown left %T behind", list)
		}
	}
	nodes, err := hs.ListNodes(ctx)
	if err != nil {
		t.Fatal("Headscale REST node observation failed")
	}
	if slices.ContainsFunc(nodes, func(n headscale.Node) bool { return n.ID == first.NodeID }) {
		t.Fatal("gateway node survived teardown")
	}
	// CLI JSON is encoding/json over protobuf: numeric id, timestamp as seconds.
	type cliKey struct {
		ID         uint64 `json:"id"`
		Expiration *struct {
			Seconds int64 `json:"seconds"`
		} `json:"expiration"`
	}
	var keys []cliKey
	if json.Unmarshal(pf.cli("preauthkeys", "list", "--output", "json"), &keys) != nil {
		t.Fatal("Headscale CLI key observation failed")
	}
	if !slices.ContainsFunc(keys, func(k cliKey) bool {
		return strconv.FormatUint(k.ID, 10) == keyID && k.Expiration != nil && k.Expiration.Seconds <= time.Now().Unix()
	}) {
		t.Fatal("minted bootstrap key is not expired after teardown")
	}
	pf.save("gateway-teardown-result.json", map[string]any{"finalizerRecorded": true, "gatewayGone": true, "labelledInventoryEmpty": true, "nodeDeleted": first.NodeID, "keyExpired": keyID})
	t.Log("gate: production fresh controller Ready, StatefulSet-created kernel Pod/preflight/images, non-ephemeral state binding and identity retained across recreation; real IPv4 /32 TCP forwarding with approval/revocation and distinct native control, known local UDP/TCP DNS via gateway tailnet IP; a held connection outlives a policy revoke without flow enforcement and ends with a reset with it, while an allowed one continues; granted: the operator's own policy gives one user a time-bound grant to the site host behind the enforcing gateway, a port outside the grant and a second user are refused; at expiresAt the held connection ends with a reset while another grant keeps the host's route, and within 30 s when the last grant to the host expires; deletionPolicy=Delete teardown removed every labelled object, the Headscale node and expired the bootstrap key; no IPv6 or adoption proof")
}

// grantedBase is the base policy of the granted phase: no rule in it reaches the target Pod.
const grantedBase = `{"tagOwners":{"tag:fabric":[]},"acls":[{"action":"accept","src":["*"],"dst":["192.0.2.1:443"]}]}`

// proveUserGrant switches Headscale from the seed policy to the operator's own policy: a base that
// reaches nothing behind the gateway, a TailnetSite for the target /32 and TailnetGrants for the
// first peer's user: HoldRevokedPort, later also HoldKeptPort. The real policy reconciler writes
// it; its clock is moved past expiresAt to end each grant. The gateway Pod and both peers must be
// the same processes from the first to the last check.
func proveUserGrant(t *testing.T, ctx context.Context, pf *httpPeerFixture, d *gatewayDataPlane, tn *tnv1.Tailnet, gw *corev1.Pod) map[string]any {
	t.Helper()
	f := pf.f
	for _, resource := range []string{"tailnetsites", "tailnetgrants"} {
		f.child(t, "", "kubectl", "--kubeconfig", f.config, "--context", f.context, "wait", "--for=condition=Established", "--timeout=30s", "crd/"+resource+".tsunaro.io")
	}
	var user struct {
		ID uint64 `json:"id"`
	}
	if json.Unmarshal(pf.cli("users", "create", "fixture-second", "--output", "json"), &user) != nil || user.ID == 0 {
		t.Fatal("second user missing")
	}
	var key struct {
		Key string `json:"key"`
	}
	if json.Unmarshal(pf.cli("preauthkeys", "create", "--user", fmt.Sprint(user.ID), "--expiration", "1h", "--output", "json"), &key) != nil || key.Key == "" {
		t.Fatal("second peer key missing")
	}
	pf.create(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "gateway-probe-auth-2", Namespace: namespace}, Data: map[string][]byte{"key": []byte(key.Key)}})
	d.second = d.newPeer(t, "gateway-proof-peer-2", "gateway-probe-auth-2")
	refused := func(r probe.HoldResult) bool { return r.Ended == probe.ErrorDial || r.Ended == probe.ErrorNoRoute }

	// (a) Control under the seed policy: both users reach the port the grant will name.
	for _, peer := range []*corev1.Pod{d.peer, d.second} {
		eventually(t, "both users reach the held port under the seed policy", func() bool { return d.hold(t, peer, "fresh", probe.HoldRevokedPort).OK })
	}
	before := map[string]*corev1.Pod{}
	for name, peer := range map[string]*corev1.Pod{"first": d.peer, "second": d.second} {
		before[name] = &corev1.Pod{}
		if f.kube.Get(ctx, client.ObjectKeyFromObject(peer), before[name]) != nil {
			t.Fatal("peer unavailable before the grant")
		}
	}

	// (b) The operator's policy: the grant alone lets the first user in.
	pf.create(&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "gateway-policy-base", Namespace: namespace}, Data: map[string]string{"policy": grantedBase}})
	if f.kube.Get(ctx, client.ObjectKeyFromObject(tn), tn) != nil {
		t.Fatal("tailnet unavailable before the grant")
	}
	tn.Spec.Policy.BaseConfigMap, tn.Spec.Policy.Mode, tn.Spec.Policy.RouteApprovers = "gateway-policy-base", "Apply", []string{"tag:fabric"}
	if f.kube.Update(ctx, tn) != nil {
		t.Fatal("policy mode Apply rejected")
	}
	site := &tnv1.TailnetSite{ObjectMeta: metav1.ObjectMeta{Name: "gateway-proof-site"}}
	site.Spec.TailnetRef.Name, site.Spec.Owner = tn.Name, "e2e"
	site.Spec.Prefixes = []tnv1.GatewayPrefix{tnv1.GatewayPrefix(d.prefix)}
	pf.create(site)
	newGrant := func(name string, port int32, expires metav1.Time) *tnv1.TailnetGrant {
		t.Helper()
		g := &tnv1.TailnetGrant{ObjectMeta: metav1.ObjectMeta{Name: name}}
		g.Spec.TailnetRef.Name, g.Spec.Sources, g.Spec.ExpiresAt = tn.Name, []string{httpFixtureUser + "@"}, &expires
		g.Spec.Target.Prefixes, g.Spec.Ports = site.Spec.Prefixes, []int32{port}
		pf.create(g)
		return g
	}
	now := time.Now
	pr := &controller.TailnetPolicyReconciler{Client: f.kube, Scheme: f.kube.Scheme(), OperatorNamespace: namespace, Metrics: operatormetrics.New(), Now: func() time.Time { return now() }}
	reconcile := func() {
		t.Helper()
		if _, err := pr.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tn)}); err != nil {
			t.Fatal("real policy reconciliation failed")
		}
	}
	reason := func(g *tnv1.TailnetGrant) string {
		current := &tnv1.TailnetGrant{}
		if f.kube.Get(ctx, client.ObjectKeyFromObject(g), current) != nil {
			return ""
		}
		if c := meta.FindStatusCondition(current.Status.Conditions, "Ready"); c != nil {
			return c.Reason
		}
		return ""
	}
	applied := func(grants ...*tnv1.TailnetGrant) bool {
		reconcile()
		current := &tnv1.Tailnet{}
		if f.kube.Get(ctx, client.ObjectKeyFromObject(tn), current) != nil || !meta.IsStatusConditionTrue(current.Status.Conditions, "PolicyApplied") {
			return false
		}
		return !slices.ContainsFunc(grants, func(g *tnv1.TailnetGrant) bool { return reason(g) != "Granted" })
	}
	// expire moves the operator's clock past expiresAt of g and lets the reconciler write once.
	expire := func(g *tnv1.TailnetGrant) {
		t.Helper()
		at := g.Spec.ExpiresAt.Add(time.Second)
		now = func() time.Time { return at }
		reconcile()
	}
	// ended waits up to 30 s for the held connection to port to end and returns how it ended.
	ended := func(port int, allowed ...string) (probe.HoldResult, string) {
		t.Helper()
		started := time.Now()
		var r probe.HoldResult
		eventuallyWithin(t, 30*time.Second, "the expired grant's held connection ends", func() bool {
			r = d.hold(t, d.peer, "exchange", port)
			if !r.OK && !slices.Contains(allowed, r.Ended) {
				t.Fatalf("expired held connection to %d ended with %s", port, r.Ended)
			}
			return !r.OK
		})
		return r, time.Since(started).Round(time.Second).String()
	}
	gone := func(g *tnv1.TailnetGrant, port int) probe.HoldResult {
		t.Helper()
		var fresh probe.HoldResult
		eventually(t, "a new connection after the expiry is refused and the grant Expired", func() bool {
			reconcile()
			fresh = d.hold(t, d.peer, "fresh", port)
			return refused(fresh) && reason(g) == "Expired"
		})
		return fresh
	}
	start := time.Now().Truncate(time.Second)
	revoked := newGrant("gateway-proof-grant", probe.HoldRevokedPort, metav1.NewTime(start.Add(time.Hour)))
	eventually(t, "operator policy applied and the grant Granted", func() bool { return applied(revoked) })
	eventually(t, "first user holds a connection to the granted port", func() bool { return d.hold(t, d.peer, "open", probe.HoldRevokedPort).OK })
	var otherPort, otherUser probe.HoldResult
	eventually(t, "a port outside the grant and the second user are refused", func() bool {
		otherPort, otherUser = d.hold(t, d.peer, "fresh", probe.HoldKeptPort), d.hold(t, d.second, "fresh", probe.HoldRevokedPort)
		return refused(otherPort) && refused(otherUser)
	})
	if r := d.hold(t, d.peer, "exchange", probe.HoldRevokedPort); !r.OK {
		t.Fatalf("granted held connection ended: %s", r.Ended)
	}

	// (c) Expiry while a second grant keeps the host's route on the device: the enforcer resets
	// the held connection of the expired grant, the other one goes on.
	kept := newGrant("gateway-proof-grant-kept", probe.HoldKeptPort, metav1.NewTime(start.Add(2*time.Hour)))
	eventually(t, "second grant Granted", func() bool { return applied(revoked, kept) })
	eventually(t, "first user holds a connection to the second granted port", func() bool { return d.hold(t, d.peer, "open", probe.HoldKeptPort).OK })
	expire(revoked)
	reset, resetAfter := ended(probe.HoldRevokedPort, probe.HoldReset)
	if r := d.hold(t, d.peer, "exchange", probe.HoldKeptPort); !r.OK {
		t.Fatalf("connection of the grant that did not expire ended: %s", r.Ended)
	}
	freshRevoked := gone(revoked, probe.HoldRevokedPort)

	// (c) Expiry of the person's last grant to the host: Headscale withdraws the route from the
	// device, so the held connection ends there, with a timeout when no reset reaches it.
	expire(kept)
	last, lastAfter := ended(probe.HoldKeptPort, probe.HoldReset, probe.HoldTimeout)
	freshKept := gone(kept, probe.HoldKeptPort)

	// (d) Nothing was restarted to get there.
	for name, peer := range map[string]*corev1.Pod{"first": d.peer, "second": d.second} {
		current := &corev1.Pod{}
		if f.kube.Get(ctx, client.ObjectKeyFromObject(peer), current) != nil || !singleGatewayProbeStable(before[name], current) {
			t.Fatalf("%s peer changed during the grant", name)
		}
	}
	current := &corev1.Pod{}
	if f.kube.Get(ctx, client.ObjectKeyFromObject(gw), current) != nil || !gatewayProcessesStable(gw, current) {
		t.Fatal("gateway Pod restarted during the grant")
	}
	return map[string]any{"gatewayPodUID": gw.UID, "firstPeerUID": d.peer.UID, "secondPeerUID": d.second.UID, "controlBothUsers": true,
		"otherPort": otherPort, "otherUser": otherUser,
		"routeKept":       map[string]any{"ended": reset.Ended, "endedAfter": resetAfter, "otherConnectionOK": true, "fresh": freshRevoked, "grantReason": "Expired"},
		"lastGrant":       map[string]any{"ended": last.Ended, "endedAfter": lastAfter, "fresh": freshKept, "grantReason": "Expired"},
		"processesStable": true}
}

// templateRoutes returns the TS_ROUTES of the tailscale container in the StatefulSet template.
func templateRoutes(sts *appsv1.StatefulSet) string {
	for _, c := range sts.Spec.Template.Spec.Containers {
		for _, e := range c.Env {
			if c.Name == "tailscale" && e.Name == "TS_ROUTES" {
				return e.Value
			}
		}
	}
	return ""
}

func gatewayProcessesStable(before, actual *corev1.Pod) bool {
	if before == nil || actual == nil || before.UID == "" || before.UID != actual.UID || actual.DeletionTimestamp != nil || !reflect.DeepEqual(before.Spec, actual.Spec) {
		return false
	}
	for i, pair := range [][2][]corev1.ContainerStatus{{before.Status.InitContainerStatuses, actual.Status.InitContainerStatuses}, {before.Status.ContainerStatuses, actual.Status.ContainerStatuses}} {
		want := []int{2, len(before.Spec.Containers)}[i]
		if len(pair[0]) != want || len(pair[1]) != want {
			return false
		}
		seen := map[string]bool{}
		for _, current := range pair[1] {
			if seen[current.Name] {
				return false
			}
			seen[current.Name] = true
			found := false
			for _, old := range pair[0] {
				if old.Name == current.Name {
					found = old.ContainerID != "" && old.ContainerID == current.ContainerID && old.ImageID == current.ImageID && current.RestartCount == 0 && reflect.DeepEqual(old.State, current.State) && reflect.DeepEqual(old.LastTerminationState, current.LastTerminationState)
				}
			}
			if !found {
				return false
			}
		}
	}
	return true
}

var templateHashRegex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// gatewayFixtureAssertTemplateSurface validates operator-visible template fields
// written on first reconcile: the template-hash annotation that keys the
// annotation-based CAS path, the tailscale TS_ENABLE_METRICS opt-in, and the
// CoreDNS prometheus port exposed on the coredns container.
func gatewayFixtureAssertTemplateSurface(t *testing.T, sts *appsv1.StatefulSet) {
	t.Helper()
	if !templateHashRegex.MatchString(sts.Annotations[gateway.GatewayTemplateHashAnnotation]) {
		t.Fatal("StatefulSet missing operator-written template-hash annotation")
	}
	var tailscale, coredns *corev1.Container
	for i := range sts.Spec.Template.Spec.Containers {
		switch sts.Spec.Template.Spec.Containers[i].Name {
		case "tailscale":
			tailscale = &sts.Spec.Template.Spec.Containers[i]
		case "coredns":
			coredns = &sts.Spec.Template.Spec.Containers[i]
		}
	}
	if tailscale == nil || coredns == nil {
		t.Fatal("rendered template is missing tailscale or coredns container")
	}
	found := false
	for _, e := range tailscale.Env {
		if e.Name == "TS_ENABLE_METRICS" && e.Value == "true" {
			found = true
		}
	}
	if !found {
		t.Fatal("tailscale sidecar is not opted into Prometheus metrics")
	}
	port := false
	for _, p := range coredns.Ports {
		if p.Name == "metrics-dns" && p.ContainerPort == 9153 {
			port = true
		}
	}
	if !port {
		t.Fatal("coredns container missing metrics-dns:9153 port")
	}
}

// gatewayFixtureAssertAnnotationUpgrade drops the template-hash annotation and
// re-reconciles: the operator must restore it without recreating the
// StatefulSet or rolling the Pod.
func gatewayFixtureAssertAnnotationUpgrade(t *testing.T, ctx context.Context, f *fixture, sts *appsv1.StatefulSet, reconcile func()) {
	t.Helper()
	original := sts.UID
	live := &appsv1.StatefulSet{}
	if f.kube.Get(ctx, client.ObjectKeyFromObject(sts), live) != nil {
		t.Fatal("StatefulSet unavailable before annotation upgrade probe")
	}
	delete(live.Annotations, gateway.GatewayTemplateHashAnnotation)
	if f.kube.Update(ctx, live) != nil {
		t.Fatal("drop annotation as a pre-v0.11.0 upgrade probe")
	}
	eventually(t, "operator re-stamps template-hash annotation on existing StatefulSet", func() bool {
		reconcile()
		restored := &appsv1.StatefulSet{}
		return f.kube.Get(ctx, client.ObjectKeyFromObject(sts), restored) == nil && restored.UID == original && templateHashRegex.MatchString(restored.Annotations[gateway.GatewayTemplateHashAnnotation])
	})
}
