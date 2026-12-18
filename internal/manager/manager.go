// Package manager wires the production controllers and their cache scopes. Integration tests
// use the same constructor with an explicit, isolated API-server configuration.
package manager

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"slices"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/dynamic"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	runtimemanager "sigs.k8s.io/controller-runtime/pkg/manager"
	runtimemetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	"tsunaro.io/tailnet-operator/internal/controller"
	operatormetrics "tsunaro.io/tailnet-operator/internal/metrics"
)

// LeaderElectionID is shared by every replica, independent of Helm release names.
const LeaderElectionID = "tailnet-operator.tsunaro.io"

// Options contains runtime inputs, not environment lookups. Use "0" to disable test listeners.
// The zero value disables election so isolated integration tests must opt in explicitly.
type Options struct {
	Namespace             string
	LeaderElection        bool
	Image                 string
	AgentImagePullSecrets []string
	AgentResources        corev1.ResourceRequirements
	// AgentScrapePeers may reach the agents' health/metrics port in addition to the operator.
	AgentScrapePeers       []networkingv1.NetworkPolicyPeer
	MetricsBindAddress     string
	HealthProbeBindAddress string
	// ConsoleAPISubject is the console's ServiceAccount username; empty disables the console API.
	ConsoleAPISubject     string
	ConsoleAPIBindAddress string
	// ConsoleAPIService is the Service the console API is reached by. Its name gives the
	// certificate its only DNS name and names the Secret and the ConfigMap the operator keeps.
	// The console API serves TLS and nothing else, so a subject without a Service is an error.
	ConsoleAPIService string
	// ConsoleAPIActions admits the console API's write paths (approve a spoke fragment, restart
	// a gateway Pod, approve or withdraw a spoke's key). Without the matching RBAC they answer 403.
	ConsoleAPIActions bool
	// ConsoleAPIFourEyes says that the console asks two admins for an approval; the console API
	// then gives the final approval of a spoke's key only after a first one.
	ConsoleAPIFourEyes bool
	// BrokerBindAddress is where a hub answers its spokes' token requests and Headscale calls;
	// empty disables the broker.
	BrokerBindAddress string
	// BrokerService is the Service the broker is reached by. With it the broker speaks TLS with
	// a certificate the operator issues for that Service, as the console API does; without it
	// the broker speaks plain HTTP and the Gateway in front of it is the only TLS.
	BrokerService string
	// CacheSyncTimeout bounds the wait of a controller for its caches; 0 keeps the default of
	// controller-runtime. A test uses it to see the start fail on a missing CRD within its run.
	CacheSyncTimeout time.Duration
	// SkipNameValidation admits a second manager in the same process. controller-runtime keeps
	// the controller names of a process in one register, so that two controllers never report
	// the same metric; only a test that builds more than one manager may give this up.
	SkipNameValidation bool
}

// New requires an explicit REST config; it never discovers the user's current kube-context.
// With election enabled, the caller must exit the process when Start returns. A shutdown
// timeout or leadership loss can leave workers running until process exit.
func New(cfg *rest.Config, opts Options) (_ ctrl.Manager, err error) {
	if cfg == nil {
		return nil, fmt.Errorf("REST config is required")
	}
	if opts.Namespace == "" {
		return nil, fmt.Errorf("operator namespace is required")
	}
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		return nil, fmt.Errorf("add clientgo scheme: %w", err)
	}
	if err := tnv1.AddToScheme(scheme); err != nil {
		return nil, fmt.Errorf("add tailnet scheme: %w", err)
	}

	mgr, err := ctrl.NewManager(cfg, runtimeOptions(opts, scheme))
	if err != nil {
		return nil, fmt.Errorf("create manager: %w", err)
	}
	// This constructor makes no cert-manager API request. Missing CRDs never block
	// manager startup or external-Secret/L4 operation; issuer workflows check lazily.
	certificateClient, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("create optional certificate client: %w", err)
	}
	metrics, err := operatormetrics.Register(runtimemetrics.Registry)
	if err != nil {
		return nil, fmt.Errorf("register operator metrics: %w", err)
	}
	// Gateway provenance/exclusivity must never read from informer snapshots.
	gatewayClient, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		return nil, fmt.Errorf("create uncached gateway client: %w", err)
	}
	setups := []struct {
		name  string
		setup func(ctrl.Manager) error
	}{
		{"Tailnet", (&controller.TailnetReconciler{
			Metrics: metrics, Client: mgr.GetClient(), Scheme: scheme, OperatorNamespace: opts.Namespace,
		}).SetupWithManager},
		{"TailnetEgress", (&controller.TailnetEgressReconciler{
			AgentResources: *opts.AgentResources.DeepCopy(), AgentScrapePeers: slices.Clone(opts.AgentScrapePeers),
			Metrics: metrics, Client: mgr.GetClient(), Scheme: scheme, OperatorNamespace: opts.Namespace,
			OperatorImage: opts.Image, AgentImagePullSecrets: append([]string(nil), opts.AgentImagePullSecrets...),
			Recorder: mgr.GetEventRecorderFor("tailnet-operator"),
		}).SetupWithManager},
		{"TailnetIngress", (&controller.TailnetIngressReconciler{
			AgentResources: *opts.AgentResources.DeepCopy(), AgentScrapePeers: slices.Clone(opts.AgentScrapePeers),
			Metrics: metrics, Client: mgr.GetClient(), Scheme: scheme, OperatorNamespace: opts.Namespace,
			Certificates: certificateClient, SecretReader: mgr.GetAPIReader(),
			OperatorImage: opts.Image, AgentImagePullSecrets: append([]string(nil), opts.AgentImagePullSecrets...),
			Recorder: mgr.GetEventRecorderFor("tailnet-operator"),
		}).SetupWithManager},
		{"TailnetGateway", (&controller.TailnetGatewayReconciler{
			Client: mgr.GetClient(), RuntimeClient: gatewayClient, OperatorNamespace: opts.Namespace,
			Recorder: mgr.GetEventRecorderFor("tailnet-operator"), Metrics: metrics,
		}).SetupWithManager},
		{"TailnetDNS", (&controller.TailnetDNSReconciler{
			Client: mgr.GetClient(), Scheme: scheme, OperatorNamespace: opts.Namespace,
			Recorder: mgr.GetEventRecorderFor("tailnet-operator"),
		}).SetupWithManager},
		{"TailnetPolicy", (&controller.TailnetPolicyReconciler{
			Metrics: metrics, Client: mgr.GetClient(), Scheme: scheme, OperatorNamespace: opts.Namespace,
			Recorder: mgr.GetEventRecorderFor("tailnet-operator"),
		}).SetupWithManager},
	}
	for _, s := range setups {
		if err := s.setup(mgr); err != nil {
			return nil, fmt.Errorf("setup %s controller: %w", s.name, err)
		}
	}
	if opts.ConsoleAPISubject != "" {
		if opts.ConsoleAPIService == "" {
			return nil, fmt.Errorf("console API: no Service name, so no certificate name")
		}
		// Every replica serves it; the Service spreads calls without leader election. The two
		// write paths are idempotent and guarded (pending hash, Pod UID), so a second replica
		// carrying out the same request changes nothing twice.
		api := &controller.ConsoleAPI{Client: mgr.GetClient(), OperatorNamespace: opts.Namespace, Subject: opts.ConsoleAPISubject,
			Metrics: metrics, Actions: opts.ConsoleAPIActions, FourEyes: opts.ConsoleAPIFourEyes}
		// Only the leader issues and rotates; every replica serves the pair of the Secret.
		certs := &controller.ServingCert{Client: mgr.GetClient(), Namespace: opts.Namespace, Service: opts.ConsoleAPIService}
		listener, listenErr := net.Listen("tcp", opts.ConsoleAPIBindAddress)
		if listenErr != nil {
			return nil, fmt.Errorf("listen console API: %w", listenErr)
		}
		// New fails as a whole: whatever goes wrong after this line closes the port again.
		defer func() {
			if err != nil {
				_ = listener.Close()
			}
		}()
		timeout := 20 * time.Second
		if err := mgr.Add(&runtimemanager.Server{Name: "console-api", ShutdownTimeout: &timeout,
			Listener: tls.NewListener(listener, &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: certs.GetCertificate}),
			Server: &http.Server{
				Handler: api.Handler(), MaxHeaderBytes: 64 << 10,
				ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute,
			}}); err != nil {
			return nil, fmt.Errorf("add console API: %w", err)
		}
		if err := mgr.Add(certs); err != nil {
			return nil, fmt.Errorf("add console API certificate: %w", err)
		}
	}
	if opts.BrokerBindAddress != "" {
		// Every replica serves it, like the console API: a token is its own proof, and the
		// approval a call depends on is read with each call.
		b := &controller.Broker{Client: mgr.GetClient(), OperatorNamespace: opts.Namespace, Metrics: metrics}
		timeout := 20 * time.Second
		server := &runtimemanager.Server{Name: "broker", ShutdownTimeout: &timeout, Server: &http.Server{
			Addr: opts.BrokerBindAddress, Handler: b.Handler(), MaxHeaderBytes: 16 << 10,
			ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute,
		}}
		var certs *controller.ServingCert
		if opts.BrokerService != "" {
			certs = &controller.ServingCert{Client: mgr.GetClient(), Namespace: opts.Namespace, Service: opts.BrokerService}
			listener, listenErr := net.Listen("tcp", opts.BrokerBindAddress)
			if listenErr != nil {
				return nil, fmt.Errorf("listen broker: %w", listenErr)
			}
			// New fails as a whole: whatever goes wrong after this line closes the port again.
			defer func() {
				if err != nil {
					_ = listener.Close()
				}
			}()
			// The client is a Gateway of the cluster, not ours, so TLS 1.2 is admitted.
			server.Listener = tls.NewListener(listener, &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: certs.GetCertificate})
		}
		if err := mgr.Add(server); err != nil {
			return nil, fmt.Errorf("add broker: %w", err)
		}
		if certs != nil {
			if err := mgr.Add(certs); err != nil {
				return nil, fmt.Errorf("add broker certificate: %w", err)
			}
		}
	}
	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		return nil, fmt.Errorf("add healthz: %w", err)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		return nil, fmt.Errorf("add readyz: %w", err)
	}
	return mgr, nil
}

func runtimeOptions(opts Options, scheme *runtime.Scheme) ctrl.Options {
	// Egress and its Services are namespace-scoped. Ingress and the shared child types are
	// cluster-wide, matching the chart RBAC. This is shared by production and envtest.
	nsCfg := map[string]cache.Config{opts.Namespace: {}}
	byObject := map[client.Object]cache.ByObject{
		&tnv1.TailnetEgress{}:         {Namespaces: nsCfg},
		&corev1.Service{}:             {Namespaces: nsCfg},
		&tnv1.TailnetIngress{}:        {},
		&tnv1.TailnetGateway{}:        {},
		&corev1.Secret{}:              {},
		&corev1.ConfigMap{}:           {},
		&corev1.Pod{}:                 {},
		&appsv1.Deployment{}:          {},
		&networkingv1.NetworkPolicy{}: {},
	}
	lease, renew, retry := 15*time.Second, 10*time.Second, 2*time.Second
	shutdown := 20 * time.Second
	return ctrl.Options{
		Scheme:                     scheme,
		Cache:                      cache.Options{ByObject: byObject},
		Metrics:                    metricsserver.Options{BindAddress: opts.MetricsBindAddress},
		HealthProbeBindAddress:     opts.HealthProbeBindAddress,
		LeaderElection:             opts.LeaderElection,
		LeaderElectionID:           LeaderElectionID,
		LeaderElectionNamespace:    opts.Namespace,
		LeaderElectionResourceLock: "leases",
		LeaseDuration:              &lease,
		RenewDeadline:              &renew,
		RetryPeriod:                &retry,
		GracefulShutdownTimeout:    &shutdown,
		// controller-runtime v0.25.1 renews during graceful shutdown, then cancels election.
		// Keep the Lease until expiry: a drain timeout does not prove all workers stopped.
		// main must exit immediately when Start returns, especially after leadership loss.
		LeaderElectionReleaseOnCancel: false,
		Controller:                    config.Controller{CacheSyncTimeout: opts.CacheSyncTimeout, SkipNameValidation: &opts.SkipNameValidation},
	}
}
