// Command tailnet-operator is the control plane. It watches Tailnet (cluster-scoped), TailnetEgress
// (namespaced, in its own namespace) and TailnetIngress (namespaced, in any tenant namespace), mints
// and rotates Headscale keys, and writes the per-CR agent Deployment + children. It never speaks
// tailscale — the agent does.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	"tsunaro.io/tailnet-operator/internal/manager"
)

func main() {
	leaderElection := leaderElectionFlag(flag.CommandLine)
	flag.Parse()
	ctrl.SetLogger(zap.New())
	l := ctrl.Log.WithName("setup")
	ns := os.Getenv("POD_NAMESPACE")
	if ns == "" {
		l.Error(nil, "POD_NAMESPACE is required")
		os.Exit(1)
	}
	image := os.Getenv("OPERATOR_IMAGE") // agent default = operator's own image
	imagePullSecrets, err := parseAgentImagePullSecrets(os.Getenv("AGENT_IMAGE_PULL_SECRETS"))
	if err != nil {
		l.Error(err, "invalid AGENT_IMAGE_PULL_SECRETS")
		os.Exit(1)
	}
	agentResources, err := parseAgentResources(os.Getenv("AGENT_RESOURCES"))
	if err != nil {
		l.Error(err, "invalid AGENT_RESOURCES")
		os.Exit(1)
	}
	scrapePeers, err := parseAgentScrapePeers(os.Getenv("AGENT_SCRAPE_PEERS"))
	if err != nil {
		l.Error(err, "invalid AGENT_SCRAPE_PEERS")
		os.Exit(1)
	}
	consoleSubject, err := parseConsoleAPISubject(os.Getenv("CONSOLE_API_SUBJECT"))
	if err != nil {
		l.Error(err, "invalid CONSOLE_API_SUBJECT")
		os.Exit(1)
	}
	consoleService, err := parseServiceName(os.Getenv("CONSOLE_API_SERVICE"))
	if err != nil {
		l.Error(err, "invalid CONSOLE_API_SERVICE")
		os.Exit(1)
	}
	consoleSubject, off := consoleAPISubjectFor(consoleSubject, consoleService)
	if off {
		l.Info("console API off: CONSOLE_API_SERVICE is not set, so its certificate has no name; upgrade the chart")
	}
	brokerService, err := parseServiceName(os.Getenv("BROKER_SERVICE"))
	if err != nil {
		l.Error(err, "invalid BROKER_SERVICE")
		os.Exit(1)
	}
	brokerAddress := ""
	if os.Getenv("BROKER_ENABLED") == "true" {
		brokerAddress = ":8083"
		if brokerService == "" {
			l.Info("broker without TLS: BROKER_SERVICE is not set, so its certificate has no name; upgrade the chart")
		}
	}
	mgr, err := manager.New(ctrl.GetConfigOrDie(), manager.Options{
		Namespace: ns, Image: image, AgentImagePullSecrets: imagePullSecrets, AgentResources: agentResources,
		AgentScrapePeers:   scrapePeers,
		LeaderElection:     *leaderElection,
		MetricsBindAddress: ":8080", HealthProbeBindAddress: ":8081",
		ConsoleAPISubject: consoleSubject, ConsoleAPIBindAddress: ":8082", ConsoleAPIService: consoleService,
		ConsoleAPIActions:  os.Getenv("CONSOLE_API_ACTIONS") == "true",
		ConsoleAPIFourEyes: os.Getenv("CONSOLE_API_FOUR_EYES") == "true",
		BrokerBindAddress:  brokerAddress, BrokerService: brokerService,
	})
	if err != nil {
		l.Error(err, "create manager")
		os.Exit(1)
	}
	l.Info("starting tailnet-operator", "namespace", ns, "leaderElection", *leaderElection)
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		l.Error(err, "manager exited")
		os.Exit(1)
	}
}

func leaderElectionFlag(fs *flag.FlagSet) *bool {
	return fs.Bool("leader-elect", true, "Elect one active operator using a namespaced Lease; disable only for a single non-overlapping process")
}

// parseConsoleAPISubject accepts only a ServiceAccount username, so a typo cannot authorize a
// human or a group. Empty disables the console API.
func parseConsoleAPISubject(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	parts := strings.Split(raw, ":")
	if len(parts) != 4 || parts[0] != "system" || parts[1] != "serviceaccount" ||
		len(validation.IsDNS1123Label(parts[2])) > 0 || len(validation.IsDNS1123Subdomain(parts[3])) > 0 {
		return "", fmt.Errorf("must be system:serviceaccount:<namespace>:<name>")
	}
	return raw, nil
}

// consoleAPISubjectFor decides whether the console API runs. It speaks TLS only and the name of
// its certificate is the name of its Service, so a subject without a Service — a chart older than
// this image — switches the API off and leaves everything else of the operator running. The
// second result asks the caller for one line in the log.
func consoleAPISubjectFor(subject, service string) (string, bool) {
	if subject != "" && service == "" {
		return "", true
	}
	return subject, false
}

// parseServiceName accepts only a Service name of the operator's own namespace: it becomes the
// one DNS name of that Service's certificate. Empty means no certificate of our own.
func parseServiceName(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if len(validation.IsDNS1123Label(raw)) > 0 {
		return "", fmt.Errorf("must be a DNS-1123 label")
	}
	return raw, nil
}

// parseAgentImagePullSecrets deliberately omits input values from errors: startup logs must not
// expose arbitrary environment contents, including malformed JSON or invalid Secret names.
func parseAgentImagePullSecrets(raw string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}
	var names []string
	if err := json.Unmarshal([]byte(raw), &names); err != nil || names == nil {
		return nil, fmt.Errorf("must be a JSON array of Kubernetes Secret names")
	}
	for i, name := range names {
		if len(validation.IsDNS1123Subdomain(name)) > 0 {
			return nil, fmt.Errorf("item %d must be a Kubernetes Secret name (DNS1123 subdomain, 1–253 characters)", i)
		}
	}
	return names, nil
}
