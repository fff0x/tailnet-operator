# tailnet-operator

Tsunaro — TailnetEgress, TailnetIngress and experimental kernel TailnetGateway for Headscale.

![Version: 0.33.1](https://img.shields.io/badge/Version-0.33.1-informational?style=flat-square)  ![AppVersion: v0.33.1](https://img.shields.io/badge/AppVersion-v0.33.1-informational?style=flat-square)

## Installation

```sh
helm install tailnet-operator oci://oci.tsunaro.io/charts/tailnet-operator \
  --version 0.33.1 --namespace tailnet-system --create-namespace
# or from a source checkout:
helm install tailnet-operator ./charts/tailnet-operator --namespace tailnet-system --create-namespace
```

Install one release per cluster. `namespace` defaults to the release namespace; a different value
must already exist (`--create-namespace` only creates the release namespace). Uninstall keeps the
namespace and the CRDs. The Tailnet CR, bootstrap key, Headscale policy and DNS wiring are described
in [INSTALL](../../docs/how-to/install-operator.md).

## CRDs

`task crds` generates `deploy/crds/` and copies the files into this chart's `crds/`. Helm installs
missing CRDs but never upgrades or removes them: use `task crd-upgrade KUBE_CONTEXT=<context>` for a
manual installation, or `install.crds: CreateReplace` / `upgrade.crds: CreateReplace` on a Flux
`HelmRelease`. Validate existing CRs against a new schema first ([OPERATIONS §5](../../docs/operations/validation.md)).

## Permissions

The operator never writes a CR spec. `Tailnet`, `TailnetEgress`, `TailnetIngress`, `TailnetSite` and
`TailnetGrant` are `get/list/watch` plus `status` and (where owner references need it) `finalizers`; `TailnetGateway`
additionally has `patch` on the main resource, used only to add or remove the `deletionPolicy: Delete`
teardown finalizer (identity fields stay immutable through CEL for every writer). Pods and
ReplicaSets are read-only; Services stay operator-namespace scoped; cert-manager access is limited to
`Certificate` objects. The generated [RBAC reference](../../docs/reference/rbac.md) lists every rule
and `task rbac-check` fails CI when chart and reference drift.

## Leader election and availability

`leaderElection.enabled: true` (default) runs all controllers on the elected replica; the Lease is
`tailnet-operator.tsunaro.io` in the operator namespace (15 s lease, 10 s renew, 2 s retry).
Updates use `RollingUpdate` with `maxSurge: 1`, `maxUnavailable: 0`; `replicas > 1` adds a
PodDisruptionBudget with `minAvailable: 1`, and `topologySpreadConstraints` can spread replicas.
With election disabled, only one replica is allowed and updates use `Recreate`. Do not run electing
and non-electing operators at the same time. Generated agents stay singletons; operator replicas do
not make agents highly available.

## Images and credentials

An empty `agentImage` inherits the operator image including its digest; an explicit agent repository
uses `Chart.appVersion` unless it sets its own tag or digest. Per-CR `spec.image`, then
`Tailnet.spec.proxy.image`, then the chart's agent image. `imagePullSecrets` configures the operator
pod; `agent.imagePullSecrets` is the default list of Secret **names** for generated agent pods, which
`Tailnet.spec.proxy.imagePullSecrets` replaces (`[]` clears). Each Secret must exist in the agent's
namespace — the operator never copies registry credentials.

## Agent resources

`agent.resources` defaults to requests of CPU `10m` and memory `32Mi`, with a memory limit of `128Mi`
and no CPU limit. Both ingress and egress select one whole block, without merging lower-tier keys:

1. `TailnetIngress.spec.resources` or `TailnetEgress.spec.resources`.
2. `Tailnet.spec.proxy.resources`.
3. The operator's chart-supplied `agent.resources`.

A CR/Tailnet block with both requests and limits unset falls through. Either non-nil map, even empty,
selects that block in the controller; Kubernetes serialization may omit empty maps.
Helm merges values separately: `agent.resources: {}` retains chart defaults. Use `agent.resources: null`
to disable the chart fallback (the operator receives `{}`), or null individual default keys to remove them.
The operator validates quantities at startup, rejecting negative values and requests above matching limits.
Direct binary runs with `AGENT_RESOURCES` absent, empty, or `{}` retain the zero default.

Changing effective resources updates agent pod templates. Each affected CR gets a `Recreate` restart
and its ephemeral node re-registers; expect a brief interruption. Higher-tier overrides remain unchanged.

## Network isolation

`networkPolicy.enabled` isolates the operator pod (agents have their own generated policies). Set the
Kubernetes API and Headscale CIDRs and ports explicitly — NetworkPolicy cannot select a hostname.
DNS defaults to kube-dns in `kube-system`; agent status traffic on TCP 9080 stays allowed; metrics
ingress on TCP 8080 is denied unless `networkPolicy.metricsPeers` lists the scraper.

## Monitoring

All monitoring objects are disabled by default and each needs its CRD installed:

- `monitoring.serviceMonitor.enabled` — operator metrics on TCP 8080 (`honorLabels: true` keeps the CR's `namespace` label).
- `monitoring.podMonitor.enabled` — agent `/metrics` on the `health` port (TCP 9080) in all namespaces unless `namespaceSelector` restricts it.
- `monitoring.rules.enabled` — the bundled PrometheusRule (13 alerts). Non-empty `rules.groups` replaces all of them.
- `monitoring.dashboard.enabled` — the bundled dashboard as `GrafanaDashboard` (Grafana Operator v5, selector `grafana.internal/instance: grafana`, datasource `datasourceName`) or `kind: ConfigMap` for sidecars. Non-empty `dashboard.json` replaces it.

A PodMonitor grants no network access; agent NetworkPolicies allow TCP 9080 from the operator
namespace only, so a scraper elsewhere needs its own additive policy. Key-expiry alert thresholds are
`monitoring.rules.apiKeyExpiryWarningSeconds` (7 d) and `authKeyExpiryWarningSeconds` (1 d); keep
them below half the configured key lifetime. Alert semantics and runbooks:
[OPERATIONS §6](../../docs/OPERATIONS.md).

## HTTP TLS termination

A `TailnetIngress` with a `mode: http` expose terminates TLS on the agent using a namespace-local
`kubernetes.io/tls` Secret or a cert-manager issuer ([USAGE §6.1](../../docs/how-to/ingress-https.md#terminate-tls-on-the-agent)).
The chart grants `Certificate` get/create/patch/delete for the issuer path; missing cert-manager CRDs
do not affect startup or L4 operation. Do not downgrade below v0.4.0 while HTTP CRs exist.
Backend TLS and expose timeouts require v0.5.0 agents, including explicit image overrides.
CA ConfigMaps are namespace-local; existing ConfigMap permissions cover inspection and watch.
See [compatibility](../../docs/reference/compatibility.md#http-extension-compatibility-v050) before enabling extensions or downgrading.

## Development

- `task chart` — helm-docs, lint, kubeconform, CRD/render drift and Go contract tests.
- `task deploy-gen` — regenerate `deploy/operator.yaml` from the default values.
- `task rbac-check` / `task rbac-gen` — compare or update [the RBAC reference](../../docs/reference/rbac.md).
- Chart destination: `OCI_CHART_PATH` in `Taskfile.yaml` plus `Chart.name`. Release tags publish the
  plain `Chart.version` (`0.33.1`, without `v`); branch builds publish `-dev.g<sha>` pre-releases.

## Values

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| admissionPolicy.enabled | bool | `false` | Render a ValidatingAdmissionPolicy with its binding (`validationActions: [Deny]`): only the console's ServiceAccount (with `console.enabled`) and the ServiceAccounts in `admissionPolicy.serviceAccounts` may create or update a TailnetGrant and update the status of a TailnetAccessRequest. Everyone else is refused, cluster-admin included. Deleting stays with RBAC. Needs Kubernetes 1.30 or later and at least one writer. To leave the policy in an emergency, delete the binding `<name>-grant-writers`. |
| admissionPolicy.serviceAccounts | list | `[]` | ServiceAccounts that may write TailnetGrants besides the console, each as `{namespace, name}`: for example the ServiceAccount a GitOps controller applies with. |
| agent.imagePullSecrets | list | `[]` | Default agent pull-secret names, e.g. [dockerconfig]. Tailnet.spec.proxy.imagePullSecrets overrides these. Secrets must exist in each agent namespace. |
| agent.resources | object | `{"limits":{"memory":"128Mi"},"requests":{"cpu":"10m","memory":"32Mi"}}` | Default agent resource block, below CR spec.resources and Tailnet.spec.proxy.resources (no per-key merging). Set null to disable chart defaults; {} does not clear Helm defaults. Changes restart agents that inherit them. Tenant LimitRanges must admit these values. |
| agentImage.digest | string | `""` | Agent digest. An entirely empty agentImage inherits the complete operator image, including its digest. |
| agentImage.repository | string | `""` | Agent repository; empty inherits image.repository. |
| agentImage.tag | string | `""` | Agent tag. With an explicit repository, empty uses Chart.appVersion; otherwise inherits image.tag. |
| broker.enabled | bool | `false` | On a hub: let spokes with `Tailnet.spec.hub` use the control server through this operator instead of holding a Headscale API key. The operator then answers token requests and the spokes' Headscale calls on TCP/8083 (Service `<name>-broker`), limited to each spoke's `tagPatterns`, and gains `patch` on `tailnets` for its record of the spokes' keys (annotation `tsunaro.io/spoke-keys`). A spoke gets a token only after a console admin approved its key, which needs `console.accessManagement.enabled`. Publish the Service over HTTPS: a spoke accepts an `https://` address only. |
| broker.httpRoute.hostnames | list | `[]` | Hostnames of the HTTPRoute; the host of the spokes' `spec.hub.url`. |
| broker.httpRoute.parentRefs | list | `[]` | Gateway API parents (`parentRefs` of an HTTPRoute) that publish the broker. The route forwards the path prefix `/v1/tailnets/` to the Service, with a `BackendTLSPolicy` while `broker.tls` is on. Empty renders no HTTPRoute: publish the Service yourself. |
| broker.tls | bool | `true` | Let the broker speak TLS inside the cluster: the operator issues its certificate itself for `<name>-broker.<namespace>.svc`, in the Secret `<name>-broker-tls`, with the CA in the ConfigMap `<name>-broker-ca`. With `broker.httpRoute.parentRefs` the chart renders the matching `BackendTLSPolicy`; a route of your own needs that policy, or a TailnetIngress with `backend.tls`, or the Gateway speaks plain HTTP to a backend that expects TLS. `false` leaves the hop from the Gateway to the operator in plain HTTP. |
| console.accessManagement.audit.existingClaim | string | `""` | Use this PersistentVolumeClaim instead of creating one (for example after a restore). |
| console.accessManagement.audit.size | string | `"1Gi"` | Size of the audit volume. The log is never rotated; a change is about 1 KiB. |
| console.accessManagement.audit.storageClassName | string | `""` | StorageClass of the audit volume. Empty: the cluster's default. |
| console.accessManagement.enabled | bool | `false` | Let console admins create, extend and revoke TailnetGrants, and people request access that admins approve. Adds create/update/patch on TailnetGrants and get/list/watch/create on TailnetAccessRequests (with their status) to the console's ClusterRole (delete only with `retentionDays`), a PersistentVolumeClaim `<name>-console-audit` for the hash-chained audit log, a ConfigMap `<name>-console-audit` with the chain's head that only the console may write, and the console's metrics on port 8081 (`metrics`). Admins also approve a pending spoke fragment, restart a stale gateway Pod and approve or withdraw a spoke's access to the control server (`broker.enabled`); the operator carries these out, so it gains `patch` on `tailnets` (annotations only) and `delete` on Pods in its namespace, and its console API serves the write paths. Apply the TailnetAccessRequest CRD before the upgrade (`task crd-upgrade`). |
| console.accessManagement.fourEyes | bool | `false` | Four-eyes approval: an admin's new grant or extension becomes a request that another admin approves, and a user's request needs two admins. Revoking acts at once. With only one admin, nothing can be approved. |
| console.accessManagement.requestLimits.open | int | `15` | How many requests of one person may wait for a decision at the same time. The console counts what a person asks for as a user and refuses the next request with status 429; it does not limit the requests of an admin. 0 switches the limit off. |
| console.accessManagement.requestLimits.openTotal | int | `150` | How many requests of all persons together may wait for a decision. Above it the console refuses every further request of a user with status 429, whoever makes it, until an admin decides some; the requests of an admin are not counted. 0 switches the limit off. |
| console.accessManagement.requestLimits.per15Minutes | int | `3` | How many requests one person may make as a user within 15 minutes, whatever became of them. 0 switches the limit off. |
| console.accessManagement.requestLimits.per15MinutesTotal | int | `30` | How many requests all persons together may make as users within 15 minutes, whatever became of them. 0 switches the limit off. |
| console.accessManagement.retentionDays | int | `30` | Days after which the console deletes its expired grants (once the operator reports them `Expired`) and decided requests, and lets pending requests expire. Every deletion is in the audit log first. 0 deletes nothing and gives the console no `delete` right. |
| console.enabled | bool | `false` | Render the web console `<name>-console` (Deployment, Service on port 8080, ServiceAccount, ClusterRole with get/list/watch on Tailnets, TailnetIngresses, TailnetEgresses, TailnetSites and TailnetGrants) and the operator's console API `<name>-console-api` on port 8082 (Service, ClusterRole to create TokenReviews). The API speaks TLS: the operator issues its certificate itself and renews it, in the Secret `<name>-console-api-tls` and the ConfigMap `<name>-console-api-ca`; in the first minutes after an install or upgrade the console's pages therefore lack the data from Headscale. Raise chart and image together. It only reads unless `console.accessManagement.enabled`. Expose the console with a TailnetIngress in mode `http`; see `deploy/examples/console-ingress.yaml`. |
| console.networkPolicy.idpCIDRs | list | `[]` | Identity provider CIDRs the console may dial (not hostnames). Required when `networkPolicy.enabled` and `console.enabled`. |
| console.networkPolicy.idpPorts | list | `[443]` | Identity provider TCP ports. |
| console.networkPolicy.ingressPeers | list | `[{"podSelector":{"matchLabels":{"app.kubernetes.io/name":"tailnet-ingress"}}}]` | Peers that may reach the console on TCP/8080: the agent of the console's TailnetIngress. Without a namespaceSelector a peer is in the release namespace. Provider cilium translates them to `fromEndpoints` (no ipBlock) and also admits the node (`host`) for the probes. |
| console.oidc.adminGroup | string | `""` | Group whose members are admins. Required when enabled. |
| console.oidc.clientID | string | `""` | OIDC client ID. Required when enabled. |
| console.oidc.clientSecretRef.key | string | `"clientSecret"` | Key of the client secret in that Secret. |
| console.oidc.clientSecretRef.name | string | `""` | Secret in the release namespace holding the client secret. Required when enabled. |
| console.oidc.issuer | string | `""` | OIDC issuer URL (https). Required when enabled. |
| console.oidc.scopes | list | `["openid","profile","email","groups"]` | Requested scopes; must contain `openid`. The role comes from the `groups` claim (ID token, else UserInfo). |
| console.oidc.userGroup | string | `""` | Group whose members are users. Empty: every signed-in person is a user. |
| console.resources | object | `{"limits":{"memory":"128Mi"},"requests":{"cpu":"10m","memory":"64Mi"}}` | Console resource requests and limits. GOMEMLIMIT follows limits.memory. |
| console.url | string | `""` | Public https URL of the console, without a path. Register `<url>/auth/callback` as the redirect URI at the identity provider. Required when enabled. |
| env.extra | list | `[]` | Additional EnvVar entries. POD_NAMESPACE, OPERATOR_IMAGE, AGENT_IMAGE_PULL_SECRETS, AGENT_RESOURCES, SSL_CERT_FILE and SSL_CERT_DIR are reserved. |
| fullnameOverride | string | `""` | Override the resource name with a letter-first DNS label (at most 53 characters). Install only one operator per cluster. |
| gateway.ciliumEgressPolicy | bool | `false` | Let the operator write `CiliumEgressGatewayPolicy` objects (`cilium.io/v2`, cluster-scoped: `get`, `create`, `patch`, `delete`). Needed for `spec.egress.cilium` of a TailnetGateway; without it such a gateway reports `EgressPolicy=False/Forbidden`. The right covers every policy of that kind in the cluster, because RBAC cannot limit it to the names the operator uses. Needs Cilium with the egress gateway enabled. |
| headscale.caConfigMapRef.key | string | `"ca.crt"` | Key of the PEM bundle in that ConfigMap. |
| headscale.caConfigMapRef.name | string | `""` | ConfigMap in the operator namespace holding a PEM bundle the operator trusts for an https `apiUrl` in addition to the public roots (the issuer CA behind Headscale's own certificate). Empty: public roots only. |
| image.digest | string | `""` | Optional sha256 digest; takes precedence over the tag. |
| image.pullPolicy | string | `"IfNotPresent"` | Operator pull policy. |
| image.repository | string | `"docker.io/ff0x/tailnet-operator"` | Operator image repository. Verify mirror availability before installation. |
| image.tag | string | `""` | Image tag; empty uses Chart.appVersion. |
| imagePullSecrets | list | `[]` | Pull-secret references for the operator pod, e.g. [{name: dockerconfig}]. |
| leaderElection.enabled | bool | `true` | Elect one active operator using a Lease in the operator namespace. Disable only for a single replica with Recreate updates. |
| monitoring.dashboard.allowCrossNamespaceImport | bool | `true` | Allow Grafana Operator to import into matching instances in other namespaces. |
| monitoring.dashboard.datasourceName | string | `"Prometheus"` | Grafana Operator datasource name mapped to the bundled DS_PROMETHEUS input. Sidecar users must configure input substitution separately. |
| monitoring.dashboard.enabled | bool | `false` | Render the bundled dashboard, or the json override below. Disabled by default. |
| monitoring.dashboard.folder | string | `"Tailnet"` | Grafana Operator dashboard folder. |
| monitoring.dashboard.instanceSelector | object | `{"matchLabels":{"grafana.internal/instance":"grafana"}}` | Grafana Operator instance selector. |
| monitoring.dashboard.json | string | `""` | Nonempty JSON replaces the bundled dashboard; custom JSON is not template evaluated. |
| monitoring.dashboard.kind | string | `"GrafanaDashboard"` | GrafanaDashboard requires Grafana Operator v5 CRDs; ConfigMap supports dashboard sidecars. |
| monitoring.dashboard.labels | object | `{"grafana_dashboard":"1"}` | Labels for the dashboard resource, including the optional ConfigMap sidecar label. |
| monitoring.podMonitor.enabled | bool | `false` | Scrape generated agents on health TCP/9080 and gateways on kernel-health TCP/8080 + metrics-dns TCP/9153. Requires PodMonitor CRD; allow your Prometheus through scrapeFrom. |
| monitoring.podMonitor.interval | string | `"30s"` | Agent scrape interval. |
| monitoring.podMonitor.labels | object | `{}` | Additional PodMonitor labels for your Prometheus selector. |
| monitoring.podMonitor.namespaceSelector | object | `{"any":true}` | Agent namespace selection. Set any: false with matchNames to restrict namespaces; any: false without names selects only the PodMonitor namespace. |
| monitoring.podMonitor.scrapeFrom | list | `[]` | NetworkPolicy peers (namespaceSelector / podSelector / ipBlock) that may scrape the generated agents on TCP/9080, rendered into every agent NetworkPolicy next to the operator. Empty adds none. Gateways carry no policy. |
| monitoring.rules.apiKeyExpiryWarningSeconds | int | `604800` | API-key expiry warning threshold in seconds (7 days). For shorter key lifetimes, set below half-life to avoid warning before normal rotation. |
| monitoring.rules.authKeyExpiryWarningSeconds | int | `86400` | Egress/ingress auth-key expiry warning threshold in seconds (1 day). For shorter key lifetimes, set below half-life to avoid warning before normal rotation. |
| monitoring.rules.enabled | bool | `false` | Render a PrometheusRule. Requires Prometheus Operator CRDs. |
| monitoring.rules.groups | list | `[]` | Nonempty groups replace all bundled rules, without merging or template evaluation. |
| monitoring.serviceMonitor.enabled | bool | `false` | Requires Prometheus Operator CRDs. Disabled for a fresh Kubernetes installation. |
| monitoring.serviceMonitor.interval | string | `"30s"` | Scrape interval. |
| monitoring.serviceMonitor.labels | object | `{}` | Additional ServiceMonitor labels for your Prometheus selector. |
| namespace | string | `""` | Operator namespace; empty uses the Helm release namespace. Bootstrap and working keys live here. |
| networkPolicy.brokerPeers | list | `[]` | Peers (namespaceSelector / podSelector; no ipBlock under provider cilium) permitted to reach the broker on TCP/8083 when `broker.enabled`: the Pods of the Gateway that publishes it. Empty denies broker ingress when isolation is enabled. Under provider cilium `broker.enabled` puts the operator into default deny for ingress, as `console.enabled` does. |
| networkPolicy.cilium.headscalePeers | list | `[{"podSelector":{"matchLabels":{"app.kubernetes.io/name":"headscale"}}}]` | Headscale peers for provider cilium (namespaceSelector / podSelector; no ipBlock). Without a namespaceSelector the peer is scoped to the operator namespace. Set to `[]` when the Headscale control plane is reached by IP via `headscaleCIDRs` instead. |
| networkPolicy.dnsPeers | list | `[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"kube-system"}},"podSelector":{"matchLabels":{"k8s-app":"kube-dns"}}}]` | DNS NetworkPolicy peers; customize for NodeLocal DNS or a different resolver. |
| networkPolicy.enabled | bool | `false` | Enable operator isolation. With provider kubernetes this requires explicit kubeAPI and Headscale CIDRs; CNI Service-DNAT behavior must be checked locally. |
| networkPolicy.headscaleCIDRs | list | `[]` | Headscale API endpoint CIDRs (not hostnames). Required for provider kubernetes; optional for provider cilium (renders a `toCIDR` egress for a remote Headscale). Update when the DNS address changes; prefer the stable control-plane IPs over resolver-dependent values. |
| networkPolicy.headscalePorts | list | `[443,8080]` | Headscale REST API TCP ports. |
| networkPolicy.kubeAPICIDRs | list | `[]` | API endpoint and/or Service CIDRs appropriate for your CNI, e.g. [10.96.0.1/32]. Required for provider kubernetes. |
| networkPolicy.kubeAPIPorts | list | `[443,6443]` | Kubernetes API TCP ports. |
| networkPolicy.metricsPeers | list | `[]` | Peers permitted to scrape metrics (provider kubernetes). Empty denies metrics ingress when isolation is enabled. |
| networkPolicy.provider | string | `"kubernetes"` | `kubernetes` renders a NetworkPolicy (ingress and egress, ipBlock-based). `cilium` renders a CiliumNetworkPolicy using `toEntities: kube-apiserver`, label selectors and `toCIDR`; ipBlock peers in `dnsPeers`/`cilium.headscalePeers` are rejected, requires the cilium.io/v2 CRDs. Its ingress stays open without the console; with `console.enabled` only the console reaches TCP/8082, while metrics (8080) and health (8081) stay open to all (`metricsPeers` is not applied). For a Headscale that lives outside the cluster (shared control plane, spoke clusters) set `cilium.headscalePeers: []` and populate `headscaleCIDRs` — the template renders a `toCIDR` egress for the Headscale IPs on `headscalePorts`. |
| networkPolicy.spokeCIDRs | list | `[]` | Spoke API server CIDRs the operator may dial directly (an address outside the cluster). Empty adds nothing. |
| networkPolicy.spokePeers | list | `[]` | Peers (namespaceSelector / podSelector; no ipBlock under provider cilium) the operator may dial for `Tailnet.spec.policy.spokes[]`. A spoke API server reached through a TailnetEgress is that CR's agent pod: select `app.kubernetes.io/name: tailnet-egress` + `app.kubernetes.io/instance: <egress name>` and put its listen port into `spokePorts`. Empty adds nothing. |
| networkPolicy.spokePorts | list | `[443,6443]` | TCP ports for `spokePeers` and `spokeCIDRs`; an egress agent listens on its target's listen port (first target 10000). |
| podSecurityContext | object | `{"runAsGroup":65532,"runAsNonRoot":true,"runAsUser":65532,"seccompProfile":{"type":"RuntimeDefault"}}` | Pod security context; the scratch image requires a numeric non-root UID. |
| policy.fragmentReader.configMaps | list | `[]` | Fragment ConfigMaps (operator namespace) the reader may read; usually the spoke Tailnet's `<tailnet>-policy-fragment`. |
| policy.fragmentReader.enabled | bool | `false` | On a spoke: render a ServiceAccount, a Role limited to get/list/watch on the listed fragment ConfigMaps, a RoleBinding and a long-lived token Secret `<name>-fragment-reader-token`. Build the hub's spoke kubeconfig from that token and this cluster's CA. |
| policy.fragmentReader.restartGateways | list | `[]` | TailnetGateways of this cluster whose Pod a console admin on the hub may restart, by name (the console shows which routes the Pod does not advertise yet). Adds `get`/`delete` on the Pod `<name>-0` in this namespace to the reader's Role and, because TailnetGateways are cluster-scoped, a ClusterRole with `get`/`list`/`watch` on `tailnetgateways`. Empty: the hub sees no gateway of this cluster. A restart interrupts this cluster's subnet routes and split DNS for a few seconds. |
| policy.fragmentReader.routeConfigMaps | list | `[]` | ConfigMaps (operator namespace) the hub may write routes into, by name: the `routes.fromHub.configMap` of this cluster's TailnetGateways. Adds `get`/`update` on exactly these ConfigMaps to the reader's Role; the operator creates them. Empty: the hub cannot name a route. Whoever holds the reader token can then make these gateways advertise any route inside their `routes.fromHub.allowed` after the next Pod restart. |
| replicas | int | `1` | Operator replicas; more than one requires leaderElection.enabled. A PDB with minAvailable=1 is rendered for multiple replicas. |
| resources | object | `{"limits":{"memory":"192Mi"},"requests":{"cpu":"25m","memory":"64Mi"}}` | Operator resource requests and limits. GOMEMLIMIT follows limits.memory. |
| securityContext | object | `{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"readOnlyRootFilesystem":true}` | Operator container hardening. Agents are configured separately by the controller. |
| topologySpreadConstraints | list | `[]` | Optional operator pod topology spread constraints. Supply a labelSelector matching app.kubernetes.io/name: tailnet-operator. |
