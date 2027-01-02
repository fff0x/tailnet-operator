---
title: "Run the gateway (subnet router + split-DNS)"
weight: 90
description: "One-time wiring (kernel prerequisites, LB pool, split-DNS, CoreDNS forward) and the complete worked example of a TailnetGateway with LB pool, iBGP, split-DNS and site."
---

Optional. A `TailnetGateway` is the operator-managed subnet router and resolver in one Pod: kernel Tailscale advertising
`routes.lan ∪ service.tailnetLBCIDR ∪ {egress targets}/32`, and a CoreDNS serving the hosts file of
[DNS with CoreDNS](dns-coredns.md) as the authoritative zone. It is fresh-only — a new node with a persistent identity; an existing
router is never adopted. The complete worked example (manifest, LB pool, iBGP, split-DNS, site) is
[the worked example](#worked-example); the contract
(receipts, immutability, deletion) is the [gateway reference](../reference/gateway.md).

## Prerequisites

| Requirement | Why | Check |
| --- | --- | --- |
| `/dev/net/tun` on the nodes and `net.ipv4.ip_forward=1` visible in the Pod network namespace (Talos inherits it from the host; elsewhere allow the namespaced `net.ipv4.ip_forward` unsafe sysctl) | kernel Tailscale; an unprivileged init container only *checks* and fails startup otherwise | `kubectl -n tailnet-system logs prod-1-gw-0 -c kernel-preflight` after the first start |
| Pod Security admission in the operator namespace permits `NET_ADMIN` (level `privileged`, or an exemption) | the Tailscale container needs exactly that capability, no host network, no privilege escalation | `kubectl get ns tailnet-system -o jsonpath='{.metadata.labels}'` |
| A LoadBalancer implementation with a pool whose selector matches `service.poolLabels` and whose CIDR contains `service.loadBalancerIP` | the LB IP is the split-DNS nameserver peers dial; `tailnetLBCIDR` is advertised so peers reach every IP of the pool | `kubectl -n tailnet-system get svc prod-1-gw` shows an `EXTERNAL-IP` |
| A free, stable ClusterIP for `dns.serviceClusterIP` | the cluster CoreDNS forwards the zone to it; immutable | `kubectl get svc -A -o jsonpath='{.items[*].spec.clusterIP}' \| tr ' ' '\n' \| grep 10.96.0.54` prints nothing before creation |
| `Tailnet.spec.policy.mode: Apply` with the gateway tag in `routeApprovers` — or a hand-maintained policy with matching `tagOwners` and `autoApprovers.routes` | routes are approved automatically only when the operator owns the policy | `kubectl get tailnet corp` shows `POLICY=Applied` |
| Headscale `dns.nameservers.split` for the zone → the LB IP (manual; Headscale has no DNS API) | peers must ask the gateway for `*.<zone>` | `Tailnet` reports `SplitDNS=Configured` once an agent's netmap shows it; `Missing`/`Mismatch` otherwise |
| Backup of the state Secret and the receipt ConfigMaps | the node identity lives there; without them the gateway is a new node | [State, backup and loss](../operations/state-backup.md) |

## Order

1. Pool and (if used) BGP for the tailnet LB range exist and announce.
2. `Tailnet.spec.policy` is `Apply` ([Apply](policy.md#apply)) or the policy carries the tag and routes by hand.
3. Apply the `TailnetGateway` with `suspend: false` ([worked example](#worked-example)). Within about a minute:
   `kubectl get tailnetgateway` → `READY=FreshRuntimeReady`; `RoutesInSync=True/Approved` after the
   next policy reconcile (`policy.driftCheckInterval`, by default ≤ 5 min).
4. Set the Headscale split-DNS entry; add the cluster CoreDNS `forward` for the zone to
   `dns.serviceClusterIP` ([Wire the cluster CoreDNS](dns-coredns.md#wire-the-cluster-coredns) form, upstream = the gateway's DNS Service). Repeat both for
   every `dns.extraZones[]` zone the gateway serves for a legacy network ([Extra zones for corporate resolvers](#extra-zones-for-corporate-resolvers)).
5. Declare the LAN as a `TailnetSite` ([Declare a site network](site-network.md)) so overlaps are blocked and the site has a status.
6. Verify from both sides: a Pod resolves `api.<zone>` through the cluster CoreDNS; a tailnet peer
   resolves `router.<zone>` through split-DNS and reaches `192.0.2.1` through the gateway.

Done when `Ready=True`, `RoutesInSync=True/Approved`, `ServiceReady=True/LoadBalancerAssigned`,
`WorkloadCurrent=True/PodCurrent`, and the alert `TailnetGatewayFreshBlocked` is silent.
`ClusterDNSForward` and `StaleNodes` stay `Unknown/ExternallyManaged`: they are yours.

## Afterwards

The operator never restarts the gateway Pod on its own. Image and route changes are written into
the StatefulSet template and applied when *you* delete `prod-1-gw-0`
(`WorkloadCurrent=False/PodTemplateStale` until then) — with `kubectl`, or from the console, which
names every stale gateway and restarts it on an admin's request
([console](../console/spokes-gateways.md)). Rollback of the operator keeps the gateway running — see the
[rollback table](../reference/gateway.md#rollback); a downgrade below 0.11.0 is not supported for an
existing gateway. Deleting the CR with the default `deletionPolicy: Retain` keeps node, Secret and
resources, except the `CiliumEgressGatewayPolicy` of `spec.egress`, which the CR owns; `Delete` is the explicit teardown ([deletion](../reference/gateway.md#deletion)).

## Worked example

*`prod-1` sits in a datacenter LAN `192.0.2.0/24` (router `192.0.2.1`). Tailnet peers must reach
that LAN, the cluster's tailnet-facing LoadBalancer IPs, and every egress target the operator
manages — and resolve `*.prod-1.tailnet.example.internal` from the gateway. The
cluster already runs Cilium with an IP pool and iBGP to the LAN router.*

A `TailnetGateway` is one kernel-mode Tailscale Pod (subnet router, `NET_ADMIN`, no host
network) plus a CoreDNS that serves the operator's hosts file as an authoritative zone. The CR is
**fresh-only**: it creates a new node with a persistent identity and never adopts, updates or
replaces an existing router ([reference](../reference/gateway.md)). One-time wiring (kernel
prerequisites, LB pool, Headscale split-DNS, cluster CoreDNS forward) is in
[the one-time wiring above](#prerequisites); this recipe is the manifest and
how to read it.

## The gateway

```yaml
apiVersion: tsunaro.io/v1alpha1
kind: TailnetGateway
metadata:
  name: prod-1-gw                        # cluster-scoped; also names the LoadBalancer Service
spec:
  suspend: false                         # default true: nothing is created until you opt in
  deletionPolicy: Retain                 # CR deletion keeps node, Secret and resources (Delete = teardown)
  tailnetRef: { name: corp }
  hostname: prod-1-gw                    # Headscale node name; immutable
  tags: [tag:fabric]                     # default; must be in policy.routeApprovers for auto-approval
  stateSecretRef: { name: prod-1-gw-state }   # created empty by the operator, holds the node identity
  image: ghcr.io/tailscale/tailscale:v1.104.4 # kernel tailscale; a version tag or digest, never :latest
  routes:
    lan: [192.0.2.0/24]                  # the site LAN; 1–128 IPv4 prefixes
    advertiseEgressTargets: true         # default: every literal TailnetEgress target becomes a /32 route
  service:
    loadBalancerIP: 198.51.100.17        # the split-DNS nameserver address peers will use; immutable
    tailnetLBCIDR: 198.51.100.0/24       # the whole LB pool is advertised, so peers reach every LB IP
    poolLabels:
      io.cilium/lb-pool: tailnet         # how your LB implementation picks the pool (labels on the Service)
  dns:
    zone: prod-1.tailnet.example.internal    # = the split zone of Tailnet.spec.dns.ingressNameTemplate
    serviceName: prod-1-gw-dns           # in-cluster DNS Service for the CoreDNS forward
    serviceClusterIP: 10.96.0.54         # stable, must be free in the Service CIDR; immutable
    image: docker.io/coredns/coredns:1.15.0
    staticRecords:
      - name: api                        # api.prod-1.tailnet.example.internal
        target: kube-api-platform.prod-1.tailnet.example.internal   # CNAME to a TailnetIngress name (agents change IP; never pin)
      - name: router                     # router.prod-1.tailnet.example.internal
        address: 192.0.2.1               # A record for a fixed LAN host
    wildcardAddress: 198.51.100.80       # *.prod-1.… → shared Envoy gateway (ingress over HTTPS); dynamic names win
```

What the operator does with it, in order: render and validate; create the empty state Secret;
mint a tag-bound 24 h pre-auth key; create ServiceAccount, Role, RoleBinding, PDB, three
Services (`prod-1-gw` LoadBalancer :53, `prod-1-gw-dns` ClusterIP :53, `prod-1-gw-headless`), the
`-coredns` ConfigMap and the StatefulSet (nine objects, StatefulSet last); write the immutable `-fresh` receipt; then report `Ready` once the Pod runs,
the node is online and advertises the planned routes. The advertised set is
`routes.lan ∪ tailnetLBCIDR ∪ {egress targets}/32`, plus the accepted routes of `routes.fromHub`
([Site network](site-network.md#let-the-hub-name-the-routes-of-a-spoke-gateway)) — here `192.0.2.0/24`, `198.51.100.0/24` and,
from [Reach a database at the site](egress.md#reach-a-database-at-the-site), `10.0.10.20/32`. When the Tailnet owns its
policy (`policy.mode: Apply`) the policy controller renders `tag:fabric` into `tagOwners` and every
route into `autoApprovers.routes` and approves them within one policy reconcile
(`policy.driftCheckInterval`, by default ≤ 5 min); otherwise
approve in Headscale. With `policy.routeBinding: Node` the policy carries no generated
`autoApprovers`; the operator approves the routes on the gateway's own node (`status.nodeId`) as
soon as the node registers or its routes change
([Policy § Bind route approval to nodes](policy.md#bind-route-approval-to-nodes)).

Turn `advertiseEgressTargets` off when every egress host already lies inside `routes.lan`:
covered `/32`s are not deduplicated, and each new or deleted `TailnetEgress` would mark the Pod
template stale until you delete the Pod.

## Site-provided pieces

The operator configures none of these; it only depends on them.

**LB pool.** The gateway's Service carries the labels from `service.poolLabels`; your pool selects on
them, and the default pool excludes them so ordinary Services never land in the tailnet range:

```yaml
apiVersion: cilium.io/v2
kind: CiliumLoadBalancerIPPool
metadata: { name: tailnet }
spec:
  blocks: [{ cidr: 198.51.100.0/24 }]
  serviceSelector: { matchLabels: { io.cilium/lb-pool: tailnet } }
---
apiVersion: cilium.io/v2
kind: CiliumLoadBalancerIPPool
metadata: { name: default }
spec:
  blocks: [{ cidr: 198.51.101.0/24 }]
  serviceSelector:
    matchExpressions: [{ key: io.cilium/lb-pool, operator: NotIn, values: [tailnet] }]
```

**Cloud load-balancer controllers.** On clusters that run a cloud controller manager
(Hetzner, AWS, GCP, …) a `LoadBalancer` Service without a class is claimed by the cloud
provider, which provisions an external load balancer, usually cannot carry UDP/53 and
never hands out an address from your in-cluster pool: the gateway stays
`ServiceReady=False/LBPending` and peers get no resolver. Hand the Service to the
in-cluster implementation explicitly:

```yaml
  service:
    loadBalancerIP: 198.51.100.17
    loadBalancerClass: io.cilium/l2-announcer   # or io.cilium/bgp-control-plane, metallb.io/metallb, …
```

The class is part of the pinned identity: add it before the first reconcile, or recreate the
gateway with `deletionPolicy: Delete`. Bare-metal clusters without a cloud controller do not
need it.

**iBGP.** Tailnet peers reach `198.51.100.0/24` through the gateway (it is an advertised route); the
*LAN* reaches those addresses only if the nodes announce them. With Cilium's BGP control plane,
one instance in the site ASN peering with the LAN router (MetalLB or kube-vip speakers do the same
job):

```yaml
apiVersion: cilium.io/v2
kind: CiliumBGPClusterConfig
metadata: { name: site }
spec:
  bgpInstances:
    - name: lan
      localASN: 65010
      peers:
        - name: router
          peerASN: 65010                 # same ASN = iBGP
          peerAddress: 192.0.2.1
          peerConfigRef: { name: router }
---
apiVersion: cilium.io/v2
kind: CiliumBGPPeerConfig
metadata: { name: router }
spec:
  families:
    - afi: ipv4
      safi: unicast
      advertisements: { matchLabels: { advertise: lb } }
---
apiVersion: cilium.io/v2
kind: CiliumBGPAdvertisement
metadata: { name: lb, labels: { advertise: lb } }
spec:
  advertisements:
    - advertisementType: Service
      service: { addresses: [LoadBalancerIP] }
      selector: { matchExpressions: [{ key: io.cilium/lb-pool, operator: Exists }] }
```

**Headscale split-DNS.** Peers resolve the zone at the gateway's LoadBalancer IP (Headscale has no
API for this; the Tailnet's `SplitDNS` condition reads the result back from an agent's netmap):

```yaml
dns:
  nameservers:
    split:
      prod-1.tailnet.example.internal: [198.51.100.17]
```

**Cluster CoreDNS.** Pods ask `kube-system` CoreDNS; forward the zone to the gateway's ClusterIP
Service (or to the resolver from [Bring your own resolver](dns-coredns.md#serve-the-file)):

```corefile
prod-1.tailnet.example.internal:53 {
    errors
    cache 30
    forward . 10.96.0.54 { prefer_udp }
}
```

## Declare the LAN as a site

The gateway advertises `192.0.2.0/24`; a `TailnetSite` makes that network a first-class object with
`Advertised`/`Approved`/`Ready`, metrics and the overlap guard of [Declare a site network](site-network.md).
`advertisedBy` is omitted, so the advertiser tags default to `policy.routeApprovers` — the gateway's tag:

```yaml
apiVersion: tsunaro.io/v1alpha1
kind: TailnetSite
metadata: { name: prod-1-lan }
spec:
  tailnetRef: { name: corp }
  prefixes: [192.0.2.0/24]
  owner: platform
  description: prod-1 datacenter LAN, advertised by prod-1-gw
```

Do **not** list the LAN or the LB CIDR in `Tailnet.spec.reservedNetworks` — those are routes the
gateway advertises, so they are site material, not protected space.

## Check

```sh
kubectl get tailnetgateway prod-1-gw
# NAME        HOSTNAME    SUSPENDED   READY               AGE
# prod-1-gw   prod-1-gw   false       FreshRuntimeReady   5m
kubectl get tailnetgateway prod-1-gw -o jsonpath='{.status.nodeId} {.status.ipv4}{"\n"}{range .status.conditions[*]}{.type}={.status}/{.reason}{"\n"}{end}'
# 42 100.64.0.17
# Ready=True/FreshRuntimeReady  RoutesInSync=True/Approved  WorkloadCurrent=True/PodCurrent  ServiceReady=True/LoadBalancerAssigned
kubectl get tailnetgateway prod-1-gw -o jsonpath='{.status.conditions[?(@.type=="ServiceReady")].message}{"\n"}'
# the LoadBalancer Service is assigned 198.51.100.17
kubectl -n tailnet-system exec deploy/headscale -- headscale nodes list-routes
# prod-1-gw: 192.0.2.0/24, 198.51.100.0/24, 10.0.10.20/32 — all approved
kubectl -n billing exec deploy/app -- getent hosts api.prod-1.tailnet.example.internal   # in-cluster path
# from a tailnet peer:
dig +short router.prod-1.tailnet.example.internal                                        # 192.0.2.1 via split-DNS
kubectl get tailnetsite prod-1-lan                                                       # READY=Ready
```

| Symptom | Meaning | Fix |
| --- | --- | --- |
| `Ready=False/Provisioning` for minutes | Pod not yet running | `kubectl -n tailnet-system describe pod prod-1-gw-0`: image pull, kernel preflight (`/dev/net/tun`, `ip_forward`), Pod Security admission |
| `Ready=False/FreshBlocked` | bootstrap blocked: key expired before registration, receipt or template drift, a pool key colliding with an operator label, or children of an earlier bootstrap that stopped halfway | alert `TailnetGatewayFreshBlocked`; runbook [OPERATIONS](../OPERATIONS.md#monitoring-gateway-fresh-blocked). Leftovers: set `deletionPolicy: Delete`, delete the CR, recreate it — the teardown removes everything carrying the Gateway's label |
| `RoutesInSync=False/NotApproved` | a route of the spec is advertised but not approved | `policy.mode: Apply` with the tag in `routeApprovers`, or approve in Headscale |
| `ServiceReady=False/LBPending` | no LoadBalancer address | pool CIDR contains `loadBalancerIP`, selector matches `poolLabels`, LB controller healthy; `Ready` does not wait for this |
| `WorkloadCurrent=False/PodTemplateStale` | image or route change written to the template | delete Pod `prod-1-gw-0` when convenient, with `kubectl` or from the [console](../console/spokes-gateways.md); the running Pod keeps serving |
| `WorkloadCurrent=False/WorkloadUpdateBlocked` | an IPv6 route, a `tailnetLBCIDR` that no longer contains the LB IP, or an unverified StatefulSet | revert the spec; IPv6 routes are not supported yet |
| `ClusterDNSForward`, `StaleNodes` `Unknown/ExternallyManaged` | by design | the CoreDNS forward and old Headscale nodes are yours |
| peers resolve nothing | split-DNS or route | `nameservers.split` points at `198.51.100.17`; `198.51.100.0/24` approved; `dig @198.51.100.17` from a peer |

## After creation

| Change | Effect |
| --- | --- |
| `image`, `dns.image`, `flowEnforcement`, `routes.*`, `service.tailnetLBCIDR`, egress targets | written into the StatefulSet template; apply by deleting the Pod (`PodTemplateStale`), with `kubectl` or from the [console](../console/spokes-gateways.md); the operator restarts nothing by itself |
| `dns.staticRecords`, `dns.wildcardAddress`, `dns.aliasZones`, the hosts file | re-rendered live into the zone (the extra-zone `hosts` key, the alias-zone blocks of the `Corefile`); no Pod change |
| `service.poolLabels` | set/removed on the Service in place |
| `deletionPolicy`, `suspend` | lifecycle only; a suspend/resume cycle keeps the identity |
| `egress` | the operator writes, changes or deletes its `CiliumEgressGatewayPolicy`; no Pod change ([A dedicated egress address](#a-dedicated-egress-address)) |
| operator upgrade | existing children (PDB, RBAC, Services) stay as recorded in the receipt; to pick up a changed child template, recreate the gateway with `deletionPolicy: Delete` |
| `tailnetRef`, `hostname`, `stateSecretRef`, `tags`, `replicas`, `service.loadBalancerIP`, `service.loadBalancerClass`, `dns.zone`, `dns.serviceName`, `dns.serviceClusterIP`, `dns.extraZones` | identity — admission rejects most, the rest report `IdentityChanged`; recreate with `deletionPolicy: Delete` |

## A dedicated egress address

The gateway Pod forwards tailnet traffic into the LAN with its Pod address. The CNI then
replaces that address with the address of the node the Pod runs on. A firewall in the LAN
therefore sees the same source address for the gateway and for every other Pod on that node: a
rule that admits the gateway admits them all.

With Cilium, `spec.egress.cilium` gives the gateway a source address of its own:

```yaml
apiVersion: tsunaro.io/v1alpha1
kind: TailnetGateway
metadata: {name: prod-1-gw}
spec:
  # ...
  egress:
    cilium:
      destinationCIDRs: [192.0.2.0/24]        # the networks behind the gateway
      nodeSelector:
        matchLabels: {example.com/egress: "true"}
      egressIP: 192.0.2.40                    # or: interface: eth1
```

| Requirement | Why | Check |
| --- | --- | --- |
| Cilium with `egressGateway.enabled=true`, `bpf.masquerade=true` and `kubeProxyReplacement=true` | Cilium's egress gateway needs all three | `kubectl get crd ciliumegressgatewaypolicies.cilium.io`; `cilium config view \| grep -E 'enable-ipv4-egress-gateway\|enable-bpf-masquerade'` |
| Chart value `gateway.ciliumEgressPolicy: true` | the right to write the policy kind is cluster-wide and therefore off by default | `kubectl auth can-i create ciliumegressgatewaypolicies --as system:serviceaccount:tailnet-system:tailnet-operator` |
| A node that carries the label of `nodeSelector` | traffic to `destinationCIDRs` leaves the cluster through that node | `kubectl get nodes -l example.com/egress=true` |
| `egressIP` is configured on an interface of that node | Cilium uses the address, it does not assign it | `ip addr` on the node |

Set at most one of `egressIP` and `interface`. With `interface`, the first address of that
interface is the source address. With neither, Cilium takes the address of the interface that
holds the node's default route: the traffic then leaves through the selected node, but still
shares its address with the Pods of that node.

Name the destinations in one of two ways:

- **`destinationCIDRs`** lists the networks that the LAN firewall guards, usually the prefixes
  of `routes.lan`, at most 128. The operator derives nothing. Keep the list in step with the
  routes: a route that no entry covers is advertised, but its traffic leaves with the node
  address.
- **`destinationsFromRoutes: true`** takes the destinations from the routes the gateway
  advertises: `routes.lan`, the accepted routes of `routes.fromHub` and, with
  `advertiseEgressTargets`, the IP targets of the `TailnetEgress` CRs. A new route is a destination at once, before the Pod restarts.

`excludedCIDRs` names destinations that keep the node address. With `destinationsFromRoutes`, a
route inside an entry of `excludedCIDRs` or inside `service.tailnetLBCIDR` is no destination,
and the policy always excludes `service.tailnetLBCIDR`. A route that contains an excluded range
stays a destination; Cilium takes the excluded range out of it.

```yaml
  egress:
    cilium:
      destinationsFromRoutes: true
      excludedCIDRs: [192.0.2.0/26]           # the LAN of the nodes keeps the node address
      nodeSelector:
        matchLabels: {example.com/egress: "true"}
      egressIP: 192.0.2.40
```

The operator does not know the pod and service networks of the cluster. When a route contains
one of them, name that network in `excludedCIDRs`; otherwise the gateway Pod reaches pods and
services through the egress node. When no route gives a destination, the gateway reports
`EgressPolicy=False/NoDestinations`, and the operator writes nothing: an existing policy keeps
its last destinations.

The operator writes one cluster-scoped `CiliumEgressGatewayPolicy` named
`tailnet-gateway-<name>`. It selects the Pod of this gateway and no other Pod
([Pod labels](../reference/gateway.md#pod-labels)). The field can be set, changed and removed at
any time; the Pod does not restart. When you remove the field, the operator deletes the policy.
It deletes the policy with the gateway, too.

```bash
kubectl get tailnetgateway prod-1-gw -o jsonpath='{range .status.conditions[?(@.type=="EgressPolicy")]}{.status}/{.reason}: {.message}{"\n"}{end}'
kubectl get ciliumegressgatewaypolicy tailnet-gateway-prod-1-gw -o yaml
```

| `EgressPolicy` | Meaning | Fix |
| --- | --- | --- |
| `True/Applied` | the policy exists and equals the spec | — |
| `False/CiliumUnavailable` | the cluster does not serve the kind | install Cilium with the egress gateway enabled |
| `False/Forbidden` | the operator may not read or write the kind | set `gateway.ciliumEgressPolicy: true` |
| `False/Conflict` | a policy of that name exists and does not belong to this gateway; the operator does not touch it | delete or rename that policy |
| `False/Rejected` | the API server refused the policy; the message has the reason | correct the field the message names |

The condition does not change `Ready`, and it says that the policy is written, not that
packets take the path. Prove the path once from the LAN side: open a connection from a tailnet
peer and read the source address at the target, for example in the log of a web server.
Then narrow the LAN firewall to that address.

## End open connections when access ends

The Tailscale packet filter checks the packet that opens a TCP connection. It accepts the later
packets of that connection. A connection through the gateway that is open when a grant ends
therefore stays open until one side closes it.

`spec.flowEnforcement` adds a container to the gateway Pod that checks every packet:

```yaml
apiVersion: tsunaro.io/v1alpha1
kind: TailnetGateway
metadata: {name: prod-1-gw}
spec:
  # ...
  flowEnforcement:
    image: docker.io/ff0x/tailnet-operator:v0.33.0   # the operator image; a version tag or digest
```

The container `flow-enforcer` reads the packet filter of the gateway's node from `tailscaled` in
the same Pod. It copies the TCP rules into the forward path of the Pod. The kernel then checks
each packet of a TCP connection that came from the tailnet against the current rules.

| Case | Effect |
| --- | --- |
| The policy stops allowing an open connection (a grant expires or is deleted, `allowFrom` or the base policy changes) | The next packet from either side gets a TCP reset and does not reach the other side. This holds from the moment the gateway's node has the new policy. |
| The policy still allows the connection | The connection continues. |
| An open connection that sends nothing | It stays in the kernel's connection table. The first packet after the change is reset. |
| A connection from the LAN to a tailnet node; the traffic of the Pod itself (DNS, health) | Not checked. |
| UDP and ICMP | Not copied. `tailscaled` checks each of these packets itself. |

The enforcer copies a change when `tailscaled` announces it. It also reads the filter every
5 seconds.

The enforcer also makes a route in `100.64.0.0/10` usable, for example a management network in
the CGNAT range. `tailscaled` drops the replies of a host in that range, because it takes the
source for a forged tailnet address. The enforcer lets the replies pass when the gateway
advertises a route that holds the host. A connection that such a host starts stays dropped
([reference](../reference/gateway.md#flow-enforcement)).

| Requirement | Why | Check |
| --- | --- | --- |
| nftables in the node kernel with connection tracking and the `reject` expression | the rules live in the table `inet tsunaro_enforce` of the Pod's network namespace | the log line below |
| Pod Security admission permits a second root container with `NET_ADMIN` | the enforcer reads the local API of `tailscaled` as root and writes packet filter rules; it has the rights of the `tailscale` container, no more | as for the gateway itself ([Prerequisites](#prerequisites)) |
| An image that contains `/tailnet-agent` of v0.32.1 or later | the container runs that binary with `AGENT_MODE=gateway-enforce`. The enforcer of v0.30.0 does not follow a policy change ([Compatibility](../reference/compatibility.md#security-settings-v0300)); before v0.32.0 it stops at about 48 destinations; before v0.32.1 it drops the replies of hosts in `100.64.0.0/10` | the tag of the operator image |
| Tailscale 1.102.4 or later in `spec.image` | the enforcer reads the filter that `tailscaled` applies now with the debug action `current-netmap`; an older `tailscaled` does not have the action, and the container does not become ready | `kubectl -n tailnet-system exec prod-1-gw-0 -c tailscale -- tailscale version` |

Set, change or remove the field at any time. The operator writes the change into the StatefulSet
template and reports `WorkloadCurrent=False/PodTemplateStale`. Delete the Pod to apply it. A
gateway without the field keeps its Pod template: an operator upgrade does not mark its Pod
stale.

```bash
kubectl -n tailnet-system delete pod prod-1-gw-0
kubectl -n tailnet-system logs prod-1-gw-0 -c flow-enforcer
# flow enforcement: mirrored 3 of 3 filter rules
# flow enforcement: replies pass from 2 advertised ranges in 100.64.0.0/10   ← only with such a route
```

When the enforcer fails:

- Before the enforcer has read a first filter, it installs nothing. The gateway forwards as it
  does without the field.
- When a read or a write fails later, the last copy stays in place. Nothing that was revoked is
  allowed again. A new grant has no effect on TCP until the enforcer works again: the connection
  attempt gets a reset.
- After 30 seconds without a successful comparison, the readiness probe of the container fails.
  The Pod is then not ready: the gateway reports `Ready=False`, and its Services lose their
  endpoint. The Pod still forwards the routes with the last copy.

The CI gate tests the kernel rules in network namespaces. An opt-in kind run
(`hack/e2e-kind-projection.sh --gateway-fresh-only`) proves them in a gateway Pod, for IPv4 and
one revoked port ([Limitations](../reference/limitations.md#gateway-tailnetgateway)). Prove the
path once in your cluster before you rely on it:

1. Open a connection from a tailnet peer to a host behind the gateway, for example with `ssh`.
2. Delete the grant that allows it, or set its `expiresAt` to a time in the past.
3. Type in the session. The session must end with "Connection reset by peer".
4. Check that a session on a port that another grant still allows continues.

## Replace a hand-built gateway

A cluster that already runs its own subnet router (a hand-written Tailscale StatefulSet with
socat/CoreDNS sidecars, a VM, …) moves to the operator gateway without a tailnet outage for
peers, because Headscale keeps a second, approved advertiser of the same prefixes as standby and
fails over to it the moment the primary disappears. The operator never adopts the old router;
the two run side by side until you delete the old one.

1. **Create the `TailnetGateway` next to the old router** with its own `hostname`, its own
   `service.loadBalancerIP`, its own `dns.serviceClusterIP` and `deletionPolicy: Retain`. Give it
   the same `routes.lan` and `tailnetLBCIDR`; advertising a prefix twice is intended. Wait for
   `Ready=True`, `RoutesInSync=True/Approved`, `DNSReady=True`.
2. **If the old router read the operator's hosts file** (`Tailnet.spec.dns.hostsConfigMap`), keep
   that ConfigMap owned by the operator; the old sidecar may keep mounting it until step 5.
3. **Flip the cluster resolver**: point the kube-system CoreDNS forward for the tailnet zone (and
   any corporate zones the old sidecar served) at the new `dns.serviceClusterIP`
   ([DNS with CoreDNS](dns-coredns.md)). Compare a few lookups from a pod against the old
   resolver first; only names the old router answered from local state may differ.
4. **Flip the tailnet resolver**: set the Headscale split-DNS entry for the zone to the new
   `loadBalancerIP` and grant tailnet peers `udp:53`/`tcp:53` to it. Verify
   `dig @<loadBalancerIP> k8s.<zone>` from a peer.
5. **Retire the old router**: delete its Headscale node (`headscale nodes delete`) — routes fail
   over to the operator gateway immediately (`headscale nodes list-routes` shows it as the only
   advertiser) — then expire its pre-auth keys, remove its manifests and any Services and
   Secrets that held its state.

Anything that only the old router answered (API proxies on its tailnet IP, MagicDNS names such
as `<old-hostname>`) needs its own replacement before step 5: a `TailnetIngress` per API
([Ingress: TCP](ingress-tcp.md)) and the gateway's `dns.staticRecords` for the names.

## Alias zones for names of another cluster

Pods that reach another cluster's service through a `TailnetEgress` dial the service's real
name, such as `talos.prod-2.tailnet.example.internal`, so TLS SNI and certificate checks hold.
The egress publishes that name as an alias; list its zone as `dns.aliasZones` and the gateway
answers it from the hosts source alone, without an upstream:

```yaml
spec:
  dns:
    zone: prod-1.tailnet.example.internal
    aliasZones:
      - prod-2.tailnet.example.internal
```

Forward the zone from the cluster CoreDNS to `dns.serviceClusterIP`, as for the primary zone
([Wire the cluster CoreDNS](dns-coredns.md#wire-the-cluster-coredns)); a block for the common
parent zone covers every cluster at once. Names the hosts source does not carry answer
SERVFAIL. The field can change at any time: the gateway re-renders its `Corefile` and CoreDNS
reloads it without a Pod restart. The walk-through is in
[Connect a second cluster](second-cluster.md#3a-reach-a-spoke-service-from-a-pod-on-the-hub).

## Extra zones for corporate resolvers

When peers must also resolve corporate zones whose resolvers carry
authoritative overrides (an SNI-routing proxy under `proxy.corp.example`, say),
add them as `dns.extraZones`. Names inside such a zone that appear in the Tailnet
hosts source are answered by the gateway; everything else is forwarded to the
listed upstreams. Add the zone to the Headscale split-DNS (`nameservers.split`)
pointing at the gateway LB IP, like the primary zone.

```yaml
spec:
  dns:
    zone: prod-1.tailnet.example.internal
    extraZones:
      - zone: corp.example
        upstreams: ["198.51.100.53", "198.51.100.54"]
      - zone: partner.example
        upstreams: ["198.51.100.53"]
```

Overrides come from the hosts source (`spec.dns.hostsConfigMap` of the Tailnet, i.e.
`TailnetEgress` DNS aliases and `TailnetIngress` names): an alias such as
`proxy.corp.example` on an egress makes the gateway answer it with the egress
address instead of forwarding. Only A/AAAA are served locally; other record types for
an overridden name are NODATA with CoreDNS 1.15 and reached the upstream with 1.14. Zones must not overlap each other or the
primary zone; `dns.extraZones` is immutable after creation.

When the resolver of a zone is reached through the gateway of another cluster, name that
gateway as a node instead of its Tailnet address. The address changes when that gateway
gets a new node identity; the node name and tag do not:

```yaml
    extraZones:
      - zone: corp.example
        upstreamNodes:
          - name: prod-2-gw
            tag: tag:gw-prod-2-main
```

Check `kubectl get tailnetgateway <name> -o jsonpath='{.status.conditions[?(@.type=="DNSUpstreams")]}'`:
`Resolved` means every node was found. Details: [Upstream nodes](../reference/gateway.md#upstream-nodes-dnsextrazonesupstreamnodes).

Declared in the schema but **rejected by the current writer** (`Ready=False/FreshBlocked` or
admission): `forwards[]`/`forwardImage` (TCP forwards), `authKeySecretRef`
(external bootstrap key), IPv6 prefixes, `replicas` other than `1`. Lifecycle, rollback
and deletion: [gateway reference](../reference/gateway.md#key-and-expiry-lifecycle).
