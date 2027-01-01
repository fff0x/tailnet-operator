---
title: "Compatibility"
weight: 40
description: "Supported Kubernetes, Headscale, cert-manager, CNI and Helm versions; per-version compatibility notes; preflight matrix; test coverage."
---

Versions and verified platforms live here; the functional boundaries (TCP-only agents, SNI/Host
routing, one policy writer, IPv4 gateway) are collected in [Limitations](limitations.md).

## Supported platforms

| Component | Supported | Notes |
| --- | --- | --- |
| Kubernetes | ≥ 1.31 | CRD admission uses the CEL IP library; tested against 1.31 and 1.37 |
| Headscale | 0.29.x; 0.29.8 or later once a client runs Tailscale 1.106 or later | REST API for nodes, keys and policy; `POST /api/v1/policy/check` is required for operator-owned policy. Up to 0.29.7 Headscale tells each client its own capability version for every peer. A client on Tailscale 1.106 then starts a handshake that gateways and agents do not answer: `tailscale ping` answers, `tailscale ping --tsmp` does not |
| Tailscale | gateway image (`TailnetGateway.spec.image`) 1.102.4 or later with `flowEnforcement`; clients: no requirement | Agents embed tsnet 1.94.1. The examples pin the gateway image to 1.104.4 |
| Headscale 0.28.x | detected, not supported | Preflight reports `HeadscaleCompatible=False/Incompatible`; L4 egress/ingress with a hand-maintained policy still works |
| Headscale policy mode | `database` for operator-owned policy; `file` for read-only operation | In `file` mode the operator renders but never writes (`PolicyApplied=False/PolicyModeFile`) |
| cert-manager | any release serving `cert-manager.io/v1` | Only needed for `TailnetIngress.spec.tls.issuerRef`; `Issuer` and `ClusterIssuer` |
| CNI | NetworkPolicy support | `consumerNamespaces` isolation is a NetworkPolicy; ICMP handling is CNI-specific |
| Helm | 3 or 4 | Chart has no CRD dependencies by default; monitoring objects are opt-in |
| Architectures | `linux/amd64`, `linux/arm64` | One multi-arch image carries operator, agent and gateway; the pinned `tailscale`/`coredns` gateway digests are multi-arch indexes |

## Routes from the hub and egress targets of a site (v0.33.0)

Three CRDs have one new field each: `TailnetGateway.spec.routes.fromHub`,
`Tailnet.spec.policy.spokes[].routesConfigMap` and `TailnetSite.spec.egressTargetsWithin`. The
chart has one new value, `policy.fragmentReader.routeConfigMaps`; its default adds no right. The
agents and the flow enforcer are unchanged, so no agent image must move.

- **Order.** Apply the CRDs first, then raise chart and image. Set the fields only after that:
  the CRDs of an older version drop them.
- **Without the new fields.** `RoutesInSync` judges only the routes that the spec still plans: a
  route that a Pod offers beyond the spec until its restart no longer gives `False/NotApproved`.
  The skipped list of `PolicyRendered` names one more cause ("egress target of a site in a
  reserved network"). No approval is withdrawn.
- **Withdrawal.** Inside the networks of `egressTargetsWithin` the operator withdraws the approval
  of a host route that the policy no longer covers (event `RoutesRevoked` on the `Tailnet`). This
  includes an approval given by hand. Name such a host in `spec.prefixes` of the site to keep it
  ([When an egress target goes](../how-to/site-network.md#when-an-egress-target-goes)).
- **Rollback.** Before a rollback to an older version, write the routes of `fromHub` into
  `routes.lan`, name the egress targets of `egressTargetsWithin` in `spec.prefixes`, and remove
  the three fields: the CRDs of an older version drop them, and the gateways lose these routes at
  their next restart.

## Egress destinations from the routes (v0.32.4)

The `TailnetGateway` CRD has one new field, `spec.egress.cilium.destinationsFromRoutes`, and
`destinationCIDRs` takes 128 entries instead of 64. A gateway that names its destinations keeps
its policy. The chart has no new value. The agents and the flow enforcer are unchanged, so no
agent image must move.

- **Order.** Apply the CRDs first, then raise chart and image. Set the field, or more than 64
  destinations, only after that: the CRDs of an older version refuse both.
- **Switch.** Remove `destinationCIDRs` and set `destinationsFromRoutes: true` in one change.
  Name in `excludedCIDRs` every route that must keep the node's address; the operator adds
  `service.tailnetLBCIDR` itself. The gateway Pod is not recreated
  ([Gateway](../how-to/gateway.md#a-dedicated-egress-address)).
- **Rollback.** Before a rollback to an older version, set `destinationCIDRs` again and remove
  the field: the CRDs of an older version refuse a gateway without the list.

## TLS inside the cluster and stricter requests (v0.32.3)

The `TailnetAccessRequest` CRD admits three more lifetimes. The chart has three new values with
defaults, and the operator gets two new environment variables from the chart. The agents and
the flow enforcer are unchanged, so no agent image must move.

- **Order.** Apply the CRDs first, then raise chart and image in one upgrade. An older image
  with the new chart leaves the console without the data from Headscale; a newer image with an
  older chart stops the console at its start. Where the chart version and the image are two
  objects, as with a Flux `OCIRepository` and a `HelmRelease`, make sure that one upgrade
  applies both.
- **Console API.** The operator's console API speaks TLS 1.3 only, with a certificate the
  operator issues (Secret `<name>-console-api-tls`, ConfigMap `<name>-console-api-ca`). In the
  first minutes after the upgrade the console's pages lack the data from Headscale, until the
  kubelet has brought the CA into the console pod.
- **Broker of a hub.** With `broker.enabled` the broker speaks TLS from this release on
  (`broker.tls`, on by default) and answers no plain HTTP. The chart's own `httpRoute` brings
  the `BackendTLSPolicy`. A route of your own needs that policy for the Service
  `<name>-broker`, with the hostname `<name>-broker.<namespace>.svc` and the CA from the
  ConfigMap `<name>-broker-ca`; or set `broker.tls: false`. The operator writes that ConfigMap
  after its start. Until then the Gateway has no CA, and the spokes get no answer
  ([Second cluster](../how-to/second-cluster.md)).
- **Token requests.** The hub records the newest token request it answered for each spoke as
  `last` in the annotation `tsunaro.io/spoke-keys`, and it refuses a request that is not newer.
  Each token costs one write to the hub's `Tailnet`. A spoke whose clock was set back reports
  `ApiKeyValid=False/HubRefused` until its clock has passed its last answered request. An older
  operator ignores `last`.
- **Redirects.** The operator and the console follow no redirect. Before the upgrade, check
  that the Headscale API (`Tailnet.spec.apiUrl`, or `spec.server` without it), `spec.hub.url`
  and the discovery, token and key endpoints of the identity provider answer under the address
  that is set, without a 3xx ([Limitations](limitations.md)).
- **Sessions.** An admin session of the console lasts 15 minutes, a user session one hour. The
  upgrade signs everybody out, as every restart of the console does.
- **Requests.** A request made as a user lasts one year at most; **Permanent** stays with the
  admins. Two more limits count everybody who asks as a user: 150 requests that wait for a
  decision and 30 requests within 15 minutes
  (`console.accessManagement.requestLimits.openTotal`, `per15MinutesTotal`; 0 switches a limit
  off). Requests that exist count from the first moment
  ([Requests](../console/access-management.md#requests)).
- **Audit log.** The console holds the entries of its audit log in memory, about 1.5 KiB each.
  Before the upgrade, compare the size of the log with the memory limit of the console
  (`console.resources`).

## Console limits and checks (v0.32.2)

No CRD changes. The chart has two new values with defaults, and the operator gets one new
environment variable from the chart.

- **Request limits.** After the upgrade one person may have 15 requests that wait for a decision
  and may make 3 requests within 15 minutes, as a user. The console refuses the next request with
  status 429. Requests that exist count from the first moment: a person with 15 or more waiting
  requests gets no new one until some are decided. Change the limits in
  `console.accessManagement.requestLimits`; 0 switches a limit off
  ([Requests](../console/access-management.md#requests)).
- **Revoked grants.** A revocation in the console now marks the grant with the annotation
  `tsunaro.io/revoked-at`, and the console extends no grant with it. A grant that was revoked
  before the upgrade has no mark and can still be renewed until the cleanup deletes it
  (`retentionDays`, 30 by default). To close that gap, delete these grants, or set the annotation
  on them with any value. After a rollback the annotation stays without effect.
- **Sign-in.** The console now refuses a discovery document of the identity provider with an
  endpoint that is not an absolute `https://` URL, and it accepts an ID token only with a
  signature of RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384 or ES512. Before the
  upgrade, read `https://<issuer>/.well-known/openid-configuration`: the four endpoints start
  with `https://`, and `id_token_signing_alg_values_supported` names one of these algorithms. A
  provider that signs with EdDSA only can no longer be used; the sign-in then answers "Sign-in
  unavailable" (503) ([Set up the console](../console/setup.md#1-register-a-client-at-the-identity-provider)).

## Server authentication on issued certificates (v0.32.1)

The operator sets `usages` (`digital signature`, `key encipherment`, `server auth`) on the
cert-manager Certificate of a `TailnetIngress`. Before, the leaf carried no extended key usage,
which Apple platforms require of a TLS server certificate. No CRD changes.

- After the upgrade cert-manager issues a Certificate of the operator again when it has the
  CertificateRequest of the current leaf. These issuances start at the same time. An ingress
  reports `TLSReady=False` for about two minutes, first `TLSCertificatePending` and then
  `TLSCertificateMismatch`, and its agent serves the previous leaf until it reads the new one.
  With an ACME issuer the new certificates count against the limits of the CA.
- Without that CertificateRequest cert-manager compares only the names of the leaf and issues
  nothing. This applies to a Certificate without `status.revision`, for example one that took
  over a leftover Secret, and to a Certificate whose request was deleted. The ingress stays
  `Ready`, and the leaf keeps its form until the next issuance, at `status.renewalTime` at the
  latest. List the Certificates of the operator; `<none>` marks one without a revision. Then
  read the extended key usage of a leaf:

  ```sh
  kubectl get certificates.cert-manager.io -A -l app.kubernetes.io/name=tailnet-ingress \
    -o custom-columns=NAMESPACE:.metadata.namespace,NAME:.metadata.name,REVISION:.status.revision
  kubectl -n shop-dev get secret shop-tls -o jsonpath='{.data.tls\.crt}' | base64 -d \
    | openssl x509 -noout -ext extendedKeyUsage
  # X509v3 Extended Key Usage:
  #     TLS Web Server Authentication
  ```

  A leaf without the extension prints `No extensions in certificate`. To issue it again now,
  run `cmctl renew shop-tls -n shop-dev`
  ([cmctl](https://cert-manager.io/docs/reference/cmctl/#renew)). The ingress then reports
  `TLSReady=False` for up to about a minute, with `TLSCertificateMismatch` and
  `TLSProbePending`. Port 443 stays open: the agent serves the previous leaf until it reads the
  new one, about ten seconds after the issuance. Do not delete the Secret: the agent then
  withdraws the HTTPS listener until the new leaf is there.
- A value that you set in `usages` of such a Certificate is overwritten.
- The new leaf is valid for server authentication only. A leaf without the extension was valid
  for every purpose.
- An issuer policy that does not permit `server auth` holds the request
  (`TLSReady=False/TLSCertificatePending`).
- An older operator does not read `usages`. After a rollback the field stays and nothing is issued
  again.

## Larger grants and flow enforcement (v0.32.0)

The CRDs `tailnetgrants` and `tailnetaccessrequests` raise the limit of `target.prefixes` from 16
to 512. Apply the CRDs before you upgrade the operator; the console offers 512 addresses only
with the new CRDs.

- After a rollback the old CRD refuses to create or change a grant with more than 16 prefixes.
  Existing grants stay rendered.
- A grant that would make the rendered policy larger than 900 KiB reports
  `Ready=False/PolicyTooLarge`. An older operator renders it and the write of the rendered
  ConfigMap fails once it exceeds 1 MiB.
- A gateway gets the new enforcer only with a new `spec.flowEnforcement.image`, which recreates its
  Pod. An enforcer up to v0.31.0 stops mirroring at about 48 destinations in the node's filter.

## Node upstreams and policy rules (v0.31.0)

Two CRDs change: `tailnetgateways` gains `dns.extraZones[].upstreamNodes`, and `tailnets` gains
`policy.rules`. Both fields are optional. Without them an upgrade changes no rendered policy and
recreates no gateway. The agent image is unchanged, so no agent rolls. Apply the CRDs before you
use one of the fields.

- `dns.extraZones[].upstreamNodes` is pinned identity: a gateway takes the field only when it is
  created ([Upstream nodes](gateway.md#upstream-nodes-dnsextrazonesupstreamnodes)). An older
  operator does not read the field. After a rollback it does not update the DNS of a gateway
  with a zone that has only `upstreamNodes` (`DNSReady=False/DNSUpdateBlocked`); the last
  Corefile stays in use and follows no new address.
- An older operator does not read `policy.rules` and renders every grant without the check.
  **Before a rollback, correct or delete each `TailnetGrant` that reports
  `Ready=False/RuleViolated`:** the older operator renders it.

## Security settings (v0.30.0)

Every new field is optional, and an upgrade changes no rendered policy and restarts no agent or
gateway. Apply the CRDs before you use one of the fields.

- `policy.tagOwners` may be empty. **Before a rollback to v0.29.x, set `policy.tagOwners` again:**
  the CRDs of v0.29.x refuse a `Tailnet` with a base or in mode `Export` that names no owner, and
  an older hub refuses a spoke fragment that declares a tag with an empty owner list.
- `policy.ingressSourceAllowlistL4` is new. An older operator ignores it and checks every ingress
  against `ingressSourceAllowlist`: after a rollback, an L4 ingress that the L4 list refused gets
  its grant again. Narrow `ingressSourceAllowlist` or change `allowFrom` before a rollback.
- `policy.driftCheckInterval` is new. An older operator ignores it and compares every 5 minutes.
- `policy.routeBinding` and `advertisedBy.nodes` are new; the default `Tag` is the behaviour of
  v0.29.x. A spoke now writes the key `routers` into its fragment ConfigMap; an older hub ignores
  the key. A spoke reports `HubMerged` from tags and grants alone. **Before a rollback of a hub
  that ran with `Node`, set `policy.routeBinding: Tag`, wait for `PolicyApplied=True` and release
  each spoke with `approval: Manual` that became pending.** The stored copy of a spoke fragment
  carries the router list while the binding is `Node`; an older hub refuses such a copy
  (`FragmentInvalid`) whenever it cannot fetch a fresh one. An older operator renders the generated
  `autoApprovers` again and approves by tag.
- `spec.egress` of a `TailnetGateway` and the chart value `gateway.ciliumEgressPolicy` are new;
  without the field nothing changes. An older operator ignores the field and leaves an existing
  `CiliumEgressGatewayPolicy` in place: the policy keeps its effect, but follows no later change.
  It is deleted with the gateway. To remove it before a rollback, remove `spec.egress` and wait
  until the `EgressPolicy` condition is gone.
- `spec.hub` of a `Tailnet`, `policy.spokes[].tokenLifetime`, `status.spokes[].hubKey` and the
  chart values `broker.*` and `networkPolicy.brokerPeers` are new. `apiSecretRef` is now optional:
  a `Tailnet` sets exactly one of `apiSecretRef` and `hub`. Without `spec.hub` and with the broker
  off (the default) nothing changes. A spoke with `spec.hub` writes the key `hubKey` into its
  fragment ConfigMap; an older hub ignores the key. The hub needs v0.30.0 with `broker.enabled`
  before a spoke sets `spec.hub`. **Before a rollback of a spoke, remove `spec.hub` and set
  `apiSecretRef` to a new bootstrap key; wait for `ApiKeyValid=True/Valid`.** The CRDs of v0.29.x
  refuse a `Tailnet` without `apiSecretRef`, and an older operator sends the token in
  `<tailnet>-apikey` to the control server as an API key, which refuses it. The Secrets
  `<tailnet>-hubkey` and `tailnet-broker-signing-key` stay after a rollback; delete them.
- `spec.flowEnforcement` of a `TailnetGateway` is new. Without the field the Pod template is
  unchanged: the upgrade marks no gateway Pod stale. The image in the field must contain the
  agent of v0.30.1 or later, and `spec.image` must be Tailscale 1.102.4 or later. With an older
  Tailscale image the enforcer of v0.30.1 cannot read the filter: it installs nothing, and the
  Pod does not become ready. With Tailscale 1.102.4 or later the enforcer of v0.30.0 does not
  follow a policy change. It keeps the filter of the last full netmap, usually the one from the
  start of the Pod: a connection that a new grant allows gets a reset, and a connection that
  the policy no longer allows stays open. An older operator ignores the field and renders the
  template without the container. **Before a rollback, remove the field and delete the Pod.**

## Grants for everyone (v0.30.0)

Three CRDs change: `tailnets` gains the optional field `policy.grantSourceAllowlist`, and
`tailnetgrants` and `tailnetaccessrequests` accept `autogroup:member` in `sources`. Existing
objects stay valid and behave as before. The agent image is unchanged, so no agent rolls.

**Apply the CRDs before the first grant for everyone** (`task crd-upgrade`, or Helm's
`crds: CreateReplace`). With the CRDs of v0.29.x the API server refuses such a grant, and the
field on the `Tailnet` does not arrive; the operator then renders nothing for the grant.

**Before a rollback to v0.29.x, revoke every grant with the source `autogroup:member`.** The
older operator does not read `policy.grantSourceAllowlist` and renders such a grant without the
check.

## Console gateway restart and spoke fragment release (v0.29.0)

No CRD, field or validation changes; an upgrade from v0.28.x needs no CRD step. The agent image is
unchanged, so no agent rolls.

The console gains read-only gateway and spoke-fragment views that both roles see. With
`console.accessManagement.enabled` an admin may restart a stale gateway Pod and release a waiting
spoke fragment; the operator carries both out, so it gains `patch` on `tailnets` (the
approve annotation only) and `delete` on Pods in its own namespace, and the chart sets
`CONSOLE_API_ACTIONS=true`. A cluster that leaves access management off keeps the operator's
former permissions.

A spoke opts in with the new value `policy.fragmentReader.restartGateways` (default `[]`), which
names the gateways whose Pod the hub's console may restart. The fragment reader then also gets
`get`/`delete` on each `<gateway>-0` Pod and a ClusterRole to read `tailnetgateways`. Without the
value a spoke contributes no gateway row and grants no extra permission. The chart's value schema
is strict: **remove this value before rolling an operator chart back to v0.28.x**, which does not
know it.

## Web console, grants and access requests (v0.28.1)

v0.28.0 was not accepted by the release audit; v0.28.1 is the first release with these changes.
Two new CRDs, `tailnetgrants` and `tailnetaccessrequests`, ship with this release; apply them
before the upgrade (`task crd-upgrade`, or let Helm's `crds: CreateReplace` apply them on install
and upgrade). `TailnetSite` changes in one description line only (who may *reach* a site's prefixes
is now a base grant **or** a `TailnetGrant`); no field or validation changes, and the other four
kinds are unchanged.

**New agent images are required.** The agent now closes connections a policy change revoked, so
the `agentImage` digest moves and **every agent rolls once** on upgrade; pin operator and agent
digests together. Expect one short interruption per agent as it restarts.

The web console, its access management (admin-managed `TailnetGrant`s, user access requests and the
hash-chained audit log) and four-eyes approval are all **off by default** (`console.enabled`,
`console.accessManagement.enabled`, `console.accessManagement.fourEyes`). A cluster that leaves
them off sees only the two new CRDs and the one-time agent roll.

## Undeclared groups and Ready-change events (v0.27.1)

Controller-only: the CRDs do not change, and the agent image is unchanged — with a pinned
`agentImage` no agent rolls. One status change can appear after the upgrade:

- **An undeclared `allowFrom` group is dropped from the grant.** A `group:` source that the base
  policy `groups` do not declare is removed from the generated or spoke grant, as an undeclared
  `tag:` source already was; base grants stay unchanged. Such an ingress **newly reports
  `PolicyGranted=False/SourceGroupUnknown` and `Ready=False`** until the base declares the group,
  and with an undeclared tag as well it reports `SourceTagUnknown` naming both. Headscale 0.29
  rejected the whole policy over such a grant, so before the upgrade check that every `allowFrom`
  `group:` of every cluster, spokes included, exists in the hub's base `groups`. The
  `PolicyApplied` message now reads `skipped undeclared sources: …` instead of
  `skipped undeclared source tags: …`.

Two reporting fixes need no action: `ReadyChanged` events name the reason the operator last
determined instead of a possibly stale cached one, and deleting a resource emits no event; the
reasons `SourceGroupUnknown`, `WorkloadMigrationBlocked` and `HTTPTransitionBlocked` now reach
`tailnet_resource_condition` as themselves instead of `Other`.

## Alias zones on the gateway (v0.27.0)

One new optional field, `TailnetGateway` `spec.dns.aliasZones`, with three admission rules
against overlaps. Apply the CRDs before the chart (`task crd-upgrade`; Helm does not upgrade
CRDs), or the API server drops the field. Without the field nothing changes: the gateway
`Corefile`, its content hash and the Pod template stay byte-identical, so no serial advances and
no Pod rolls. Setting the field later is a live DNS change without a Pod restart. The agent image
is unchanged; with a pinned `agentImage` no agent rolls.

`task test-gateway-dns` now targets CoreDNS 1.15.0: in an extra zone, a non-address query for an
overridden name is answered NODATA locally where 1.14 forwarded it. This follows the `dns.image`
you pin, not the operator version.

## Route diagnosis and sites on a spoke (v0.26.1)

Controller-only; the CRDs change in one description text (`reservedNetworks`), no field or
validation changes, and the agent image is unchanged — with a pinned `agentImage` no agent rolls.
Two status changes can appear after the upgrade:

- **`TailnetEgress`: a default route no longer covers a target.** A target that only an exit node's
  `0.0.0.0/0` or `::/0` reaches reports `NotAdvertised` — also when that default route is in the
  agent's netmap, where the target used to count as routed. Such an egress **newly reports
  `RoutesGranted=False` and `Ready=False`**; the agent keeps forwarding as before. Before the
  upgrade, check that every egress target lies inside an approved site route.
- **`TailnetSite` on an Export tailnet reports its observed state** instead of a standing
  `Unknown/NotObserved`: `Ready=False/NotApproved` until the hub has merged the fragment and
  approved the route, then `Ready`.

## Status clarity: reasons, columns, events (v0.26.0)

Additive and status-only; no CRD field changes and no image behaviour change, so no resource rolls.

- **`kubectl get` columns changed.** The `READY` column now prints the Ready **reason** instead of
  `True`/`False` (so a not-ready resource reads e.g. `SourceTagUnknown` at a glance); `TailnetEgress`
  gains an `ADDRESS` column and `TailnetGateway` an `AGE` column (both wide-output, `-o wide`).
  Applying the v0.26.0 CRDs (`task crd-upgrade`) refreshes the columns; scripts that parsed the old
  `READY=True`/`False` text must read `.status.conditions[?(@.type=="Ready")].status` instead.
- **New status reasons.** `TailnetIngress` may report `PolicyGranted=False/SourceTagUnknown` (an
  `allowFrom` `tag:` source is not yet declared in the policy — the other sources stay granted) and,
  for `mode: http`, `TLSReady=False/TLSChainInvalid`. The chain check only runs when the TLS Secret
  carries a `ca.crt`; an ingress whose leaf does not verify against that `ca.crt` **newly reports
  `TLSReady=False` after the upgrade** — this is a report, not a regression: the agent keeps serving
  the same leaf. `TailnetEgress` may report `TargetsReachable=False/NameUnresolved` for a target
  name that does not resolve.
- **Ready-change events.** `TailnetIngress` and `TailnetEgress` now emit a `ReadyChanged` event on
  every Ready-reason transition (`kubectl describe`), so a flap is visible without log scraping.

## Bridge names on HTTP ingresses (v0.25.0)

CRD extension, additive: `TailnetIngress.spec.exposes[].bridgeNames`, `status.exposes[].bridgeNames`
and `Tailnet.spec.bridgeNameAllowlist` need the v0.25.0 CRDs (`task crd-upgrade`); without them the
fields are pruned at admission and the ingress behaves as before. Controller v0.25.0 adds the names
to the certificate and to the agent's per-target `dnsAliases`, which every v0.6.0+ agent already
serves; the agent image is unchanged in behaviour. Existing ingresses without `bridgeNames` render
byte-identical targets and do not roll.

## Egress bridge and DNS-named targets (v0.24.0)

CRD extension, additive: `TailnetEgress.spec.expose` and `Tailnet.spec.exposeSourceAllowlist`
need the v0.24.0 CRDs (`task crd-upgrade`); without them the fields are pruned at admission. Controller
v0.24.0 renders exposed target Services as LoadBalancers and reports the `Exposed` condition; the
agent image is unchanged, no agent rolls. Behavioural change for **existing DNS-named egress
targets**: they no longer wait for a `/32` route (`status.targets[].route` empty, `present` true)
and can become `Ready`; previously they stayed `RoutesGranted=False/RoutesMissing`.

## Persistent ingress identity and spoke status (v0.23.1)

Operator and agent images must move together to v0.23.1 (v0.23.0 was not accepted by the release audit): the controller renders a ServiceAccount
and a state Secret per `TailnetIngress` and sets `TS_STATE_SECRET`, which an older agent ignores
(it would keep registering ephemeral nodes while the operator already stops deleting them as
duplicates). Each existing ingress rolls once and comes back as a new, now persistent node; from
then on Pod restarts keep node ID and tailnet IP. The chart's `tailnet-operator-workloads`
ClusterRole gains `get`/`create`/`patch` on `serviceaccounts`, `roles` and `rolebindings`. Spokes (`policy.mode: Export`)
report `PolicyApplied=True/HubMerged` or `False/HubPending` instead of a standing `False/Export`.

## HTTP extension compatibility (v0.5.0)

Existing L4 and HTTP CRs retain their behavior when the new fields are absent.
Backend TLS and HTTP timeouts require v0.5.0 CRDs, controller and agent images.
Check `Tailnet.spec.proxy.image` and `TailnetIngress.spec.image` overrides during upgrade.

| Configuration | Agent envelope | Pod protocol annotation |
| --- | --- | --- |
| Existing L4 | Legacy array | None |
| Existing HTTP without extensions | Version 1 | `http-v1` |
| Any backend TLS or timeout settings | Version 2 | `http-v2` |
| Multiple HTTP exposes, a `dnsLabel`, or an `alias` | Version 3 | `http-v3` |

## Virtual hosts and aliases (v0.6.0)

Several `mode: http` exposes per ingress, per-expose `dnsLabel`, and the optional short `alias`
require v0.6.0 CRDs, controller and agent images. The version-3 agent envelope adds a
`certificateDNSNames` policy and per-target `dnsAliases`; an old agent rejects it outright rather
than serving a subset. DNS names (including egress aliases) are arbitrated oldest-owner-wins across
one Tailnet; the losing CR reports `DNSNameConflict` and is withdrawn — replacing the previous purely
lexical hosts-file de-duplication. `ingressAliasTemplate` must share the zone of `ingressNameTemplate`.

Old agents reject the new envelope rather than silently ignoring security settings.
The `Recreate` strategy and changed `tsunaro.io/agent-config-protocol` annotation retire the old process on a protocol transition.
HTTP ingresses also carry a static `tsunaro.io/agent-http-config` digest of expose configuration and TLS/Tailnet references.
A separate marker tracks the resolved TLS source, including a Tailnet-default issuer.
On upgrade to v0.6.0, **every existing HTTP ingress retires its agent once**, including single-expose v1 and v2 ingresses, because this source marker is absent.
A missing or changed marker first scales the owned Deployment to zero and waits for its Pods to disappear, before checking Headscale dependencies.
This also protects a timeout-only v2 ingress when backend TLS is added. Missing dependencies cannot restore the plaintext predecessor.
Recovery installs the new configuration before restoring replicas. All exposes on that ingress are interrupted during retirement.
Failed Kubernetes writes or stuck terminating Pods delay the transition; the operator does not force-delete Pods.

CA content changes do not restart the Pod. New requests use the projected bundle; old idle connections close and established streams finish.
Kubernetes projection delay and existing streams mean CA removal is not immediate connection revocation.

Before downgrading below v0.5.0, move extended ingresses to a verified legacy gateway path.
Do not remove backend TLS to make old agents accept the configuration.
The two timeout fields do not reproduce Envoy connection-idle or stream-idle policies; review those separately before migrating applications.

## Gateway API scope

The `TailnetGateway` CRD is fresh-only and defaults to `suspend: true`. Explicit `false`
activates fresh-only IPv4 creation; existing gateways are never adopted or replaced.
The operator/chart require this fourth CRD, gateway read/status authorization and
operator-namespace get/create/delete for StatefulSets, PDBs, ServiceAccounts, Roles and
RoleBindings plus `patch` on `tailnetgateways` for the teardown finalizer. StatefulSets
additionally get `update`, used only to follow `image`/`dns.image` and the planned routes in
the Pod template (`OnDelete`: no Pod restart; `WorkloadCurrent` reports staleness); the
LoadBalancer Service gets `update` for `service.poolLabels`. Suspension freezes
reconciliation, not the running Pod. The completion receipt is format 3 and pins identity
fields only: `deletionPolicy`, `suspend`, static records, routes, pool labels and unrelated
Tailnet fields no longer block a running gateway, and a changed identity field reports
`IdentityChanged`. Gateways created by 0.9.0 or earlier carry a format-1 or format-2 receipt; delete them with
`deletionPolicy: Delete` and recreate.
CR deletion retains resources unless `deletionPolicy: Delete` explicitly consents to
the UID-preconditioned teardown. Partial creation remains blocked without automatic
remint or rollback. The derived `-coredns` ConfigMap is reconciled live from the
Tailnet hosts source via a CAS writer; the `DNSReady` condition reports the writer
verdict. Gateways rendered by versions before this slice carry no DNS CAS
annotations and permanently report `DNSReady=False/DNSUpdateBlocked`; delete and
recreate with `deletionPolicy: Delete` to migrate. Do not treat CR acceptance or observed generation as runtime,
DNS or identity evidence.
See the [gateway reference](gateway.md).

The legacy `tailnet.this-is-fine.io` → `tsunaro.io` ownership-inventory helper supports
exactly the original three kinds. Discovery of `TailnetGateway` deliberately blocks
that helper, even with no gateway instances. Complete the legacy handover using the
reviewed three-kind API set **before** installing the gateway CRD. Do not
invent a legacy gateway kind, omit discovered resources, or delete a CRD to bypass
this guard. A broader migration contract requires separate review.

## Preflight matrix

The Tailnet controller derives these conditions from the API response shape, not from a version string:

| Headscale | Policy mode | `HeadscaleCompatible` | `PolicyMode` |
| --- | --- | --- | --- |
| 0.29.x | database | `True/Compatible` | `True/Database` |
| 0.29.x | file | `False/Incompatible` | `False/File` |
| 0.28.x | database | `False/Incompatible` (no `policy/check`) | `True/Database` |
| 0.28.x | file | `False/Incompatible` | `False/File` |

`SplitDNS` is independent of the Headscale version: it is read back from the netmap of a running agent
(`True/Configured`, `False/Missing`, `False/Mismatch`) and `Unknown/CannotVerify` only while no gateway
or no online agent binds the Tailnet. See [preflight](../how-to/install-headscale.md#preflight) for the condition semantics.

## Test coverage

| Suite | Command | What it exercises |
| --- | --- | --- |
| Unit and chart contracts | `task test`, `task chart` | Policy rendering, key rotation, port assignment, route diagnosis, Helm rendering, alert rules |
| Flow enforcer packet filter | `hack/enforce-nft-test.sh` | The nftables rules in a private network namespace: the kernel accepts and replaces them, and a revoked forwarded connection ends while an allowed one goes on. `task ci-local` runs only the first and the CI broker neither; `task e2e-full` requires both ([how the tests run](gateway.md#flow-enforcement)) |
| Admission | `task test-validation` | Every CRD validation rule against a disposable API server (envtest), including the negative fixtures in `deploy/examples/invalid/` |
| Headscale integration | `task e2e` | The production manager against envtest plus real Headscale 0.28.0 and 0.29.9 binaries: preflight, policy lifecycle, retry/backoff, key rotation, approval replay, DNS hosts rendering, credential redaction |
| Cluster | `task e2e-kind` | Rootless kind: Helm installation, two-replica leader failover, agent-to-peer HTTPS, Headscale over HTTPS, HTTP ingress with cert-manager issuance and renewal |

`task e2e-full` runs the CI gate in its container (`task ci-local`), then both packet filter tests
on the host, and then every kind selection. All suites run without a kube-context and never touch an existing cluster; `task e2e` downloads
checksum-pinned Headscale and envtest assets into `~/.cache/tailnet-operator-e2e`.
See [CONTRIBUTING](https://app.radicle.xyz/nodes/seed.this-is-fine.io/rad:z46fGxuhyvDV57psA8s6Q6PdHJrsX/tree/CONTRIBUTING.md) for prerequisites.
