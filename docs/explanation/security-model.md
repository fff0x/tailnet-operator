---
title: "Security model"
weight: 20
description: "Private reporting, trust model, credentials, workloads/RBAC/network, and supply-chain verification (cosign, Radicle release record)."
---

## Private reporting

Report suspected vulnerabilities to **ff0x@this-is-fine.io**. Send a minimal reproduction, the
affected version, the impact and sanitized logs. Do not put credentials, exploit details or private
cluster configuration in public issues, and do not email live API keys, preauth keys, kubeconfigs,
private keys or complete Secret objects — ask for an encrypted channel if sensitive evidence is needed.

The latest minor release line and the preceding one receive security fixes; use the latest patch of
your line. Disclosure is coordinated with the reporter, normally within 90 days. Remediation targets
are 7 days for critical and 30 days for high-severity findings (best effort, not an SLA). Advisories
are published in the release notes and as Radicle issues labelled `security`.

## Trust model

| Actor or boundary | Controls | Limit |
| --- | --- | --- |
| Kubernetes administrator | Operator installation, RBAC, CRDs, bootstrap Secret, base policy | Can read every credential and replace workloads; the operator cannot defend against its own administrator. |
| Headscale administrator | Node identities, grants, route approvals, API keys | API keys are bearer credentials with full control-server access, not per-controller capabilities. |
| `Tailnet` writer | Control endpoints, bootstrap Secret reference, policy inputs | Administrative. Do not delegate cluster-scoped `Tailnet` writes to tenants. A `policy.fragmentConfigMaps` entry or a `policy.spokes[]` entry is another cluster's grants — the GitOps review that lands the fragment or the spoke in the hub `Tailnet` is its gate, and the hub additionally refuses a fragment that steps outside its limits (owners, approvers, allowlist, tcp ports, reserved networks), so treat those ConfigMaps as trust-policy changes. |
| Hub → spoke API server | One kubeconfig Secret per `policy.spokes[]` entry, read by the hub every reconcile | The spoke mints it for a ServiceAccount that may read only the fragment ConfigMap (`policy.fragmentReader`); with `policy.fragmentReader.restartGateways` it may additionally read that cluster's `TailnetGateway` objects and delete the Pods of the named gateways, so whoever holds the Secret can restart those gateways at will — each is a short outage of that cluster's subnet routes and split DNS. With `policy.fragmentReader.routeConfigMaps` it may additionally read and update the named ConfigMaps, and a `TailnetGateway` with `routes.fromHub` takes routes from one of them. Whoever holds the Secret can then make that gateway advertise any network inside its `routes.fromHub.allowed` and can remove routes from its Pod template; the change takes effect when the gateway Pod restarts. A route outside `allowed` is never advertised, so keep that list as narrow as the networks behind the gateway. Headscale approves such a route only where the hub's policy has an approver for it. A hub with `policy.spokes[].routesConfigMap` writes there, for each node ID that the spoke names as a router, the prefixes of the hub's sites that name that node. The hub does not wait for a release of the fragment, so the spoke can read the prefixes of every hub site whose router it names. The hub holds a bearer token for another cluster, so protect that Secret like an API key. The token is sent only to an `https://` server; a kubeconfig that names a plain `http://` endpoint is reported `SpokeReachable=False/KubeconfigInvalid`. Status, events and metrics carry the HTTP status and our own words, never the kubeconfig or a server body. |
| Spoke fragment | What a spoke may claim in the tailnet-wide policy | A pulled fragment passes the same validation as a committed one, narrowed further by that spoke's `tagPatterns` and `routeAllowlist`; `approval: Manual` holds a changed fetch until an admin annotates the hub `Tailnet` with its hash — with `kubectl` or in the console, where one admin releases it after seeing the diff — and until then only removals take effect. A compromised spoke can at most withdraw its own entries or add tags, grants and routes within its own pattern and allowlist — never touch the base, groups or other spokes. This limit binds the fragment only. A spoke that holds a Headscale API key (`apiSecretRef`) can do with that key whatever the key allows: replace the policy, read every user, delete any node. With `spec.hub` the limit binds the spoke as a whole (row "Spoke with `spec.hub`"). |
| `TailnetEgress` / `TailnetIngress` writer | Agent identity, tag, backends, `allowFrom` | Not a hostile-tenant boundary: custom tags and cross-namespace backends require trusted writers; `allowFrom` is an allowlist, not isolation. |
| Ingress sources | `allowFrom` of a `TailnetIngress`, within `policy.ingressSourceAllowlist` or, for an ingress with an expose in mode `l4`, `policy.ingressSourceAllowlistL4` | A tenant decides who reaches its ingress, inside the admin's allowlist. An L4 expose passes raw TCP, so no identity reaches the backend; keep broad sources (`*`, `autogroup:`) out of the L4 list. `BroadSource=True` marks each ingress that admits such a source. |
| `TailnetGrant` writer | Sources, target and ports of a policy grant; expiry | With `admissionPolicy.enabled`, only the console's ServiceAccount and the listed ServiceAccounts, whatever RBAC allows; without it, everyone RBAC allows, so a `kubectl apply` bypasses the console's four-eyes approval and audit log. Administrative. A grant bypasses the `allowFrom` of an ingress, `ingressSourceAllowlist` and a spoke's allowlist, and it can target every ingress of the hub, every ingress that a merged spoke exports and every host inside a `TailnetSite`. With `policy.grantSourceAllowlist: ["autogroup:member"]` on the `Tailnet`, a grant can name every person signed in to the tailnet; whoever writes the `Tailnet` sets that field. Never delegate this cluster-scoped CR to tenants. The expiry follows the operator's clock. After it, new connections are refused and the agent closes the established connections to an ingress (measured: 0.7 to 2.5 s after the revocation). An established connection to a host inside a `TailnetSite` is closed only when the gateway in that path runs with `spec.flowEnforcement`; otherwise it continues, because no agent is in that path ([Grants § Expiry](../how-to/grants.md#expiry)). |
| `TailnetGateway` writer | Persistent kernel identity, image pins, routes and retained resources | Administrative. Explicit activation creates a NET_ADMIN workload; never delegate this cluster-scoped CR to tenants. `spec.flowEnforcement` adds a second root container with NET_ADMIN to that workload and names its image. |
| Gateway source address | `spec.egress.cilium` of a `TailnetGateway`, optional | Without it, the networks behind the gateway see the address of the node the Pod runs on, as for every other Pod of that node: a firewall there cannot tell the gateway from those Pods and is no boundary between them. With it, a `CiliumEgressGatewayPolicy` gives the gateway Pod an address of its own, and the firewall can admit that address alone. The right to write the policy kind covers every such policy in the cluster (`gateway.ciliumEgressPolicy`, off by default). |
| Egress agent pod | Ephemeral tsnet identity, reusable ephemeral preauth key, no Kubernetes client | Container compromise exposes the key and that identity's network access until the key expires. |
| Ingress agent pod | Persistent tsnet identity in the state Secret `ingress-<cr>-state-<hash>`, reusable non-ephemeral preauth key, a ServiceAccount token with `get`, `update` and `patch` on that one Secret | Container compromise exposes the key and the node key. The node key outlives the preauth key: the identity's network access lasts until the node is deleted in Headscale. |
| Operator pod | Credentials, workloads, status, Headscale policy | Needs broad namespace access by design; a compromised operator is a cluster and tailnet incident. |
| Console pod | `get`, `list` and `watch` on Tailnets, TailnetIngresses, TailnetEgresses, TailnetSites and TailnetGrants; the OIDC client secret; an in-memory session key; a projected token for the console API. With `console.accessManagement`: `create`, `update` and `patch` on TailnetGrants, `delete` on TailnetGrants and TailnetAccessRequests only with `retentionDays` above 0, `get`, `list`, `watch` and `create` on TailnetAccessRequests and `update` and `patch` on their status, `get`, `update` and `patch` on the one ConfigMap `<name>-console-audit`, and the audit volume | A compromised console discloses the cluster's tailnet topology, the client secret, every Headscale user (name, display name, e-mail, provider identifier) and the live policy. Read-only, it cannot change Kubernetes or Headscale. With access management it can grant any person or policy group access to any target of a policy-owning Tailnet, write any approval into a request, with a retention delete any grant or request, and rewrite the audit log and its head; the operator's grant checks still apply. Through the operator console API it can also release a pending spoke fragment, approve or withdraw a spoke's key (`broker.enabled`) and restart a stale gateway Pod. The four-eyes rule is enforced by the console, not by the API server: whoever writes TailnetGrants or request status directly bypasses it. It never reads Secrets or other ConfigMaps. |
| Console user | Sign-in at the console's identity provider; role from the `groups` claim (`adminGroup`, `userGroup`) | Both roles see the same overview, and each person sees their own access on "My access". An admin also reads another person's access there and, on "Policy", the live policy of each Tailnet word for word, user references included; a user gets 403 for both, and reading another person's access writes no audit entry. With access management, only admins reach the grant and audit pages (users get 403); they see recipients by name. A user requests access only for themselves and sees only their own requests (another's answers 404); nobody decides their own request, and with `fourEyes` an admin's own grant needs another admin and a user's request two. Every change and every decision is recorded with issuer, subject and name before it is made, in a hash-chained log whose head the ConfigMap and the pod log keep; the pod log never names a person. A request's status names nobody: the approvals are counted from that log, and only admins see who decided. Forms are POST only and checked by `http.CrossOriginProtection`; the server checks every field again. User references in `allowFrom` appear only as a count; "My access" shows only the rules of one person (the signed-in one, or the one an admin chose) and masks every other person's reference as "a user's devices". The map shows tags, ingress and site names, ports and node state, never user references, node names, rule sources or owners. The only script is the console's own `/static/console.js`; the Content Security Policy allows scripts and fetches from the console's origin only and no inline code. The session cookie is sealed with AES-256-GCM, holds no tokens and expires after 15 minutes for an admin and an hour for a user; a sign-out bars it in the console for that long, so a stolen copy opens nothing; `allowFrom` of the console's ingress limits who reaches the sign-in at all. |
| Operator console API | Port 8082 on every operator replica, only with `console.enabled`; `create` on `tokenreviews` | Reads users, tagged nodes, the gateways, pending spoke fragments and the live policy with the working key. Without `console.accessManagement` it never writes. With it, the operator carries out the admin requests of the console: it writes the fragment release and the spoke-key approval as annotations on the `Tailnet` and deletes a stale gateway Pod. A caller needs a token with the audience `tailnet-operator` for exactly the console's ServiceAccount; an API-server token or another ServiceAccount is refused. Above 20 requests with a token per second (40 at once, counted for every caller together) the API answers 429 and asks the API server nothing, so no caller can turn it into a flood of TokenReviews; a request without a bearer token is refused before that and costs nothing. The API speaks TLS 1.3 and nothing else: the operator issues its certificate itself, for the name of its Service and for 365 days, with a CA of its own that signs this one certificate and whose key is gone when the certificate is made. The pair lives in the Secret `<name>-console-api-tls`, the CA in the ConfigMap `<name>-console-api-ca`, both owned by the Service; the console trusts that CA alone and no system root. Thirty days before the end the operator issues the next pair, carries both CAs for an hour and then changes over, so neither side needs a restart. Whoever can read that Secret can speak for the console API; whoever can write the ConfigMap can make the console trust another certificate. With `networkPolicy.enabled` the chart admits only the console on that port, for both providers; metrics and health stay open under `cilium`. |
| Hub broker (`broker.enabled`) | Port 8083 on every operator replica of the hub; `patch` on `tailnets` for the record of spoke keys; the signing key in the Secret `tailnet-broker-signing-key` | Carries out the Headscale calls of a spoke with `spec.hub`, with the hub's working key. It issues a token only for a key that the spoke publishes in its fragment ConfigMap and that a console admin approved, and checks both again on every call. A token allows only: list nodes (other clusters' nodes with their routes alone), delete and rename the spoke's own nodes, create and expire pre-auth keys for the spoke's own tags, read the policy without owners, members and foreign grants. "Own" follows the spoke's `tagPatterns`: a pattern that matches another cluster's tags gives the spoke that cluster's nodes and keys. Whoever can write the spoke's fragment ConfigMap can publish a key of their own, so the approving admin must compare the fingerprint. Whoever can read the signing key can make a token for any approved spoke; whoever can patch the hub's `Tailnet` can approve a key without the console and without an audit entry. A withdrawal stops the token with the next call; registered nodes and issued pre-auth keys stay. With `broker.tls` the broker speaks TLS inside the cluster too, with a certificate the operator issues for `<name>-broker.<namespace>.svc` and a CA of its own in the ConfigMap `<name>-broker-ca`; the Gateway must trust that CA (the chart's `BackendTLSPolicy` does). TLS 1.2 is admitted because the client is a Gateway of the cluster. With `broker.tls: false` the hop from the Gateway is plain HTTP. The spoke accepts `https://` only. Every refused request gets the same 401 and changes nothing; a request with a valid signature for a key that is not approved is recorded once per key. A token request must be newer than the last one the hub answered with a token: the hub records that time in the same annotation, so a request caught on the way buys no second token, and a replica with an older record is refused by the API server rather than issuing one. A final approval counts as such a request, so a token request signed before it gets nothing. The broker has no rate limit of its own. |
| Spoke with `spec.hub` | The Secret `<tailnet>-hubkey` (an Ed25519 seed) and a token of the hub in `<tailnet>-apikey` | Holds no Headscale API key, so a compromised spoke cannot replace the policy, read users, or touch another cluster's nodes and keys. It can still do everything the table row above allows until an admin withdraws the approval. The spoke's agents keep their node keys; the withdrawal does not remove them. |
| Tailnet peer | Access per Headscale policy and per-CR identity | The operator authenticates nodes, not application users. A grant to a person or a group holds for each device of that person until the device expires or is deleted. Headscale 0.29 sets no expiry unless `node.expiry` is configured; the `Tailnet` condition `NodeExpiry=False/NoExpiry` reports such devices. |
| HTTP backend | In `mode: http` the agent terminates frontend TLS; `backend.tls` enables verified HTTPS upstream | Without `backend.tls`, the cluster hop is plain HTTP. With it, frontend and backend TLS remain separate sessions. |
| Operator → Headscale API | Bearer working key on every call; an `https://` `apiUrl` with the issuer CA in `headscale.caConfigMapRef` verifies the server | Over `http://` the key, minted pre-auth keys and the policy cross the cluster network in clear; only CNI pod-to-pod encryption covers that hop |
| Generated tags | `policy.tagOwners`, optional | Without owners only a pre-auth key from the API can carry a generated tag. With an owner, every member of that group can tag one of its own devices and so obtain the grants and route approvals of an egress, an ingress or a gateway. Set owners only for devices registered with `--advertise-tags`. |
| Route approval | `policy.routeBinding`: `Tag` (default) or `Node` | With `Tag`, whoever can register a node with a router tag gets that tag's routes approved and so receives the traffic for a site. With `Node`, the operator approves only on known routers: its own gateways, the routers an adopted spoke fragment names (each tag of the node must match the spoke's `tagPatterns`) and the nodes in `advertisedBy.nodes`. `UnexpectedAdvertiser=True` and the alert `TailnetUnexpectedAdvertiser` report every other node that offers such a route. The operator removes an approval in one case only (see the end of this row), and `autoApprovers` in the base stay in force. A `TailnetSite` with `egressTargetsWithin` takes the host route of each `TailnetEgress` target of the operator namespace inside those networks: whoever writes such an egress adds a route to that site, for its advertisers and, with `routesConfigMap`, for its routers on a spoke. Outside those networks, and inside `reservedNetworks`, an egress adds nothing to a site. When the policy no longer covers such a host route, the operator withdraws its approval on the site's advertisers, also one given by hand inside those networks: whoever writes the site or deletes the egress takes that route from the tailnet. |
| Policy rules | `policy.rules`, optional | Without it, the operator writes every grant that Headscale accepts, however broad its source and its destination. With it, a grant from a broad source (`*` and `autogroup:member` by default) reaches only single hosts, identities and the listed exceptions, the destination `*` is only for the listed sources, and a policy with an `acls` block is not written. A `TailnetGrant` that breaks a rule is not rendered, a spoke fragment that breaks one is refused, and any other violation stops the write, so the live policy stays. The rules check the form of a grant, not what it reaches, and they do not check SSH rules. Whoever writes the `Tailnet` sets the exceptions ([Rules](../how-to/policy.md#stop-broad-grants-before-they-are-written)). |
| Headscale policy | One writer: the operator of the `Tailnet` in mode `Apply` | Every API key can replace the whole policy. A second writer is a security event: the operator overwrites the foreign change at the next comparison (`policy.driftCheckInterval`), counts it and raises `TailnetPolicyDrift`. Until then the foreign policy is live. |
| Registry | Release images and charts are signed with the CI's fixed Cosign key | A valid signature says who built it, not that it is safe to run; verify the immutable digest you deploy. |

Backend HTTPS uses only the selected namespace-local CA bundle, with chain, hostname and validity verification.
There is no system-root fallback or insecure mode. Protect writes to referenced CA ConfigMaps as trust-policy changes.
After a projected CA change, new requests use the new transport and old idle connections close.
Established streams continue; deleting a CA is not immediate revocation of existing connections.
Service references can still resolve to administrator-controlled endpoints or ExternalName destinations; they are not an SSRF isolation boundary.

## Credentials

- The bootstrap API key stays in the operator-namespace Secret you create; the operator only reads
  it and mints its own working key, rotated at half-life after the replacement has been verified.
- A spoke with `spec.hub` holds neither key. It holds an Ed25519 key that proves it to the hub and
  a token of the hub, renewed at half-life. The hub takes a published text as a key only when it
  is the one encoding of a point of the prime-order group. For other points a signature can be
  made without a private key, so the hub issues no token for them. The token is an HMAC over tailnet, spoke, key
  fingerprint and expiry; the control server does not know it. When `spec.hub` replaces
  `apiSecretRef`, the operator expires its working key once; expire the bootstrap key yourself.
- Agent preauth keys are reusable until expiry. A key is expired on the server once it is replaced
  (half-life rotation, changed tag or server) or its CR is deleted; the Secret records the key's
  Headscale ID for that, and a Headscale that is unreachable never blocks the delete — the key then
  ages out at its own expiry. Protect Secret read access and restrict CR writers.
- Image-pull Secrets are referenced by name in the agent's namespace; credentials are never copied.
- Status, Events, metrics and logs never contain whole credentials; Headscale error bodies are
  withheld because they can echo them. Tests cover known fixture credentials and malformed inputs.
- If a credential leaks, revoke or rotate it at the issuer. Deleting a log line does not revoke a token.

## Workloads, RBAC and network

Operator and agent pods run as non-root numeric users with `RuntimeDefault` seccomp, no privilege
escalation, all capabilities dropped and a read-only root filesystem. Agents keep a writable `/state`.
Egress agents do not mount a ServiceAccount token. Ingress agents mount the token of their own
ServiceAccount, which may only read and update their one state Secret.

The kernel-mode `TailnetGateway` is different: Tailscale uses UID 0, only NET_ADMIN,
and `/dev/net/tun`; CoreDNS uses UID 65532 and only NET_BIND_SERVICE. Its projected
API token can get/update/patch only its pre-created State Secret. It cannot create
state or list Secrets. The operator reads private state keys in memory to verify
public identity. Auth/completion receipt ConfigMaps are privileged trust anchors:
protect their create/update/delete rights as strictly as Secrets. Replacing all
retained evidence can forge provenance; immutability alone does not prevent this.
The operator may `delete` the Gateway's StatefulSet, PDB, ServiceAccount, Role and
RoleBinding and `patch` `tailnetgateways` for its finalizer. Deletion happens only
with `deletionPolicy: Delete`, only for objects whose UID the receipt recorded or
that carry the operator's gateway label, and every call is UID-preconditioned; the
CR patch writes metadata only. The Secret/ConfigMap delete rights already existed.

The operator holds cluster-wide permissions on the workloads and Secrets it manages for tenant
agents, plus cert-manager `Certificate` get/create/patch/delete for `issuerRef` ingresses. Kubernetes
RBAC cannot limit `create` by `resourceNames`, so the ClusterRole/Role split in the chart is an
audit aid, not reduced privilege. The exact default grants are listed in the
[RBAC reference](../reference/rbac.md); `task rbac-check` fails when the chart drifts from it.

The operator NetworkPolicy is opt-in because API-server and Headscale CIDRs are site-specific.
Generated agent NetworkPolicies restrict inbound traffic to `consumerNamespaces` (egress), the
operator namespace and the `monitoring.podMonitor.scrapeFrom` peers (both TCP 9080 for `/status`,
`/targets`, `/metrics`); they do not constrain outbound traffic,
which userspace tsnet needs for control, DERP and UDP. An egress with `spec.expose` additionally
admits the declared LAN prefixes (`ipBlock`) to its proxy ports only; the prefixes are bounded at
admission (no default route, at most `/16` IPv4 or `/48` IPv6), must lie inside the Tailnet's
`exposeSourceAllowlist` (the admin's veto; empty denies) and the LoadBalancer is rendered with
`externalTrafficPolicy: Local` so the filter sees the client address. The filter is only as good
as address preservation by the LB implementation — the operator cannot verify it
([Bridge § security](../how-to/legacy-bridge.md#security-what-the-bridge-is-and-is-not)). On the
tailnet the bridge acts as its own tag; LAN hosts are never individually identifiable there. The
mirror on the ingress side, `bridgeNames`, lets a tenant obtain a certificate for and route a name
outside the tailnet zone; `Tailnet.spec.bridgeNameAllowlist` (empty denies) bounds this to zones the
admin has chosen, a bridge name must be a proper subdomain of one of them, and the tailnet name and
alias zones are excluded so that no tenant can impersonate another CR's name through it. Do not expose port 9080 or the operator's
8080 outside the cluster. Leader election serialises reconciliation; it is not a fence against
in-flight writes from a paused replica.

## Supply chain

Every release publishes one multi-arch image (`linux/amd64`, `linux/arm64`) and the Helm chart,
each signed with the CI broker's fixed Cosign key, together with an SPDX SBOM and a SLSA v1
provenance attestation per platform. Images are scanned for HIGH/CRITICAL findings before a
versioned release is accepted; `govulncheck` runs on every build.

The public key is [`deploy/cosign.pub`](https://app.radicle.xyz/nodes/seed.this-is-fine.io/rad:z46fGxuhyvDV57psA8s6Q6PdHJrsX/tree/deploy/cosign.pub). Signatures and, from v0.21.1 on,
the SBOM and provenance attestations are recorded in the public Rekor transparency log, so plain
`cosign verify` checks the log entry too. Verify the digest you are about to deploy, not a tag:

```sh
cosign verify --key deploy/cosign.pub docker.io/ff0x/tailnet-operator@sha256:<digest>
cosign verify-attestation --key deploy/cosign.pub --type spdxjson \
  docker.io/ff0x/tailnet-operator@sha256:<digest>
cosign verify --key deploy/cosign.pub oci.tsunaro.io/charts/tailnet-operator:<version>
```

The image (with its SBOM and provenance) and the Helm chart live on **two different hosts** — the
image on the container registry, the chart under `oci.tsunaro.io/charts` — so a verify command
names the right host for each. The Radicle release record binds both digests together regardless of
where each is served (see below).

Attestations of releases before v0.21.1 were not uploaded; verify those with `--insecure-ignore-tlog`.

The production image is built from `scratch` and contains only the three static binaries
(`/tailnet-operator`, `/tailnet-agent`, `/tailnet-console`) and the CA bundle `/ca-certificates.crt`.

### Radicle release record

Each `vX.Y.Z` tag also has a Radicle release (collaborative object `dev.radicle.artifact`), created
and signed by a repository delegate and listed under *Releases* in Radicle Explorer. It registers
`deploy/cosign.pub` as an artifact (BLAKE3 CID) and carries the signed image and chart digests as
metadata (`image`, `chart`, `verify`), so the key, the release commit and the published digests are
bound together independently of the registry:

```sh
rad clone rad:z46fGxuhyvDV57psA8s6Q6PdHJrsX && cd tailnet-operator
rad-artifact show v0.33.1 --pretty          # creator must be a delegate; shows image/chart digests
test "$(rad-artifact cid deploy/cosign.pub)" = "<cid from show>"
```

Then run the `verify` command from the metadata against the digest you deploy.
