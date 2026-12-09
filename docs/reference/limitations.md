---
title: "Limitations"
weight: 45
description: "What the operator deliberately does not do, why, and what to use instead — data path, policy, HTTP mode, gateway, IPv6, control plane."
---

One page for the boundaries that are otherwise scattered across the how-to guides. Every row is
checked against the code of the pinned release; if a row stops being true the page is wrong, not the
code. Versions and the preflight matrix are in [Compatibility](compatibility.md).

## Data path (agents)

| Limit | Why | Workaround or status |
| --- | --- | --- |
| Agents forward **TCP only**. No UDP, no ICMP, no ping through an egress or ingress. | The agent is a userspace `tsnet` node: it `Listen`s and `Dial`s TCP streams and copies bytes. It has no `NET_ADMIN`, no `/dev/net/tun`, no kernel routes. | UDP/ICMP to a site goes through the [gateway](../how-to/gateway.md) (a real subnet router). Diagnose reachability with the agent's `/targets` probe and the `TargetsReachable` condition, not with ping. |
| Agents do not advertise routes and do not accept routes. | An egress agent dials one `host:port` per target; it is not a router and must never pull the site's prefixes into a tenant namespace. | Site prefixes are advertised by the `TailnetGateway` (or any tagged router) and approved per `/32` from the egress targets. |
| One agent Pod per CR, `Recreate` on change. A resource or image change restarts it. | Two Pods would briefly share one hostname and tag. | Expect a short interruption per change ([Agent resources](../how-to/install-operator.md#agent-resources)). No HA pair per CR. Pin `agentImage` separately so an operator bump alone does not roll agents ([Upgrade](../how-to/upgrade-rollback.md)). |
| **Egress identity is ephemeral**: every egress Pod start is a new Headscale node with a new tailnet IP. **Ingress identity persists** across Pod restarts. | An egress agent keeps its `tsnet` state in memory and registers with an ephemeral pre-auth key; no state Secret, no Kubernetes client. An ingress agent writes its state to a Secret in its namespace through its own ServiceAccount (`ingress-<name>`), so a restarted Pod is the same node; a changed tag, server or hostname is a new identity (new Secret, fresh registration, old node deleted by the operator). | Address egress agents by name (`dnsName`, aliases), never by tailnet IP; the split-DNS zone is re-rendered at once and records carry a 30 s TTL ([Troubleshooting](../how-to/troubleshooting.md#clients-time-out-right-after-an-agent-restart)). Ingress peers may keep the address they resolved. |
| An egress target is `address:port` (IP or MagicDNS name), one Service per CR, TCP ports only. | The Service's `ClusterIP:listenPort` maps 1:1 onto a tunnel. | Several hosts behind one name: several targets or several CRs. HTTPS with a hostname check: an alias, so SNI/Host stay intact ([Egress § aliases](../how-to/egress.md)). |
| Egress aliases resolve to a **ClusterIP** and are therefore cluster-local. | The hosts file maps the alias to the Service of that cluster. | Each cluster forwards its alias zone to its own resolver ([Second cluster § DNS](../how-to/second-cluster.md#4-dns-one-zone-per-cluster)); another cluster's zone is served locally through the gateway's `dns.aliasZones` ([§ 3a](../how-to/second-cluster.md#3a-reach-a-spoke-service-from-a-pod-on-the-hub)). |
| An exposed egress (`spec.expose`) filters LAN clients by **source address**; the operator cannot verify that the LoadBalancer preserves it. | The filter is a NetworkPolicy `ipBlock` on the agent Pod; `externalTrafficPolicy: Local` is fixed, but a proxying LB or upstream NAT still replaces the client address, and `Exposed=True/AddressAssigned` only means an address was assigned. | Use an LB that forwards to the Pod's node (MetalLB, Cilium LB-IPAM, kube-vip, cloud NLB with client-IP preservation); verify once from an unlisted host ([Bridge § security](../how-to/legacy-bridge.md#security-what-the-bridge-is-and-is-not)). |
| Exposed Services need a LoadBalancer implementation; the operator assigns no addresses. | Address pools are cluster infrastructure (`class`, annotations, labels pass through). | Without one the egress stays `Exposed=False/PendingAddress`. |

## HTTP ingress (`mode: http`)

| Limit | Why | Workaround or status |
| --- | --- | --- |
| Routing by **TLS SNI and `Host` only**. No path, header or method rules; no rewrites. | The agent terminates TLS for the names it holds a certificate for and hands each request to one `httputil.ReverseProxy` per virtual host. Authorization is the tailnet policy's job. | L7 rules belong to the backend or to an in-cluster gateway behind the ingress ([Ingress: HTTPS § passthrough](../how-to/ingress-https.md)). |
| A request for a name without a virtual host gets `308` (one served host) or `404` (several). | Unknown SNI is rejected at the handshake; an unknown `Host` on a known certificate cannot be routed. | Add the name as an alias (same zone) or, for a name the site resolves itself, as a bridge name (`bridgeNames`, admin-allowed zone) — both are extra SANs and virtual hosts. |
| Clients may speak HTTP/1.1 or HTTP/2 (and upgrade to WebSocket); the **backend is always spoken to over HTTP/1.1**. No end-to-end gRPC, no HTTP/3. | `x/net/http2` is configured on the listener only; the backend transport uses its own dialer without HTTP/2 negotiation. QUIC is UDP. | gRPC: publish the port as a TCP ingress (`mode` L4) and let the client terminate TLS; HTTP/3: terminate elsewhere. |
| Backend TLS verification needs `backendServerName` **and** a CA bundle. | Without a name to verify there is nothing to pin; `InsecureSkipVerify` is not offered. | Mount the CA ConfigMap ([Ingress: HTTPS § backend TLS](../how-to/ingress-https.md)). |

## Policy

| Limit | Why | Workaround or status |
| --- | --- | --- |
| **Exactly one** `Tailnet` per Headscale may run `policy.mode: Apply`. | The render is base + generated; two writers would overwrite each other. | Spokes use `Export` and the hub merges their fragments ([Second cluster](../how-to/second-cluster.md)). |
| The operator never edits `groups`, `hosts`, `acls`, `ssh` or `tests`; a fragment may only add `tagOwners`, `autoApprovers.routes` and `grants`. | Those blocks are the admin's authorization model; the operator only derives what its CRs imply. | Edit the base ConfigMap in Git; the operator re-renders. |
| Requires Headscale **policy mode `database`** for `Apply`; in `file` mode it renders but never writes. | `PUT /api/v1/policy` is only accepted in database mode. | Migrate once ([Policy § migrate from file mode](../how-to/policy.md)); read-only `DryRun` works in either mode. |
| `allowFrom` is checked against `ingressSourceAllowlist` with path-style globs; an empty allowlist denies every source. | Tenants must not grant themselves `autogroup:member` or `*`. | Set the allowlist on the `Tailnet` (`["group:*"]`, specific tags). |
| With `policy.routeBinding: Node` a **new router of a spoke** gets its routes only after the hub's next fetch of the fragment; with `approval: Manual` only after the release. | The hub learns the node ID from the fragment; a gateway that registers again has a new node ID. | A shorter `policy.driftCheckInterval` shortens the wait; release the fragment in the console. |
| With `policy.routeBinding: Node` the operator **does not revoke** routes that a node holds from before. | The operator never removes an approval. | `UnexpectedAdvertiser` names the node; revoke with `headscale nodes approve-routes`. |
| A `TailnetGrant` grants **TCP ports only**, to one ingress tag or to prefixes inside a `TailnetSite`; sources are groups, user references and, where the `Tailnet` permits it, `autogroup:member`. | The kind covers people reaching a service; UDP, ICMP, "all ports", tags and every other `autogroup:` source are not modelled. | Write such a grant in the base policy. |
| The rendered policy and its origin record of a `Tailnet` are **at most 900 KiB**. While the render is larger, the youngest `TailnetGrant` is left out (`Ready=False/PolicyTooLarge`) until it fits. A grant to 339 hosts takes about 16 KiB. | Both are stored in one ConfigMap, which Kubernetes limits to 1 MiB. | Name prefixes instead of single hosts, merge grants with the same sources and ports, or shorten their duration ([Limits](../how-to/grants.md#limits)). |
| A `TailnetGrant` expires by the **operator's clock**, and the access ends with the next successful policy write. | Headscale has no expiry for a policy entry; the operator rewrites the policy at `expiresAt`. | A failed write shows as `Ready=False/ExpiryPending` and fires `TailnetResourceNotReady` after 10 min. |
| After a policy change the agent closes an **established connection** only on a `TailnetIngress`. A connection to a host inside a `TailnetSite` is not closed by an agent; it continues after its `TailnetGrant` expired while another rule keeps the host's route on the client. When the person's last grant to the host expires, Headscale withdraws the route: the connection is not closed, but its data stops and a new connection has no route. The client keeps it until its own timeout; the host side was not observed. An agent without contact to Headscale keeps the last policy it received. | The Tailscale packet filter checks only the packet that opens a TCP connection. The agent compares its open connections with its packet filter once per second (measured: closed 0.7 to 2.5 s after the revocation); the path to a site goes through the `TailnetGateway`, without an agent. | End a session to a site target at the service ([Grants § Expiry](../how-to/grants.md#expiry)). |
| An **unknown user** in `TailnetGrant.spec.sources` is not reported. | Headscale accepts a reference to a user it does not know. | Use the provider identifier from `/api/v1/user` ([Grants § Sources](../how-to/grants.md#sources)). |
| Headscale `tests` cannot assert operator-generated grants. | Tests run on the base alone (`headscale policy check`, rollback import) and `src` must resolve to existing nodes. | Test invariants of the base only, with a long-lived tagged node as `src`. |
| `policy.rules` checks **the form of grants, not what they reach**: no assertion of the form "this source does not reach that port". SSH rules are not checked. | A form check needs no model of the tailnet; reachability does. | Base `tests` pin single paths ([Base tests](../how-to/policy.md#base-tests--what-they-can-and-cannot-assert)). |

## Gateway (`TailnetGateway`)

| Limit | Why | Workaround or status |
| --- | --- | --- |
| **Fresh IPv4 gateways only.** An IPv6 LAN route or IPv6 LB/DNS address blocks the workload update (`WorkloadCurrent=False/WorkloadUpdateBlocked`). | The fresh writer verifies an IPv4-only plan before it touches the StatefulSet. | Keep IPv6 prefixes out of `routes.lan` for now. |
| No adoption of an existing subnet router; `spec.suspend` defaults to `true`. | The operator creates the node, state Secret and key itself; a foreign node's state cannot be verified. | Run the operator gateway next to the old router, then retire the old one ([Replace a hand-built gateway](../how-to/gateway.md#replace-a-hand-built-gateway)); a lost state Secret or receipt means a new node ([no adoption](gateway.md#no-adoption)). |
| One StatefulSet, **one replica** — no HA pair, no failover between gateways. | A subnet router is a single node identity in Headscale; two advertisers of the same prefix are a Headscale/HA question, not an operator one. | Two gateways with disjoint prefixes, or accept the single router. |
| LoadBalancer pool, iBGP peering, kernel forwarding and `/dev/net/tun` are **site prerequisites**. | The operator renders the Service and the BGP intent; the platform must honour them. | [Gateway prerequisites](../how-to/gateway.md#prerequisites). |
| A source address of its own (`spec.egress.cilium`) needs **Cilium** with the egress gateway. It is **proved once, on a cluster with one node**, Cilium's WireGuard encryption and tunnel routing: connections from the gateway Pod left the node with `egressIP`, connections from another Pod with the node's address. **Not tested:** a gateway Pod on another node than the one that holds `egressIP`, native routing, and the answers from the LAN. | The operator renders Cilium's policy kind and has no data path of its own; the tests in this repository use a stand-in for the kind. With one node, no packet of the gateway crosses the encrypted hop between nodes. | On another CNI, give the gateway's node a dedicated address and pin the Pod to it. Prove the source address from the LAN side before you rely on it ([how-to](../how-to/gateway.md#a-dedicated-egress-address)). |
| The operator does not check that `egressIP` exists on the selected node or that a node matches `nodeSelector`. | Both are node state that Cilium evaluates. | `EgressPolicy=True/Applied` means the policy is written; check the path as above. |
| `dns.extraZones[].upstreamNodes` resolves a node from the node list the operator reads. **A spoke in hub mode reads the hub's filtered list** and finds only nodes whose tags match its own tag patterns. | The hub's broker shows a spoke only its own nodes. | Name upstream nodes on the cluster that reads Headscale directly; elsewhere `DNSUpstreams=False/NodeUnknown` names the entry. |
| `DNSUpstreams=True` means the node was found, **not that it answers DNS**. | The operator does not probe the upstream. | Query a name of the zone through the gateway. |
| An open TCP connection through the gateway ends with the policy **only with `spec.flowEnforcement`**; the field is off by default. | `tailscaled` checks the packet that opens a TCP connection, not the later ones. The enforcer is a second root container with `NET_ADMIN`, so it is opt-in. | Set the field ([how-to](../how-to/gateway.md#end-open-connections-when-access-ends)). |
| Flow enforcement in a gateway Pod is **proved only by the opt-in kind run** (`hack/e2e-kind-projection.sh --gateway-fresh-only`), not by the CI gate, and only for IPv4: one revoked port, and the expiry of a person's `TailnetGrant` to a site host. | The run needs a kind cluster with kernel Tailscale and is not part of `task ci-local`. | Run it after a change of the enforcer or of the Tailscale image, or prove the path once as the how-to describes. |
| Flow enforcement reads the filter with the **debug action `current-netmap`** of `tailscaled`, which needs Tailscale 1.102.4 or later. Tailscale calls the form of that answer internal and can change it. | The local API has no stable call for the filter that `tailscaled` applies now. | Pin `spec.image` by digest. After a change of the Tailscale image, check that the container `flow-enforcer` is ready and prove the path again. When the read fails, the last copy stays and the Pod is not ready. |
| Flow enforcement copies **addresses only**. A filter rule that names its source by node capability is not copied, and a connection that only such a rule allows is reset. | Headscale sends addresses, not capabilities. | — |
| With flow enforcement, a **new grant** can refuse a connection attempt for a moment: the attempt gets a reset until the enforcer has copied the new filter, at most about 5 seconds when the notification of `tailscaled` is lost. While the enforcer is down, new grants have no effect on TCP. | The copy follows the filter of `tailscaled`. | Retry; check the container's readiness. |
| With flow enforcement, the kernel checks each forwarded TCP packet against one rule per filter rule and port range of the node's filter, in order; the destinations of a rule are one set lookup. Measured in a network namespace: a round trip takes 24 µs with 20679 destinations in 61 filter rules, 15 µs without the table. The enforcer asks for netlink buffers of 32 MiB, and every set and rule is one message of about 1.5 KiB: a filter that needs far more than 20000 of them fails to install, and the container is not ready. | The cost grows with the filter rules and their port ranges, not with the destinations. | Merge grants with the same sources and ports. |
| Headscale split-DNS cannot be set by the operator. | Headscale has no DNS API. | Add `dns.nameservers.split` by hand; the `Tailnet` verifies it from an agent's netmap (`SplitDNS=Configured` / `Missing` / `Mismatch`) and prints the expected address. |

## IPv6

| Limit | Why | Workaround or status |
| --- | --- | --- |
| Egress targets may be IPv6 addresses; the operator generates a `/128` approval and dials them. | tsnet carries both families. | — |
| The rendered **hosts file is IPv4-only**: an ingress node's tailnet IPv6 address is skipped. | Clients prefer AAAA, and tsnet/netstack agents did not accept tailnet IPv6 in the clusters verified so far; a dead AAAA would cost a connect timeout on every lookup. | Planned as a `Tailnet.spec.dns` switch once IPv6 is verified. |
| The gateway is IPv4-only (above). | Fresh writer scope. | — |

## Spoke without an API key (`spec.hub`)

| Limit | Why | Workaround or status |
| --- | --- | --- |
| The hub's broker must be reachable **without the tailnet**, over HTTPS. | The spoke's first agent needs a pre-auth key from the hub before it can join. | Publish the Service `<name>-broker` the way you publish Headscale (`broker.httpRoute`). |
| A new spoke, a new key or a new tag of the spoke works **up to `policy.driftCheckInterval` plus one minute late**. | The hub reads the spoke's fragment, and with it the key and the tags, on its own schedule; the spoke asks again every minute. | Shorten `policy.driftCheckInterval` on the hub, or change the hub's `Tailnet` to make it read at once. |
| Between the Gateway of the hub and the operator the token travels **without TLS**. | The broker speaks plain HTTP inside the cluster, as the console API does; TLS ends at the Gateway. | Limit the peers with `networkPolicy.brokerPeers`; encrypt Pod traffic in the CNI. |
| A spoke gateway with the default tag `tag:fabric` gets **no pre-auth key**. | The hub issues keys only for tags that match the spoke's `tagPatterns`. | Give the gateway a tag of the spoke ([Second cluster](../how-to/second-cluster.md#2b-a-spoke-without-a-headscale-api-key)). |
| The spoke reports `PolicyMode`, `HeadscaleCompatible` and `UsersUnique` as `Unknown/ViaHub` and carries no `NodeExpiry`. | These checks need calls the hub does not carry out for a spoke: users, API keys, the policy mode. | Read them on the hub's `Tailnet`. |
| The spoke **does not detect a hostname** that a node of another cluster already uses. | The hub hides the names of other clusters' nodes. | Put the cluster into the hostname templates ([Second cluster § 1](../how-to/second-cluster.md#1-give-each-cluster-its-own-names)). |
| A console on such a spoke lists **no users** and names the spoke's own nodes only. | The hub does not answer the user list and hides the names of other clusters' nodes. | Use the hub's console. |
| A **withdrawal leaves** the spoke's registered nodes and its issued pre-auth keys in place. | The hub checks its own calls, not what the control server already holds. | Delete the nodes and expire the keys at the control server. |
| The spoke's status shows a withdrawal **up to five minutes late**; its calls fail at once. | The spoke checks its token with a policy read on its reconcile, at least every five minutes. | Read `ApiKeyValid` after the next reconcile, or look at the CR that failed. |
| While the hub is unreachable the spoke **mints and renews no pre-auth key**. Running agents and gateways are not affected. | Every Headscale call of the spoke goes through the hub. | Run the hub's operator with several replicas; every replica serves the broker. |
| An approval or a withdrawal written into the annotation `tsunaro.io/spoke-keys` with `kubectl` is **not in the audit log**; four-eyes approval binds the console only. | The API server has no notion of an approval. | Limit `patch` on `tailnets` of the hub. |
| The broker has **no rate limit**. | Not built. | Limit requests at the Gateway that publishes it. |

## Console

| Limit | Why | Workaround or status |
| --- | --- | --- |
| The console shows Tailnets, spokes, gateways, TailnetIngresses, TailnetSites, the person's own access and, for admins with access management, TailnetGrants; not egresses. It writes only TailnetGrants and TailnetAccessRequests; the other changes (release a spoke fragment, restart a stale gateway Pod, approve or withdraw a spoke's access to the control server) are carried out by the operator on request. | Not built yet. | `kubectl get` for the other kinds. |
| The console restarts a gateway Pod only while the gateway reports `PodTemplateStale`, and a spoke's gateways only where that spoke's chart names them in `policy.fragmentReader.restartGateways`. | A general restart button would be a way to interrupt any cluster the hub can reach; the opt-in keeps that decision with the spoke. | Delete the Pod with `kubectl` ([console](../console/spokes-gateways.md)). |
| The spoke history in the console starts when this version first runs; releases made before that are not in it. | The history is replayed from the audit log, which did not record fragments before. | Older approvals are in the API server's audit log. |
| Without `fourEyes`, admins create and extend grants alone. With it, a single admin can approve nothing that needs another admin. | Four-eyes is a choice of the installation; the console cannot count admins. | Set `console.accessManagement.fourEyes` with at least two admins in `adminGroup`. |
| Four-eyes approval binds the console only. Whoever writes TailnetGrants or a request's status with `kubectl`, or `request.approve` entries into the audit volume, bypasses it. | The API server has no notion of an approval; approvals live in the audit log so that no person is named in the cluster. | Limit write access to `tailnetgrants`, `tailnetaccessrequests/status` and the audit volume to the console; a rewritten log shows as a chain break unless the ConfigMap is rewritten too. |
| The requester does not see who approved or rejected their request, only how many approved and when it was decided. | Only admins may read the audit log, which names the deciding admins. | Ask an admin. |
| Nobody can change a request; a user revokes only a console grant that names them alone. | One recipient per user grant keeps the decision with the person it concerns. | An admin revokes shared grants; reject and ask anew to change a request. |
| Approval groups, notifications and e-mail do not exist. Admins see new requests by the count at **Requests** or by the alert `TailnetConsoleAccessRequestPending`. | Not built. | Route the alert to the admins. |
| The console changes only the grants it created, and only their expiry. It deletes only its own grants, after the operator confirmed the expiry and `retentionDays` passed. | Grants from Git stay in Git; one changed field keeps the audit entries simple. | Revoke and create anew to change ports or recipients; `kubectl delete` to remove a grant earlier. |
| Observed grant changes name nobody, and a change undone within a minute leaves no entry. Requests are not observed. | The console compares states once a minute; Kubernetes does not say who changed an object. | The API server's audit log. |
| A grant whose expiry the operator never confirms (policy not written, operator down) is neither recorded as expired nor deleted. | Deletion waits for proof that the live policy no longer carries the grant. | Fix the Tailnet's policy; `kubectl delete` the grant. |
| Restoring old TailnetGrants or requests brings back objects the console deleted; the next cleanup deletes them again, with new entries. | The console decides by the objects' state, not by its history. | Restore the audit volume and the objects from the same time. |
| The audit log is never rotated, and every check reads it whole. | Rotation would delete records. | Size the volume (about 1 KiB per change); move to a larger volume with `existingClaim`. |
| Whoever can write both the audit volume and the ConfigMap `<name>-console-audit` can rewrite the audit log unnoticed by the console. | The head has only two copies in the cluster. | Keep the pod log's `audit head` lines in a log store outside the cluster. |
| "My access" shows the source "unknown" while the live policy differs from the render: in `DryRun` and file mode, on a spoke, and until the operator applied its render. | The operator's record describes its render only. | Read the source on the hub once the Tailnet is `InSync`. |
| "My access" names a spoke's rule by the spoke, not by its application. | A fragment carries no namespace of the spoke's objects. | Look up the destination on the spoke's console. |
| "My access" shows no SSH rules, no `via` and no app capabilities. | Only network access by `grants` and accepting `acls` is evaluated. | Read the policy. |
| "My access" needs the Headscale user's provider identifier to be the one Headscale 0.29.7 builds from issuer and `sub`. | The console repeats that construction (one `/`, empty path segments dropped, URL-encoded); another form shows "no user for your sign-in". | Use the same issuer for Headscale and the console. |
| The console API speaks plain HTTP inside the cluster. | No TLS on the operator's listener yet. | Enable `networkPolicy` (both providers admit only the console on port 8082); use a CNI with pod-to-pod encryption. |
| "My access" and the map's node state can be up to 15 seconds old. | The console keeps each answer of the console API, and each error, for 15 seconds. | Wait for the next update or reload. |
| The map shows at most 12 entries per list, and only the first spoke whose patterns match a tag. | One fixed layout per Tailnet; overlapping `tagPatterns` have no single owner. | The tables list every ingress and site; keep spoke patterns disjoint. |
| In `DryRun` a spoke tag whose rules are not live appears on the map only through its nodes, without ports. | The map reads the live policy, which gets the spoke fragments only when the operator writes it (`Apply`). | Read the rendered policy ConfigMap for the ports. |
| The overview, Grants and Requests poll the whole page every 10 seconds. | No server push; the console renders the page again for every check. | Close idle tabs; polling pauses while a tab is hidden. |
| Grants and Requests do not update their rows; a notice asks to reload. | A row that moved under the pointer could approve, reject or revoke the wrong entry, and a chosen duration would reset. | Reload the page. |
| **One replica**; a restart signs everybody out. | The session key lives in memory only, so no Secret holds it and no second replica could open its cookies. | Sign in again after a rollout. |
| A session stays valid for its hour after the person leaves the group or the IdP. | The console checks the groups at sign-in only and keeps no refresh token. | Remove the person from the console ingress's `allowFrom` source group to cut access at the network level. |
| Sign-out ends the console session only. | No RP-initiated logout at the IdP. | Sign out at the IdP as well. |
| The page shows the state at load time without JavaScript. | Live updates need the page module. | Reload the page. |
| A folded section of the overview opens again when the page is reloaded. | The console keeps no state per viewer. | Fold it again. |
| Without JavaScript a wide table's scrollbar sits at the table's end, and no edge fades. | The bar that stays in the window and the fade need the page module. | Scroll the table with the touchpad or Shift and the wheel. |
| The bar under a wide table cannot be reached with the keyboard. | It doubles the table's own scrolling and is hidden from assistive technology. | Scroll the table itself: touchpad, Shift and the wheel, or a swipe. |
| The audit log marks the rows of one grant only on the page shown, only under a pointer and only with JavaScript. | The mark compares the rows in the browser. | Read the **Grant** column, or search the page for the grant's name. |
| Without access management the console has no metrics, and the console API has none. | The console's two metrics need the audit log and the requests. | Watch the console log lines `access read failed` and `sign-in rejected`. |
| The console NetworkPolicy needs the identity provider as CIDRs. | NetworkPolicy and `toCIDR` cannot select a hostname. | Update `console.networkPolicy.idpCIDRs` when the IdP's addresses change. |
| The IdP needs a certificate from a public CA. | The scratch image carries the public roots only; no CA ConfigMap is mounted for the console. | Use a publicly trusted issuer certificate. |

## Not provided

| Feature | Status |
| --- | --- |
| Exit nodes, app connectors, Tailscale Serve/Funnel, session recording | Not modelled. An exit-node tag can live in the base policy and on a node you run yourself. |
| HA proxy groups / coalescing several CRs into one node | Not modelled; one CR = one node. |
| Managing Headscale itself (users, pre-auth for humans, DNS config, OIDC) | Out of scope; the operator consumes the REST API for nodes, keys and policy only. |
| Kubernetes `Ingress`/Gateway API objects as input | Not read; the input is the six `tsunaro.io` kinds. |

## Control plane

| Limit | Why | Workaround or status |
| --- | --- | --- |
| Headscale **0.29.x** only; 0.28.x is detected and reported `HeadscaleCompatible=False`. | Operator-owned policy needs `POST /api/v1/policy/check`, which 0.28 lacks. | [Compatibility](compatibility.md); L4 egress/ingress with a hand-maintained policy still works on 0.28. |
| More than one operator replica needs `leaderElection.enabled`. | Two active managers would reconcile the same objects. | Chart value; a PDB with `minAvailable=1` is rendered for several replicas. |
| The `Tailnet` is cluster-scoped and administrative. | Its writer controls policy inputs and credentials. | Do not delegate `Tailnet` writes to tenants ([Security model](../explanation/security-model.md)). |
