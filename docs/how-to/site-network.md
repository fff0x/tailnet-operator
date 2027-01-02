---
title: "Declare a site network (TailnetSite)"
weight: 80
description: "Declare a remote network behind a subnet router once, let the operator render and replay the approvals, and block overlaps with reserved networks."
---

*A branch office (or a management range, or a lone printer) sits behind a subnet router, and
people as well as workloads must reach it. Today its prefixes are `autoApprovers` lines in the
base policy that must stay identical to the router's advertised routes.*

A `TailnetSite` declares the network once, in the cluster whose operator owns the policy
(`policy.mode: Apply`). The router can be an operator-managed `TailnetGateway` ([the worked example](gateway.md#worked-example))
**or any router carrying the tag, in this or another cluster** — the operator identifies it by tag, not by CR.
With `policy.routeBinding: Node` the router must also be a known router
([Bind the approval to known routers](#bind-the-approval-to-known-routers)). The fixture is
[`deploy/examples/tailnetsite.yaml`](https://app.radicle.xyz/nodes/seed.this-is-fine.io/rad:z46fGxuhyvDV57psA8s6Q6PdHJrsX/tree/deploy/examples/tailnetsite.yaml):

```yaml
apiVersion: tsunaro.io/v1alpha1
kind: TailnetSite
metadata:
  name: branch-north
spec:
  tailnetRef: {name: corp}
  prefixes: [10.0.102.0/24, 10.0.60.215/32]   # a /32 is a single host
  advertisedBy: {tags: [tag:fabric]}           # omit → Tailnet.spec.policy.routeApprovers
  owner: netops
  description: Branch office north, reached through the on-prem subnet router
```

What the operator does — and does not do:

| Does | Does not |
| --- | --- |
| Appends `autoApprovers.routes[<prefix>] = advertisedBy.tags` to the rendered policy; with `routeBinding: Node` it writes no `autoApprovers` | Render a grant: **who may reach the site is a grant in the base policy** (`dst: 10.0.102.0/24`) **or a [`TailnetGrant`](grants.md)** with `target.prefixes` inside the site |
| Replays the approval on every node carrying an advertiser tag that advertises the prefix; with `routeBinding: Node` only on known routers | Advertise anything: the router's own route list (`--advertise-routes`, `TS_ROUTES`) is still yours |
| Reports `Advertised` / `Approved` / `Ready` per site from the control server's node list | Withdraw an approval, except that of an [egress route without a target](#when-an-egress-target-goes) |
| Blocks a site whose prefix overlaps `Tailnet.spec.reservedNetworks` or an **older** site | Touch the older site: a conflict never flips an already-serving network |

Fill `Tailnet.spec.reservedNetworks` first — address space that must never become a tailnet route:
the node prefix and every cluster's pod and service ranges on this control server. Otherwise a typo
like `100.64.8.0/22` in CGNAT space would be approved onto the routers:

```yaml
spec:
  reservedNetworks:
    - {name: nodes,  prefixes: [100.64.0.0/16]}
    - {name: prod-1, prefixes: [10.244.0.0/16, 10.96.0.0/12]}
```

Never list a network a router advertises — a LAN, a gateway's tailnet-LB range. That network is
declared as a site or through the gateway, and a reserved entry blocks both the site
(`OverlapsReserved`) and every spoke fragment that carries a route inside it.

A site network in `100.64.0.0/10` outside the node prefix is a valid site, but its router needs
care. Kernel-mode Tailscale drops the replies of the site's hosts on the way into the tunnel. A
`TailnetGateway` lets them pass only with `spec.flowEnforcement`
([how-to](gateway.md#end-open-connections-when-access-ends)). The operator does not change the
rules of a router that is not a `TailnetGateway`.

Check:

```sh
kubectl get tailnetsite
# NAME           TAILNET   OWNER    READY           AGE
# branch-north   corp      netops   Ready           2m
# branch-south   corp      netops   NotAdvertised   2m   ← router does not offer 10.0.103.0/24 yet
# mgmt-typo      corp      netops   RouteConflict   1m   ← overlaps reserved network nodes
kubectl describe tailnetsite branch-south | grep -A1 -E 'Advertised|Approved|RouteConflict|Unmanaged'
```

| Condition | Reason | Meaning |
| --- | --- | --- |
| `RouteConflict` | `OverlapsReserved` / `OverlapsSite` | Blocked; message names the reserved network or the older site and the prefix. Nothing rendered or approved. |
| `Advertised` | `NotAdvertised` | No node with an advertiser tag offers the listed prefixes (exact match — a `/24` does not count for a `/32`). Fix the router's route list. |
| `Approved` | `NotApproved` | Advertised but not approved yet; the replay runs with the next policy reconcile (`policy.driftCheckInterval`, by default ≤ 5 min). Persisting → with `routeBinding: Node` the router is no known router (`UnexpectedAdvertiser`), or the policy is not applied (`PolicyApplied` on the `Tailnet`). |
| `UnmanagedOverlap` | `Unmanaged` | A node *without* an advertiser tag advertises an overlapping route (named in the message). Report only. |
| `UnexpectedAdvertiser` | `Unbound` | With `policy.routeBinding: Node`: a node *with* an advertiser tag offers a route inside the site, but it is no known router (named in the message). The operator approves nothing on it. `TagBinding` means the binding is off. |
| `Ready` | `NotObserved` | The control server was not queried in this reconcile (DryRun or Export without a working key, API failure). |

**On a spoke** (`policy.mode: Export`) a site adds its prefixes to the exported fragment and reports
the same conditions from the node list. The spoke never approves a route: `Approved` stays
`NotApproved` until the hub has merged the fragment and replayed the approval. The hub accepts the
route only inside one of its own `TailnetSite` or `routeAllowlist` prefixes, so a network the hub
already declares needs no site on the spoke. Declare the network in front of the spoke's API on the
hub — the hub must reach it before it can read the fragment
([Connect a second cluster](second-cluster.md#2a-reach-the-spoke-api-through-the-tailnet)).

## Bind the approval to known routers

By default a tag decides: every node that carries an advertiser tag gets the site's routes. Whoever
can register a node with that tag can therefore take over a site network. With
`policy.routeBinding: Node` on the `Tailnet` the tag is no longer enough. The operator approves a
route only on a node that carries the tag *and* is a known router:

- the node of a `TailnetGateway` of this Tailnet in this cluster (`status.nodeId`),
- a router that an adopted spoke fragment names ([Connect a second cluster](second-cluster.md#routers-of-a-spoke)),
- a node that a site lists in `advertisedBy.nodes`.

A router that the operator does not manage belongs in `advertisedBy.nodes`. The entries are
Headscale node IDs (`headscale nodes list`), not host names: a device chooses its own host name.

```yaml
spec:
  advertisedBy:
    tags: [tag:fabric]
    nodes: ["17"]            # the on-prem router; needed only with routeBinding: Node
```

The list holds for the whole `Tailnet`, not for one site: a node listed in any site is a known
router, and its tags decide which prefixes it gets. A router that registers again gets a new node
ID; replace the entry then. [Policy § Bind route approval to nodes](policy.md#bind-route-approval-to-nodes)
has the order for the change.

Migrating existing `autoApprovers` lines: create the sites, keep the old entries until
`renderedHash` equals today's live policy (the render is a set union, so the document does not
change), then delete the base lines in Git. Rollback is deleting the `TailnetSite` CRs — approvals
already granted stay: deleting a site withdraws none.

## Let the hub name the routes of a spoke gateway

*The router of a hub site is a `TailnetGateway` in another cluster. Each new host is then two
changes in two repositories: the prefix in the site, and the same prefix in `routes.lan` of that
gateway.*

With `routes.fromHub` a gateway on a spoke takes further routes from a ConfigMap in its own
cluster that the hub writes. The spoke sets the limit: the gateway never advertises a route
outside `allowed`.

```yaml
# Spoke: TailnetGateway
spec:
  routes:
    lan: [10.0.102.0/24]              # keep the network by which the hub reaches the spoke API
    fromHub:
      configMap: prod-2-hub-routes    # in the operator namespace, key "routes"
      allowed: [10.0.0.0/16]          # required, 1 to 32 networks
```

```yaml
# Spoke: chart values. The hub's kubeconfig may read and update this ConfigMap, nothing more.
policy:
  fragmentReader:
    enabled: true
    routeConfigMaps: [prod-2-hub-routes]
```

```yaml
# Hub: Tailnet
spec:
  policy:
    spokes:
      - name: prod-2
        kubeconfigSecretRef: {name: prod-2-kubeconfig}
        routesConfigMap: prod-2-hub-routes   # the hub writes the routes of the spoke's routers
```

```yaml
# Hub: TailnetSite. The gateway of the spoke is the router; name its node ID.
spec:
  prefixes: [10.0.103.0/24, 10.0.60.215/32]
  advertisedBy:
    tags: [tag:fabric]
    nodes: ["17"]            # status.nodeId of the spoke's TailnetGateway
```

The spoke operator creates the ConfigMap empty and never deletes it. The key `routes` holds one
JSON object. Each key is a Headscale node ID, each value is the list of routes for that node:

```json
{"17": ["10.0.103.0/24", "10.0.60.215/32"]}
```

The hub writes that object at each policy reconcile in which it reads the spoke's fragment
ConfigMap, and only when the object differs. For each router that the spoke names
([Routers of a spoke](second-cluster.md#routers-of-a-spoke)) the object holds the prefixes of
every hub site that names the router in `advertisedBy.nodes` and that is not blocked. A router
that no site names gets an empty list. The hub does not wait for the approval of the fragment:
the routes are its own statement. The condition `SpokeRoutesPublished` in `status.spokes[]` of
the hub `Tailnet` reports the result. It does not change `SpokesReady`, and a failed write never
stops the policy.

| `SpokeRoutesPublished` | Meaning | Fix |
| --- | --- | --- |
| `True/Published` | The ConfigMap on the spoke holds the routes. | — |
| `False/Missing` | The spoke has no such ConfigMap. | Set `routes.fromHub.configMap` on the spoke's gateway; its operator creates the ConfigMap. |
| `False/Forbidden` | The kubeconfig may not read or update the ConfigMap. | Name the ConfigMap in `policy.fragmentReader.routeConfigMaps` of the spoke's chart. |
| `False/Unreachable` | The hub did not read the spoke's fragment ConfigMap, or the write failed. | Read `SpokeReachable`; the next reconcile repeats the write. |
| `False/TooManyRoutes` | One router would get more than 256 routes. The hub writes nothing, for no router. | Use wider prefixes in the sites of that router. |

The gateway takes the entry of its own node (`status.nodeId`), with at most 256 routes. A route
counts when it is a canonical IPv4 prefix inside one network of `allowed`. The routes of the spec
(`routes.lan`, `service.tailnetLBCIDR`, egress targets) stay as they are; the routes from the hub
come on top. As with every route change, the operator writes the Pod template and the Pod keeps
its routes until you delete it (`WorkloadCurrent=False/PodTemplateStale`,
[Gateway § Spec updates](../reference/gateway.md#spec-updates)).

| `HubRoutes` | Meaning | Effect |
| --- | --- | --- |
| `True/Accepted` | Each route of the entry lies inside `allowed`. | The routes are in the Pod template. |
| `False/Rejected` | Some routes lie outside `allowed`, are not IPv4 or are no canonical prefix. The message names up to five. | The other routes of the entry are in the Pod template. |
| `False/NotPublished` | The ConfigMap has no entry for the node of this gateway. | The operator does not write the Pod template (`WorkloadCurrent=False/WorkloadUpdateBlocked`). The Pod keeps its routes. |
| `False/Invalid` | The ConfigMap cannot be read, the key is no JSON object of lists, or the entry has more than 256 routes. | As `NotPublished`. |
| `Unknown/NoNode` | The gateway has no node yet. | The first Pod starts with the routes of the spec. |

A missing entry stops the write on purpose. A template without the routes from the hub would
remove them at the next Pod restart. An empty list is a statement of the hub: the gateway then
advertises the routes of its spec only. A gateway that registers again gets a new node ID and
reports `NotPublished` until the hub has written the entry for that ID.

The routes from the hub are not part of the fragment that the spoke exports, so they need no
fragment approval. The hub approves them from its own sites. Keep in `routes.lan` the network by
which the hub reaches the spoke API: the hub must reach that API before it can write any route.

**A new host behind the spoke gateway** is then one change, on the hub:

1. Add the prefix to the hub's `TailnetSite`. The hub renders the approval and writes the route
   into the spoke's ConfigMap with the same policy reconcile.
2. Wait for `WorkloadCurrent=False/PodTemplateStale` on the spoke's gateway. The message names
   the new route.
3. Delete the gateway Pod, with `kubectl` or in the console. The new Pod advertises the route,
   and the hub approves it with its next policy reconcile (`policy.driftCheckInterval`, by default
   at most 5 minutes).

A prefix outside `routes.fromHub.allowed` stops at step 2: the gateway reports
`HubRoutes=False/Rejected` and names the prefix. Widen `allowed` on the spoke then; that change
is the spoke's consent.

To stop, write the routes into `routes.lan` and remove `fromHub` in one change. Do this also
before a rollback to a version without the field. The ConfigMap stays; delete it by hand.

### Egress targets inside a site

*The hub has `TailnetEgress` objects for single hosts behind that gateway. Each target is a host
route that the gateway must advertise, so each new egress was one more prefix in a site.*

```yaml
# Hub: TailnetSite
spec:
  prefixes: [10.0.103.0/24]
  egressTargetsWithin: [10.0.60.0/24]   # 0 to 16 networks
  advertisedBy:
    tags: [tag:fabric]
    nodes: ["17"]
```

Each IP target of a `TailnetEgress` of the same `Tailnet` in the operator namespace that lies
inside one of these networks is a host route of the site (`10.0.60.215` gives `10.0.60.215/32`).
The operator renders the approval of the route for the site's advertisers, and a hub with
`routesConfigMap` names the route to the site's routers. A target by name has no route.

Three kinds of target inside these networks give the site no route:

| Target | Result |
| --- | --- |
| Inside `Tailnet.spec.reservedNetworks` | No route. `PolicyRendered` of the `Tailnet` lists it as `site/<name>/<route>`. |
| Inside a prefix of an unblocked site, this one or another | No route of its own: the prefix routes it already. |
| Taken by an older site that names the same network | The route belongs to the older site. |

None of them blocks the site: its prefixes and the grants to them stay. The networks themselves
are not checked, so one of them may contain a reserved network or a prefix of another site.

A target counts as covered when a site declares the prefix, not when a router advertises it. When
the covering prefix goes, the hub adds the host route with its next policy reconcile, and the
gateway advertises it after its Pod restarts.

Such a route is not a prefix of the site: `Advertised`, `Approved`, `routesAdvertised` and
`routesApproved` count the prefixes of `spec.prefixes` only. The `TailnetEgress` reports whether
its route is advertised and approved (`status.targets[].reason`). A `TailnetGrant` can name such a
host as a target, as it can name a host inside a prefix of the site.

#### When an egress target goes

The route goes from the rendered policy and from the list for the site's routers, and the
operator withdraws its approval (event `RoutesRevoked` on the `Tailnet`). Headscale then takes the
route from the tailnet, also while the gateway Pod still offers it. The Pod offers it until its
next restart; `RoutesInSync` of the gateway stays `True` and names the route.

The operator withdraws an approval only if all of this is true:

- The route is a single host (`/32` or `/128`) inside `egressTargetsWithin` of an unblocked site.
- The node carries one of the site's advertiser tags (`advertisedBy.tags`, or
  `policy.routeApprovers` without them). With `routeBinding: Node` it is also a known router.
- No entry of the policy covers the route for a tag of the node: no egress target, site prefix,
  gateway route, spoke fragment or line of the base.
- The node does not belong to a `TailnetGateway` of this cluster whose routes do not plan.

The rule also applies to a target that becomes reserved or belongs to an older site. But a router
with a tag from `policy.routeApprovers` keeps the approval as long as the target exists, because
the policy approves every egress target for these tags.

The rule also applies to an approval given by hand. To keep a host route without an egress target,
put it into `spec.prefixes` of the site.

An approval stays when you remove the network from `egressTargetsWithin`, or delete the site,
before the egress. Delete the egress first and wait for the event; otherwise set the routes of the
node with `headscale nodes approve-routes`.
