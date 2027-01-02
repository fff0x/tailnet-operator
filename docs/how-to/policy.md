---
title: "Let the operator own the policy"
weight: 70
description: "What is generated, DryRun review, migrating Headscale from file mode, Apply, base tests, reading the render, changing the base, drift and rollback."
---

Without this section every new target means four policy edits plus a route. With it, the CR is the
only input: the operator renders your **base** document plus what the CRs imply and writes the result
to Headscale.

## What is generated

| From | Into | Entry |
| --- | --- | --- |
| every egress/ingress tag | `tagOwners` | `tag: policy.tagOwners`, or `tag: []` without owners (base entry wins if present) |
| every egress target with an IP address | `autoApprovers.routes` | `/32: policy.routeApprovers` (merged into an existing list) |
| every `TailnetGateway` tag of this Tailnet | `tagOwners` | `tag: policy.tagOwners`, or `tag: []` without owners (base entry wins if present) |
| every route of a `TailnetGateway` of this Tailnet (LAN, `tailnetLBCIDR`, egress host routes) | `autoApprovers.routes` | `prefix: the gateway's own spec.tags` (merged into an existing list) |
| every prefix of an unblocked [`TailnetSite`](site-network.md), and its egress host routes with `egressTargetsWithin` | `autoApprovers.routes` | `prefix: advertisedBy.tags`, or `policy.routeApprovers` without them (merged into an existing list); nothing with `routeBinding: Node` |
| every egress, per port | `grants` | `{src: [tag], dst: [/32…], ip: ["tcp:port"]}` |
| every ingress with `allowFrom` | `grants` | `{src: allowFrom, dst: [tag], ip: ["tcp:port"…]}` — only if every source matches `ingressSourceAllowlist`, or `ingressSourceAllowlistL4` when that list is set and the ingress has an expose in mode `l4` |
| every [`TailnetGrant`](grants.md) with a valid target, until its `expiresAt` | `grants` | `{src: sources, dst: [tag] or [prefix…], ip: ["tcp:port"…]}` — not checked against `ingressSourceAllowlist`; the source `autogroup:member` only with `grantSourceAllowlist` |

Nothing is ever removed from the base; identical grants are not duplicated; unknown blocks (`ssh`,
`tests`, `nodeAttrs`, …) pass through. Targets addressed by **name** get no grant (a policy cannot
route a name) and are listed in the `PolicyRendered` message.

A generated or spoke grant keeps only sources the rendered policy declares: a `tag:` source needs a
`tagOwners` entry, a `group:` source an entry in the base `groups`. Headscale rejects the whole
policy over one undeclared tag or group, so the operator drops such a source, keeps the others,
names it in the `PolicyApplied` message and reports `SourceTagUnknown` or `SourceGroupUnknown` on
the ingress or the `TailnetGrant`. If a generated grant equals another one after the drop, it is
rendered once. Base grants are never changed.

**Route approval replay.** Headscale's `autoApprovers` act only on a route *change* event, so a route
advertised before its approver existed stays "available, not approved". After every successful write
(and every `InSync` check) the operator lists the nodes and approves each advertised route that lies
inside an `autoApprovers.routes` prefix of the rendered policy naming one of the node's tags —
exactly what the event would have done, nothing more. The operator removes an approval in one case
only: a host route inside `egressTargetsWithin` of a `TailnetSite` that the policy no longer covers
([Site network](site-network.md#when-an-egress-target-goes)). Events `RoutesApproved`,
`RoutesRevoked` and `RouteApprovalFailed` on the `Tailnet` show what happened.

A fresh `TailnetGateway` is covered by the same replay: its tags and the routes it advertises are
rendered into the policy, so its node gets them approved without a manual `approve-routes`. The
gateway's `RoutesInSync` condition reports the result and never writes an approval. Caveat: a
prefix approved for the gateway's tag is also approvable for any other node carrying that tag.
Gateways whose routes do not plan are left out and named in the `PolicyRendered` message
(`gateway/<name>`).

## Enable in DryRun

Put the base policy into a ConfigMap in the operator namespace (Git-managed; the example works):

```sh
kubectl -n tailnet-system create configmap headscale-policy --from-file=policy=deploy/examples/policy-base.jsonc
```

```yaml
kind: Tailnet
spec:
  policy:
    baseConfigMap: headscale-policy         # key "policy"
    mode: DryRun                            # render only
    routeApprovers: [tag:fabric]
    ingressSourceAllowlist: ["group:*"]     # what tenants may put into allowFrom
    # ingressSourceAllowlistL4: ["group:*"] # narrower list for ingresses with an expose in mode l4
    # grantSourceAllowlist: ["autogroup:member"]   # permit a TailnetGrant for everyone signed in
    # tagOwners: [group:operator]           # only for devices registered with --advertise-tags
```

`ingressSourceAllowlistL4` lets one Tailnet permit a broad source such as `autogroup:member` for
HTTPS ingresses and refuse it for raw TCP. When the list is set, it holds in place of
`ingressSourceAllowlist` for every `TailnetIngress` with at least one expose in mode `l4`. Without
the list nothing changes. Setting it withdraws the grant of an existing L4 ingress whose
`allowFrom` the list refuses (`PolicyGranted=False/PolicyDenied`); look for `BroadSource=True`
first. A hub checks the fragments of its spokes against `ingressSourceAllowlist` only; a spoke sets
its own L4 list.

Leave `policy.tagOwners` empty unless people register devices with `--advertise-tags`. The operator
registers every node with a pre-auth key from the API, and such a key can carry a tag that has no
owner. Without owners each generated tag is declared as `"tag:x": []`. With an owner, every member
of that group can give one of its own devices the tag of an egress, an ingress or a gateway, and
that device then has the grants and the route approvals of the tag.

```sh
kubectl describe tailnet corp | grep -A1 Policy
#   PolicyRendered  True   Rendered   2 tags, 2 grants, 1 routes generated
#   PolicyApplied   False  DryRun     mode DryRun: review ConfigMap tailnet-system/headscale-policy-rendered
kubectl -n tailnet-system get cm headscale-policy-rendered -o jsonpath='{.data.policy}' \
  | kubectl -n tailnet-system exec -i deploy/headscale -- headscale policy check -f /dev/stdin
# Policy is valid
```

## Migrating from file mode

Headscale accepts `PUT /api/v1/policy` only in `database` mode. Switch and import in **one** step —
with an empty policy table Headscale answers `GET /api/v1/policy` with 500 and applies no policy:

1. Add a `tests` block to the base (see the example) — Headscale rejects any write whose tests fail.
2. Set `policy.mode: database` in the Headscale config (`HEADSCALE_POLICY_MODE=database`); keep the
   file mounted for the import and for rollback. If Stakater Reloader (or similar) restarts Headscale
   on ConfigMap changes, exclude the policy ConfigMap (`configmap.reloader.stakater.com/reload` with
   an explicit list instead of `reloader.stakater.com/auto`) — in database mode a base edit needs no
   restart, and every restart is a policy-less window plus `ApplyFailed` noise.
3. Restart Headscale and import immediately:

   ```sh
   kubectl -n tailnet-system exec deploy/headscale -- sh -c 'headscale policy set -f /acl/policy && headscale policy get | head -3'
   ```

4. Check that members still reach what they should (your own device → Kubernetes API is a good probe).

## Apply

```yaml
spec:
  policy:
    mode: Apply
```

```sh
kubectl get tailnet corp
# NAME   SERVER                   APIKEY   EXPIRES                COMPAT       POLICY    SPOKES   DNS            AGE
# corp   https://ts.example.com   True     2026-10-28T12:00:00Z   Compatible   Applied            Configured     3d
```

From now on: **never run `headscale policy set` by hand.** The operator compares the live document
with its render every 5 minutes (and on every CR change) and rewrites it when they differ — a manual
change is overwritten and reported as event `PolicyDriftOverwritten`, counted in
`tailnet_policy_drift_overwritten_total` and raised by the alert `TailnetPolicyDrift`. Set
`policy.driftCheckInterval` (30 s to 1 h, default 5 min) to compare more or less often; each
comparison reads the policy and lists the nodes once. Change the base ConfigMap in Git instead. Once the operator generates the tenant blocks, delete them from the base; the render
does not change (the union is the same), but the base gets shorter and cannot drift.

`status.policy` carries `renderedHash`, `appliedHash`, `appliedAt` and `generated{tags,grants,routes}`;
metrics `tailnet_policy_applied_timestamp_seconds` and `tailnet_policy_apply_errors_total` back an
alert (`time() - applied > 900` while `renderedHash != appliedHash`).

## Base `tests` — what they can and cannot assert

Headscale evaluates the base's `tests` on every write, including the operator's `PUT`. A failing
test rejects the whole document (`PolicyApplied=False/PolicyRejected`) and the previous policy
stays live. Rules found on Headscale v0.29:

- `dst` must be a single host or IP (`"site-dns:53"`), no CIDR.
- `src` must resolve to **existing nodes** — a generated tag has no node until the operator applied
  the tag, so it deadlocks as `src`. Use long-lived tagged nodes (a router, a bot).
- A member `src` (`alice@`) evaluates as ALLOWED for every `dst` and discriminates nothing.
- The base must pass `headscale policy check -f` **on its own** (that is also the rollback import), so
  tests cannot assert generated grants — only that the base never widens what a tenant proxy may do.

```sh
kubectl -n tailnet-system exec -i deploy/headscale -c headscale -- headscale policy check -f /dev/stdin < policy.jsonc
```

## Read what the operator generated

*Before trusting Apply mode, or when a grant seems missing.*

```sh
kubectl get tailnet corp
# NAME   SERVER                   APIKEY   EXPIRES                COMPAT       POLICY    SPOKES   DNS            AGE
# corp   https://ts.example.com   True     2026-10-28T12:00:00Z   Compatible   Applied            Configured     3d

kubectl get tailnet corp -o jsonpath='{.status.policy}'
# {"appliedAt":"2026-09-28T12:02:11Z","appliedHash":"c88d…","renderedHash":"c88d…","generated":{"tags":2,"grants":2,"routes":1}}

kubectl -n tailnet-system get cm headscale-policy-rendered -o jsonpath='{.data.policy}' | jq '.grants[-2:], .autoApprovers.routes'
# [
#   { "src": ["tag:egress-billing-dev"], "dst": ["10.0.10.20/32"], "ip": ["tcp:1521"] },
#   { "src": ["group:shop"], "dst": ["tag:ingress-shop"], "ip": ["tcp:5432"] }
# ]
# { "10.0.0.0/24": ["tag:fabric"], "10.0.10.20/32": ["tag:fabric"] }
```

`PolicyRendered`'s message lists denied ingress tags and skipped inputs: name-addressed targets
(which get no grant), gateways whose routes do not plan (`gateway/<name>`), blocked sites
(`site/<name>`, see [Declare a site network](site-network.md)) and egress targets that a site does
not route because they lie in a reserved network (`site/<name>/<route>`, see
[Egress targets inside a site](site-network.md#egress-targets-inside-a-site)).
`renderedHash == appliedHash` means Headscale runs exactly this document.

Key `origins` of the same ConfigMap records what added each grant the base does not hold: a
TailnetEgress, TailnetIngress or TailnetGrant (`kind`, `namespace`, `name`) or a spoke fragment
(`kind: Spoke`, `name` = spoke or fragment ConfigMap). The console's **My access** names the
source from it while the live policy equals the render; a spoke's fragment ConfigMap has no
record.

```sh
kubectl -n tailnet-system get cm headscale-policy-rendered -o jsonpath='{.data.origins}' | jq -c '.[]'
# {"src":["group:shop"],"dst":["tag:ingress-shop"],"ip":["tcp:5432"],"kind":"TailnetIngress","namespace":"shop","name":"db"}
```

## Change the base policy (admin)

*A new group needs SSH to the gateways.*

Edit the base in Git (the ConfigMap `headscale-policy`), push, and watch the apply:

```sh
kubectl describe tailnet corp | grep -A2 -E 'PolicyRendered|PolicyApplied'
#   PolicyRendered  True   Rendered   2 tags, 2 grants, 1 routes generated
#   PolicyApplied   True   Applied    rendered policy written to the control server
```

If Headscale refuses:

```
#   PolicyApplied   False  PolicyRejected   headscale PUT /api/v1/policy: HTTP 500
```

the previous policy is still active. Upstream error bodies are withheld because they can contain credentials.
One cause is named anyway: while two Headscale users share a name, Headscale rejects every policy
write ("multiple users found"); the Tailnet then shows `UsersUnique=False/Duplicate` with the user IDs
and the `PolicyRejected` message points there — destroy the surplus user (`headscale users destroy -i <id>`).
Otherwise validate the rendered policy privately, then fix the base and push again. Use the base's `tests` block to
pin what must never break (your own device → Kubernetes API, the resolver) — a wrong edit is then
rejected instead of applied.

Never run `headscale policy set` by hand while the operator is in `Apply`: it is overwritten within
5 minutes and reported as event `PolicyDriftOverwritten`.

Agents of *other* clusters on the same Headscale (spoke Tailnets without a policy block) are not
generated here. Either declare their tags and grants in this base policy by hand — see
[Tailnet without a policy writer](ingress-tcp.md#tailnet-without-a-policy-writer-spoke-cluster) — or
let the spoke export them and merge the fragment, below.

## Stop broad grants before they are written

*Nobody may give every signed-in person a whole subnet by mistake.*

`spec.policy.rules` checks the form of every grant of the policy before anything is written:
base, fragments, `TailnetGrant`s and the grants the operator generates.

```yaml
spec:
  policy:
    rules:
      # broadSources defaults to ["*", "autogroup:member"]
      broadSourceDestinations: ["10.20.0.0/16", "autogroup:internet"]
      wildcardDestinationSources: ["group:admin"]
```

| Rule | A grant breaks it when |
| --- | --- |
| Broad source | a source is in `broadSources` and a destination covers more than one host: a prefix shorter than `/32` (`/128`), a host alias of such a prefix, `autogroup:internet` or an unknown host alias. Single hosts and identities (`tag:`, `group:`, users, other `autogroup:`) pass; so does a destination that `broadSourceDestinations` lists as written or a prefix inside a listed prefix. |
| Wildcard destination | the destination is `*` and a source is not in `wildcardDestinationSources`. |
| No acls | the policy has an `acls` block; the rules read grants only. |

What happens on a violation:

| Origin | Effect |
| --- | --- |
| `TailnetGrant` | Not rendered, `Ready=False/RuleViolated`; every other grant is written. |
| Spoke in `policy.spokes` | Fragment refused like an invalid one; the last approved fragment stays. |
| `fragmentConfigMaps` entry | Nothing is written, the live policy stays: `PolicyRendered=False/FragmentInvalid`, the message names the ConfigMap and the first violation. |
| Base, generated grant | Nothing is written, the live policy stays: `PolicyRendered=False/RuleViolated`, the message names up to five grants with their origin. |

Switch the rules on in `DryRun` first and read `PolicyRendered`: a base that has grown over time
usually breaks them. Fix each grant or list it as an exception, then go back to `Apply`. The rules
check the form, not what a grant reaches; SSH rules are not checked.

## Review before Apply, drift, rollback

| Want | Do |
| --- | --- |
| See what Apply would write | `mode: DryRun`, read `headscale-policy-rendered`, validate: `… \| kubectl -n tailnet-system exec -i deploy/headscale -- headscale policy check -f /dev/stdin` |
| Compare live and render | `kubectl get tailnet corp -o jsonpath='{.status.policy.appliedHash} {.status.policy.renderedHash}'` — equal = in sync |
| Find manual changes | `kubectl get events -A --field-selector reason=PolicyDriftOverwritten` |
| Stop the operator writing | `mode: DryRun` |
| Restore the Git policy on the server | `mode: DryRun`, then `headscale policy set -f /acl/policy` |

Full procedures in [Rollback](upgrade-rollback.md#rollback).

## Bind route approval to nodes

`policy.routeBinding` says which nodes the operator approves routes on. It takes effect only in
mode `Apply`.

| Value | The operator approves an advertised route on |
| --- | --- |
| `Tag` (default) | every node that carries an approver tag of the route. The rendered policy carries the generated `autoApprovers`, so Headscale approves by itself as well. |
| `Node` | such a node only when it is also a known router: the node of a `TailnetGateway` of this Tailnet in this cluster, a router that an adopted spoke fragment names, or a node in `advertisedBy.nodes` of a `TailnetSite`. The rendered policy carries no generated `autoApprovers` and none of a fragment. |

`autoApprovers` in the base stay as you wrote them, in both modes; Headscale applies them without
the operator. Remove a base entry if the binding must hold for its prefix.

Change to `Node` in this order:

1. List every router that the operator does not manage in `advertisedBy.nodes` of a `TailnetSite`
   ([Declare a site network](site-network.md#bind-the-approval-to-known-routers)).
2. For each spoke, check that its gateways carry only tags that match the spoke's `tagPatterns`
   ([Connect a second cluster](second-cluster.md#routers-of-a-spoke)).
3. Set `policy.routeBinding: Node`. A spoke with `approval: Manual` becomes pending once, because
   its router list is now part of its fragment. Release it. `status.policy.generated.routes`
   falls to 0, so the alert `TailnetPolicyGeneratedDrop` can fire once for the kind `routes`.
4. Read the condition: `kubectl get tailnet corp -o jsonpath='{.status.conditions[?(@.type=="UnexpectedAdvertiser")].message}'`.
   It names each node that offers an approvable route but is no known router.

The change removes nothing. A route that is approved stays approved on its node, also on a node
that is no known router; the condition message says when such a node holds routes. Revoke them
with `headscale nodes approve-routes -i <id> -r ""`. After the change the operator approves new
routes only on known routers. The operator approves when a gateway's node or routes change and at
each comparison of the policy (`policy.driftCheckInterval`).

To go back, set `Tag`. The generated `autoApprovers` return with the next render.

## Second cluster: export on the spoke, merge on the hub

Only one operator per Headscale writes the policy (the *hub*, `mode: Apply`). A second cluster (a
*spoke*) cannot write — but instead of the hub admin hand-copying each spoke tag and grant, the spoke
renders exactly what its own CRs imply into a **fragment** and the hub merges it.

On the spoke, run the policy generator in Export mode (no base, nothing is written to Headscale):

```yaml
kind: Tailnet
spec:
  policy:
    mode: Export                 # render only this cluster's generated entries
    routeApprovers: [tag:fabric]
    ingressSourceAllowlist: ["group:*"]
```

```sh
kubectl describe tailnet corp | grep -A1 Policy
#   PolicyRendered  True   Rendered   3 tags, 3 grants, 1 routes exported
#   PolicyApplied   False  HubPending hub policy lacks 6 of 6 exported tags and grants (…); fragment ConfigMap tailnet-system/corp-policy-fragment awaits merge
```

`PolicyApplied` turns `True/HubMerged` once the live policy carries every exported tag and grant.
It stays `False/Export` only while the spoke cannot read or compare the live policy; the message
then says why.

The hub takes the fragment one of two ways. Both check owners, approvers, the grant form, the
reserved networks and `policy.rules`; only the pull also checks the spoke's tag patterns and the
containment of its routes:

- **Pull** (`policy.spokes[]`): the hub reads the spoke's ConfigMap through a kubeconfig Secret
  scoped to that one ConfigMap, every reconcile. `approval: Auto` merges each valid fetch; `Manual`
  holds a changed fetch as `<spoke>-policy-fragment-pending` with a `pendingDelta` until the Tailnet
  carries `tsunaro.io/approve-spoke.<spoke>: <pendingHash>`, written by `kubectl` or by an admin in
  the [console](../console/spokes-gateways.md). While a fetch waits, the hub merges the approved
  fragment minus every entry the fetch no longer carries, so a removal takes effect at once. A
  changed entry counts as removed plus added: its old form ends at once, its new form waits for
  the approval. Per-spoke `tagPatterns` (default
  `tag:*-<spoke>-*`) and `routeAllowlist` narrow what that spoke may claim: a network route must lie
  inside a hub `TailnetSite` or a `routeAllowlist` prefix (the spoke gateway's tailnet-LB range
  belongs in the list). The hub reaches the spoke API through a network it declares itself — the
  approval in the fragment comes too late for the first fetch. Walk-through in
  [Connect a second cluster](second-cluster.md#2-export-on-the-spoke-pull-on-the-hub).
- **Commit** (`policy.fragmentConfigMaps`): copy the fragment into the hub's GitOps repo as a
  ConfigMap (key `policy`); the Git review is the gate.

```sh
kubectl -n tailnet-system get cm corp-policy-fragment -o jsonpath='{.data.policy}' > spoke-corp.json
# review spoke-corp.json, then (in the hub repo) ship it as ConfigMap tailnet-system/spoke-corp-fragment
```

```yaml
spec:
  policy:
    baseConfigMap: headscale-policy
    mode: Apply
    fragmentConfigMaps: [spoke-corp-fragment]   # key "policy", operator namespace
    routeApprovers: [tag:fabric]
```

The hub renders base → its own CRs → fragments; base and hub entries win, fragments only add. A
spoke may only add `tagOwners`, `autoApprovers.routes` and `grants`, and only within the hub's
limits: no tag owner or tag owners from the hub's `policy.tagOwners`, route approvers from its own tags or
`policy.routeApprovers`, grant sources from its own tags or `policy.ingressSourceAllowlist`, grant
destinations that are its own tags or canonical CIDRs, `tcp:<port>` only, and no route or
destination inside `spec.reservedNetworks`. A fragment that carries any other block (`acls`,
`groups`, `ssh`, …) or breaks one of these limits is rejected with
`PolicyRendered=False/FragmentInvalid` naming the ConfigMap and the offending path, and nothing is
written. A **listed fragment that is missing** fails the render closed
(`PolicyRendered=False/FragmentMissing`): the live policy keeps the spoke's grants rather than
silently dropping them, so delete the fragment from `fragmentConfigMaps` before you delete its
ConfigMap. A **pulled** fragment fails open the other way: an unreachable spoke, a forbidden read or
an invalid fetch keeps the last approved copy merged and reports `SpokesReady=False` with the
spoke's condition (`SpokeReachable`, `SpokeFragmentValid`, `SpokeFragmentApproved`); the render
itself still succeeds.

Until the hub applies the merged policy, the spoke's own CRs report `TagKnown=False/Unknown` — that
gap is the review window for the foreign grants. Names, DNS zones, cross-cluster grants and the
repository layout for a spoke are in [Connect a second cluster](second-cluster.md).
