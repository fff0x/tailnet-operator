---
title: "Release spoke fragments and restart gateways"
weight: 35
description: "The overview names a gateway whose Pod is stale and a spoke fragment waiting for a release; an admin restarts the Pod and releases the fragment from the console, with the diff and the history in the audit log."
---

*A route was added to a `TailnetGateway`, and the gateway keeps reporting it as not advertised; a
spoke exports a changed fragment, and nobody notices that the hub holds it back.*

The overview answers both without `kubectl`: a **Needs attention** block above the panels names
every gateway whose Pod no longer matches its spec, with the routes it does not advertise yet, and
every spoke fragment waiting for a release, with how many entries it adds and removes. Both roles
see this. With `console.accessManagement.enabled` an admin also carries the two changes out, each
behind a page that asks again and each in the [audit log](reference.md#audit-log) before it
happens. Without access management the console shows the same state and offers nothing; the pages
do not exist (404).

The operator makes both changes, not the console: the console's own rights stay read-only, and it
asks the operator's console API. The paths exist only while the operator runs with access
management (`CONSOLE_API_ACTIONS`, set by the chart).

## Restart a gateway

A fresh gateway's StatefulSet uses `OnDelete`: the operator writes the new template but never
restarts the Pod, so a change to the image, the DNS image or the advertised routes takes effect
only when the Pod is deleted. The gateway reports this as
`WorkloadCurrent=False/PodTemplateStale`, and its message names what is missing, for example
`routes not yet advertised: 10.44.0.0/16`.

Every gateway has a page, reached from the **Gateways** table, the attention block or the audit
log. It names the gateway, its conditions and the message, and lists the gateway's restarts from
the audit log. The console offers **Restart…** for exactly the stale state: only then the page
says what the restart interrupts and carries the button. The restart deletes `<gateway>-0` with
the UID the page showed as a precondition, so a second click, or a page left open while somebody
else restarted the Pod, deletes nothing and reports a conflict.

After a restart, as after a release, the console reads the Tailnet again for the next page instead
of showing what it read up to 15 seconds before. The gateway's conditions still change only when
the operator has seen the new Pod.

> While the Pod is away, the gateway carries no traffic: its subnet routes and its split DNS are
> gone for a few seconds. If the console is reached through this gateway, the page after the click
> may not load at once — the restart happens all the same. One measurement on a small cluster:
> the new Pod was ready after about 15 seconds.

`kubectl delete pod <gateway>-0 -n <operator namespace>` does the same thing; the console records
it only when it made the change itself.

### Gateways of a spoke

A hub sees a spoke's gateways only when the spoke allows it. The spoke's chart names the gateways
whose Pod the hub may restart, next to the fragment the hub already reads:

```yaml
# spoke Helm values
policy:
  fragmentReader:
    enabled: true
    configMaps: [corp-policy-fragment]
    restartGateways: [site]            # the TailnetGateways of this cluster, by name
```

With at least one name the fragment reader gains `get`, `list` and `watch` on `tailnetgateways`
(cluster-scoped, so it sees every gateway of that cluster) and `get` and `delete` on the Pod
`<name>-0` in its namespace, and nothing else. Without the value the hub's request is refused, and
the spoke contributes no gateway row at all — an older spoke chart behaves the same way. The hub
reads each spoke with a 2-second limit and reads the spokes at the same time, so a spoke that is
away does not hold up the page. A spoke whose `SpokeReachable` is `False` is not asked.

## Release a spoke fragment

With `approval: Manual` the hub keeps merging the fragment it last adopted and holds a changed
fetch as pending ([Second cluster](../how-to/second-cluster.md)). The spoke's page,
reached from the **Spokes** table or from the attention block, shows:

- the fetched, approved and waiting hash,
- what the waiting fragment adds and removes, per kind: tags, routes, router nodes (only where the
  hub sets `policy.routeBinding: Node`) and grants,
- the history of this spoke from the audit log.

**Removals are already in effect.** The hub merges only what the spoke still exports, so a rule the
spoke dropped is gone from the policy before anybody releases anything. The release decides about
the additions.

**Approve this fragment** writes the annotation
`tsunaro.io/approve-spoke.<spoke>: <pendingHash>` on the hub's Tailnet — the same annotation
`kubectl annotate` writes, so both ways end in the same place. The operator adopts the fragment
only while the annotation names the hash it fetched; a release of a hash that is no longer pending
stays without effect and the spoke reports `ApprovalStale`. The console refuses such a release with
"Changed meanwhile" before it asks the operator.

After a release the console returns to the overview. The hub adopts the fragment on its next
reconcile, so the spoke page would keep showing the waiting diff for a moment and look as if the
release did nothing; the overview's **Needs attention** block drops the spoke once the hub has it.

One admin is enough. A spoke is a cluster whose operator the hub already trusts with its policy;
four-eyes approval covers grants, not fragments.

## History

Once a minute the console compares every spoke's hashes with its log and records what it does not
know yet, as `spoke.observed` with `change`:

| change | Meaning |
| --- | --- |
| `seen` | the first observation of this spoke |
| `fetched` | the hub fetched another fragment |
| `approved` | the approved hash changed, by whatever means |
| `removed` | the spoke is no longer in `status.spokes` |

A release made with `kubectl` therefore appears in the log as `approved` without a `spoke.approve`
before it, and the audit page names "unknown" as its origin. The history starts when this console
version runs for the first time; releases made before that are not in it.

A gateway's page lists its restarts the same way. A gateway is one of a cluster: a gateway of the
hub and a gateway of a spoke that share a name have separate histories. A Pod deleted with
`kubectl` is not in the log.

Both pages link to the [audit log](reference.md#audit-log) narrowed to that spoke or gateway. In
the whole audit log, pointing at a row marks every entry of the same grant, spoke fragment or
gateway.

## Audit entries

| Action | Written when | Details |
| --- | --- | --- |
| `spoke.approve` | an admin releases a fragment | `spoke`, `hash`, `from`, `added`, `removed`, `diff` (the entries; past 32 KiB the counts only) |
| `gateway.restart` | an admin restarts a gateway Pod | `gateway`, `cluster`, `podUID`, `reason` |
| `spoke.observed` | the observation finds a state the log does not know | `spoke`, `change`, `fetchedHash`, `approvedHash`, `pendingHash` |
| `grant.failed` | the operator refused the change | `action` (`spoke.approve` or `gateway.restart`), `status`, and the `spoke`, or the `gateway` and its `cluster`, of the attempt (from v0.29.1 on) |

## Rights

With `console.accessManagement.enabled` the **operator** gains two permissions for these two
paths, and the console gains none:

| Permission | For |
| --- | --- |
| `patch` on `tailnets` | writing the approve annotation; the code never patches `spec` |
| `delete` on `pods` in its namespace | deleting the gateway Pod; always with the UID the console saw |

The Pod permission cannot be narrowed to gateways: the chart does not know the gateway names when
it renders. On a spoke, whoever holds the hub's kubeconfig Secret can delete the named gateway
Pods as often as they like. Both are off by default and switched on per cluster.
