---
title: "Release spoke fragments and restart gateways"
weight: 35
description: "The overview names a gateway whose Pod is stale, a spoke fragment waiting for a release and a spoke waiting for access to the control server; an admin restarts the Pod, releases the fragment and approves the access from the console, with the history in the audit log."
---

*A route was added to a `TailnetGateway`, and the gateway keeps reporting it as not advertised; a
spoke exports a changed fragment, and nobody notices that the hub holds it back.*

The overview answers both without `kubectl`: a **Needs attention** block above the panels names
every gateway whose Pod no longer matches its spec, with the routes it does not advertise yet, and
every spoke fragment waiting for a release, with how many entries it adds and removes, and every
spoke that waits for access to the control server. Both roles
see this. With `console.accessManagement.enabled` an admin also carries the changes out, each
in the [audit log](reference.md#audit-log) before it
happens. Without access management the console shows the same state and offers nothing; the pages
do not exist (404).

The operator makes these changes, not the console: the console's own rights stay read-only, and it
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

## Approve a spoke's access to the control server

A spoke with `spec.hub` holds no Headscale API key. The hub carries out the spoke's Headscale
calls for the spoke's own tags, once an admin approved the key the spoke asks with
([Second cluster](../how-to/second-cluster.md#2b-a-spoke-without-a-headscale-api-key)). The hub
needs the chart value `broker.enabled` for this.

The overview lists a waiting spoke under **Needs attention** as **Spoke access**, with the
fingerprint of its key. The spoke's page shows the section **Access to the control server**:

| Line | Meaning |
| --- | --- |
| Published | the fingerprint of the key the spoke publishes now, as the hub last read it; "none" for a spoke that publishes no key or a text that is not a valid Ed25519 key |
| Approved | the fingerprint of the approved key; "not in use" when the spoke publishes another key |
| Waiting | the fingerprint the spoke asked with, and since when |

**Compare the fingerprint before you approve.** The spoke's `Tailnet` names it in the message of
its condition `ApiKeyValid`. Whoever can write the spoke's fragment ConfigMap can publish a key
of their own; the comparison is what tells the two apart.

**Approve this key** approves exactly the key the page showed. A spoke that publishes another key
meanwhile waits again, and the console answers "Changed meanwhile". The operator checks this
too: it approves a key only while the spoke publishes that key. With
`console.accessManagement.fourEyes` two different admins must approve. The first approval is
recorded and changes nothing; the second makes the approval take effect. The same admin cannot
give both ("Second admin needed"). The operator gives the second approval only when the record
holds the first one for the same key.

**Withdraw the approval** ends the access. The hub checks the approval on every call of the
spoke, so the spoke's token is refused from the next call on. The nodes the spoke registered and
the pre-auth keys it got stay; remove them at the control server when the spoke is no longer
trusted. A withdrawal also drops a first approval that waits for its second.

The hub keeps the record in the annotation `tsunaro.io/spoke-keys` of its `Tailnet`: for each
spoke the approved key, the key it asked with and when, and under `last` the time of the newest
token request the hub answered. A request must be newer than that, so a request caught on the way
gets no second token. An approval written into the annotation with `kubectl` takes effect and is
not in the audit log.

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
the whole audit log, a click on a row opens the same narrowed log.

## Audit entries

| Action | Written when | Details |
| --- | --- | --- |
| `spoke.approve` | an admin releases a fragment | `spoke`, `hash`, `from`, `added`, `removed`, `diff` (the entries; past 32 KiB the counts only) |
| `gateway.restart` | an admin restarts a gateway Pod | `gateway`, `cluster`, `podUID`, `reason` |
| `spoke.observed` | the observation finds a state the log does not know | `spoke`, `change`, `fetchedHash`, `approvedHash`, `pendingHash` |
| `spoke.access.approve` | an admin approves the key a spoke asks with | `spoke`, `key` (the fingerprint), `step` (`first`: recorded, a second admin must approve; `final`: in effect) |
| `spoke.access.withdraw` | an admin withdraws the approval | `spoke`, `key` (the fingerprint) |
| `grant.failed` | the operator refused the change | `action` (`spoke.approve`, `gateway.restart`, `spoke.access.approve` or `spoke.access.withdraw`), `status`, and the `spoke`, or the `gateway` and its `cluster`, of the attempt (from v0.29.1 on) |

## Rights

With `console.accessManagement.enabled` the **operator** gains two permissions for these
paths, and the console gains none:

| Permission | For |
| --- | --- |
| `patch` on `tailnets` | writing the approve annotation and the record of spoke keys; the code never patches `spec`. The chart also grants it with `broker.enabled`, for the record of a spoke's request |
| `delete` on `pods` in its namespace | deleting the gateway Pod; always with the UID the console saw |

The Pod permission cannot be narrowed to gateways: the chart does not know the gateway names when
it renders. On a spoke, whoever holds the hub's kubeconfig Secret can delete the named gateway
Pods as often as they like. Both are off by default and switched on per cluster.
