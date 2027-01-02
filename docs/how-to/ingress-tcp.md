---
title: "Ingress: publish a TCP service"
weight: 50
description: "Expose an in-cluster TCP service to tailnet peers as its own node with a tag and a DNS name."
---

*Team `shop` wants developers on the tailnet to reach the dev database directly, without VPN or
port-forward.*

```yaml
apiVersion: tsunaro.io/v1alpha1
kind: TailnetIngress
metadata:
  name: shop
  namespace: shop-dev                 # tenant namespace: the tenant owns the CR
spec:
  tailnetRef: { name: corp }
  allowFrom: [group:shop]             # who may connect (operator-owned policy)
  exposes:
    - { name: postgres, port: 5432, backend: { service: shop-db-rw, port: 5432 } }
```

```sh
kubectl -n shop-dev get tailnetingress shop -o wide
# NAME   TAG                HOSTNAME       HOSTS                                             READY   AGE
# shop   tag:ingress-shop   ingress-shop   [shop-shop-dev.prod-1.tailnet.example.internal]   Ready   2m
```

From a laptop in `group:shop`: `psql -h shop-shop-dev.prod-1.tailnet.example.internal -p 5432`
(or `ingress-shop` via MagicDNS).

When the policy stops permitting a peer, for example after a change of `allowFrom` or of the
group, the agent refuses its new connections and closes its open connections, with the connection
to the backend. The agent checks once per second ([Grants § Expiry](grants.md#expiry) has the
measurements). A peer that stays permitted keeps its connections.

An L4 expose forwards raw TCP: the backend sees no identity, so the grant alone decides who
connects. The admin can therefore keep a narrower allowlist for such ingresses in
`Tailnet.spec.policy.ingressSourceAllowlistL4`. It holds for the whole ingress as soon as one
expose is in mode `l4`, also next to HTTP exposes.

| Condition | Meaning | Fix |
| --- | --- | --- |
| `PolicyGranted=False/PolicyDenied` | an `allowFrom` entry is outside the admin allowlist: `Tailnet.spec.policy.ingressSourceAllowlistL4` when the Tailnet sets it, otherwise `ingressSourceAllowlist`; the message names the field | use an allowed principal (e.g. a `group:`), or ask the admin to widen the allowlist |
| `BroadSource=True/Broad` | `allowFrom` holds `*` or an `autogroup:` and the allowlist admits it: everyone in that class reaches the port. A mark, not a fault | name groups instead, or keep it on purpose |
| `BackendsReachable=False` | `shop-db-rw:5432` does not answer from the agent pod | Service/port wrong, backend down, NetworkPolicy in the tenant namespace blocks the agent |
| `TagKnown=False/Unknown` | tag not in `tagOwners` | add it to the policy (file mode) |
| `TagKnown=False/PolicyPending` | operator owns the policy, tag not applied yet | wait a reconcile; check `kubectl describe tailnet corp` → `PolicyApplied` |
| `Registered=False/WorkloadBlocked` | the agent pod is refused by a LimitRange/ResourceQuota/PodSecurity | raise `spec.resources` or `Tailnet.spec.proxy.resources` — see [Agent resources](install-operator.md#namespaces-with-a-limitrange) |

## Tailnet without a policy writer (spoke cluster)

Only one Tailnet per Headscale may run `policy.mode: Apply`. On every other cluster sharing that
control plane (a *spoke*) the operator still enrols the agent and renders DNS, but it cannot write
`tagOwners` or grants — `allowFrom` is informational there. The hub's admin declares them in the base
policy, so pin the tag instead of relying on the template:

```yaml
spec:
  tag: tag:ingress-prod-2-shop          # explicit: the hub policy references this literal
  hostname: prod-2-shop                 # explicit: unique across the whole tailnet
  allowFrom: [group:shop]               # documents the intent; the hub grant is authoritative
```

Hub base policy (`policy.jsonc`), reviewed like any other admin change
([Change the base policy](policy.md#change-the-base-policy-admin)):

```jsonc
"tagOwners": { "tag:ingress-prod-2-shop": [] },
"grants": [ { "src": ["group:shop"], "dst": ["tag:ingress-prod-2-shop"], "ip": ["tcp:5432"] } ]
```

Until the hub applies it the CR reports `TagKnown=False/Unknown` (no key is minted); afterwards it is `Ready`
like on the hub. Peers that still cannot connect are missing the grant, not the agent.

Instead of hand-copying each tag and grant, run the spoke operator in `policy.mode: Export`: it
renders exactly these entries into a fragment ConfigMap the hub merges — see
[Second cluster](policy.md#second-cluster-export-on-the-spoke-merge-on-the-hub) and the full
walk-through [Connect a second cluster](second-cluster.md).
