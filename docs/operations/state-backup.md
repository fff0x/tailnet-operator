---
title: "State, backup and loss"
weight: 20
description: "What the operator owns, what must be backed up, behaviour while the operator is down, and restore after a lost namespace."
---

Everything the operator owns is either declarative (re-derived from the CRs on the next reconcile) or
one of the objects below. Back up the **must back up** rows with the rest of the cluster. The other
rows are recreated; the table says what their loss costs.

| Object | Owner | Loss means | Backup |
| --- | --- | --- | --- |
| CRs (`Tailnet`, `TailnetEgress`, `TailnetIngress`, `TailnetSite`, `TailnetGrant`, `TailnetGateway`) | you (Git) | redeploy from Git. Annotations that the operator or the console write on a `Tailnet` are not in Git: `tsunaro.io/approve-spoke.<spoke>` (a fragment release) and `tsunaro.io/spoke-keys` (the approved keys of the spokes with `spec.hub`) | Git, plus the live `Tailnet` objects on a hub with spokes |
| Secret `headscale-bootstrap` (bootstrap API key) | you | the operator cannot replace an absent or expired working key. Ordinary rotation and agents are not affected: rotation uses the working key | **must back up** (or be able to mint a new key on Headscale) |
| Secret `<tailnet>-apikey` (working key) | operator | re-minted from the bootstrap key at the next reconcile | no |
| Secret `<cr>-authkey` (egress and ingress pre-auth key) | operator | re-minted at the next reconcile; running agents are not restarted and use the new key at their next registration | no |
| Secret `ingress-<cr>-state-<hash>` in the namespace of the `TailnetIngress` (node state) | operator creates it, the agent writes it | the ingress registers as a new node with a new tailnet IP; the operator deletes the old node | with the tenant namespace; optional |
| ConfigMaps `tailnet-dns-hosts`, `<base>-rendered`, `<tailnet>-policy-fragment` | operator (label `tsunaro.io/role`) | rewritten at the next reconcile; an ownerRef-less one carrying that label is re-adopted, a foreign one is refused with event `ConfigMapNotOwned` | no |
| ConfigMap `<spoke>-policy-fragment-approved` (hub, `policy.spokes[]`) | operator | with `approval: Auto` refetched and merged at once. With `Manual` the spoke's entries leave the policy until an admin approves the fragment again, unless the `Tailnet` still carries the matching `approve-spoke` annotation | **must back up** on a hub with `Manual` spokes |
| ConfigMap `<spoke>-policy-fragment-pending` (hub) | operator | refetched at the next reconcile | no |
| ConfigMap of `policy.spokes[].routesConfigMap` (on the spoke, written by the hub) | hub operator | rewritten by the hub at its next policy reconcile | no |
| Secret `<tailnet>-hubkey` (spoke with `spec.hub`) | operator | the operator makes a new key, and the hub's admins must approve it before the spoke gets a token | **must back up**, or plan the new approval |
| Secret `tailnet-broker-signing-key` (hub with `broker.enabled`) | operator | a new key; every issued token ends, and each spoke gets a new one with its next request | no |
| Broker and console API TLS Secrets and the ConfigMap `<name>-broker-ca` | operator | recreated; a route of your own that trusts the old CA needs the new one | no |
| Headscale policy (live document) | operator in `Apply`, you in `DryRun` | base policy lives in Git/ConfigMap; the render is deterministic | base ConfigMap source in Git |
| Secrets `<gateway>-state` (node state) and `<gateway>-auth` (spent pre-auth key), ConfigMaps `<gateway>-auth-receipt` and `<gateway>-fresh` | operator, written once | gateway node identity is gone: delete the CR (`deletionPolicy: Delete` removes the Headscale node) and create it again | **must back up** together. The receipts bind the UIDs of the Gateway and of both Secrets, so only a restore that keeps the UIDs (an etcd snapshot) keeps the identity; a restore of single objects creates new UIDs and blocks the gateway. See the [gateway reference](../reference/gateway.md#key-and-expiry-lifecycle) |
| TailnetGrants with label `app.kubernetes.io/managed-by: tailnet-console` | console admins | the access they grant is gone; Git does not have them. Restored without the audit volume, they show up there as `grant.observed` | with the other CRs (for example a Velero backup of `tailnetgrants.tsunaro.io`) |
| TailnetAccessRequests (`tnar`) | console | pending requests are gone and must be made again; decided ones are only a record, the audit log has them too, and with `retentionDays` the console deletes them anyway. Their approvals are in the audit log, not in the request | with the other CRs (`tailnetaccessrequests.tsunaro.io`), status included |
| PersistentVolumeClaim `<name>-console-audit` (`audit.jsonl`) | console, append-only | who changed which access is lost, and pending requests lose their approvals; the console starts a new log and reports the missing anchor as a break | **must back up**, together with the ConfigMap below |
| ConfigMap `<name>-console-audit` (head of the audit chain) | console | the console reports a break and continues; restored without the volume (or the reverse), the head no longer matches and the page lists that as a break | **must back up** with the volume, from the same moment |
| Headscale database | Headscale | out of scope here; every operator-managed node, key and the applied policy live in it | per your Headscale runbook |

Behaviour when the operator itself is down: agent pods keep forwarding, Services and NetworkPolicies
stay in place, the CoreDNS hosts file keeps resolving, and the live policy stays applied. What stops
is change: no key rotation (alert on `tailnet_*_expires_seconds` flat-lining), no new CRs, no status
updates. Restore the Deployment before the shortest key lifetime elapses (`authKeyLifetime`, default
168h) and nothing else needs attention.

Restore after a lost operator namespace: install the chart, recreate `headscale-bootstrap`, apply
the CRs. Egress agents register as new ephemeral Headscale nodes with the same names. Ingress agents
keep their nodes while their state Secrets in the tenant namespaces exist. The operator deletes an
offline node of the same name once the new one is online; `headscale nodes delete` is needed only
for a node it does not reach. A gateway without its `-state` Secret is a new node and needs the
full fresh bootstrap; see the [rollback table](../reference/gateway.md#rollback).
