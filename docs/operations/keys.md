---
title: "Keys and expiry"
weight: 10
description: "Bootstrap key, working key, hub token and per-CR pre-auth keys: where they live, how long, and how rotation works."
---

| Key | Where | Lifetime | Rotation |
| --- | --- | --- | --- |
| Bootstrap API key | Secret `headscale-bootstrap` (yours) | as created | manual — replace the Secret before it expires; the operator only reads it |
| Working API key | Secret `corp-apikey` (operator) | `apiKeyLifetime` (720h) | automatic at half-life, verified before the old one is expired |
| Hub token (spoke with `spec.hub`, instead of both API keys) | Secret `corp-apikey` (operator), annotation `tsunaro.io/hub` | `policy.spokes[].tokenLifetime` of the hub (1h; 5m to 24h) | automatic at half-life; valid only while the hub's admins approve the spoke's key |
| Spoke key (spoke with `spec.hub`) | Secret `corp-hubkey` (operator): an Ed25519 seed | none | manual — delete the Secret; the operator makes a new key, and the hub's admins must approve it |
| Broker signing key (hub with `broker.enabled`) | Secret `tailnet-broker-signing-key` (operator) | none | manual — delete the Secret; every issued token ends, and each spoke gets a new one with its next request |
| Pre-auth key per `TailnetEgress` and `TailnetIngress` | Secret `<cr>-authkey` (operator) | `authKeyLifetime` (168h) | automatic at half-life, immediately when the control server or the effective tag changes (the agent pod restarts and re-registers); a restarted egress agent re-registers with it, a restarted ingress agent keeps its node and needs it only when its state Secret is new |
| Pre-auth key per `TailnetGateway` | Secret `<gateway>-auth` (operator), immutable | 24h | none — minted once for the bootstrap; the node keeps its identity in `<gateway>-state` ([gateway reference](../reference/gateway.md#key-and-expiry-lifecycle)) |

```sh
kubectl get tailnet corp -o jsonpath='{.status.apiKeyExpiresAt}'      # working key
# 2026-10-28T12:00:00Z
```

Metrics: `tailnet_apikey_expires_seconds`, `tailnetegress_authkey_expires_seconds`,
`tailnetingress_authkey_expires_seconds` — alert when they stop rising after a rotation was due. An
expired **bootstrap** key prevents recovery when the working key is absent or expired.
Ordinary half-life rotation uses the still-valid working key, not the bootstrap key.

A spoke with `spec.hub` holds no Headscale API key. `status.apiKeyExpiresAt` and
`tailnet_apikey_expires_seconds` are then absent, so `TailnetAPIKeyExpiringSoon` stays silent;
the message of `ApiKeyValid` names the expiry of the hub's token. A token is useless at the
control server: only the hub accepts it, and only for the spoke's own tags
([Second cluster](../how-to/second-cluster.md#2b-a-spoke-without-a-headscale-api-key)).
