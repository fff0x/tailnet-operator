---
title: "Audit log, cleanup, metrics and API"
weight: 40
description: "The audit log format and hash chain, observed changes and the retention cleanup, the console metrics, the console API of the operator, and sessions."
---

Facts for whoever runs or audits the console.

## Audit log

Every change is first written to `/var/lib/tsunaro-console/audit.jsonl`, one JSON line per entry:

```json
{"v":1,"seq":12,"time":"2026-11-27T13:00:00Z","action":"grant.create","actor":{"iss":"https://id.example.com","sub":"3f2a","name":"Alice Example"},"grant":"console-k3x9q0b2mz","tailnet":"corp","details":{"expiresAt":"2026-11-27T21:00:00Z","ports":[443],"sources":["https://id.example.com/3f2a@"],"tag":"tag:wiki"},"prev":"9c1e…"}
```

1. `prev` is the SHA-256 of the previous line as written; the first entry has an empty `prev`.
2. After every entry the console writes the head (number and hash) to the ConfigMap
   `<name>-console-audit` and logs it as `audit head` with `seq` and `hash`. Neither names a
   person.
3. The change runs only after the entry is synced to disk and the ConfigMap is written. When
   either fails, the console answers "Change refused" (503) and changes nothing.
4. When the API server then rejects the write, an entry `grant.failed` with the HTTP status
   follows, and the page says "Change failed" (502).
5. The console checks the whole chain at start and every 10 minutes. An opening audit page or a
   change checks the entries appended since the last check. A break is a line
   that is not readable, a `prev` that does not match the line before, a wrong number, a missing
   or changed ConfigMap, or a log that ends before or after the ConfigMap's head.
6. Every newly found break gets its own entry `chain.broken`, and the log continues after it. The
   page lists every break ever found; the pod log says `audit chain broken` with the entry number.
7. The log is never rotated.

Actions are `grant.create`, `grant.extend`, `grant.revoke`, `grant.failed`, `request.create`,
`request.approve`, `request.reject`, `request.withdraw`, `request.close`, `spoke.approve`,
`spoke.access.approve`, `spoke.access.withdraw`, `gateway.restart` and `chain.broken`; the next section adds `grant.observed`, `grant.expired`,
`spoke.observed`, `grant.delete`, `request.expire` and
`request.delete`. The
last approval of a request is recorded as `grant.create` or `grant.extend`, with the request, the
requester and every approver in `details`; its actor is the last approver. Entries of a request
carry its name in `details.request`; a following `grant.failed` names the failed action and what
it was about: the grant, the spoke, or the gateway and its cluster. The console also checks the
chain every 10 minutes in the background for the metric below.
**Audit log** shows the newest 200 entries, newest first, with a link to older ones. An entry
without a person shows `unknown` (an observed change), `operator` (a confirmed expiry) or
`console`.

The field above the table searches every entry, also those on older pages. An entry matches when
its action, name, time, person, tailnet and details together contain every word; upper and lower
case are equal. The link to older entries keeps the search.

The page narrows to one grant, one spoke fragment or one gateway, and the link to older entries
keeps the filter:

| Address | Shows |
| --- | --- |
| `/audit?grant=<name>` | the entries of that TailnetGrant |
| `/audit?spoke=<tailnet>/<spoke>` | the releases and observations of that spoke's fragment, and the approvals and withdrawals of its access |
| `/audit?gateway=<tailnet>/<gateway>` | the restarts of a gateway of the hub's cluster |
| `/audit?gateway=<tailnet>/<gateway>@<spoke>` | the restarts of a gateway of that spoke |

In the whole log, a click on a row opens the log narrowed to the grant, spoke fragment or gateway
of that row. The name under the action is a link to the same page, for the keyboard and without
JavaScript. A row that names none of the three leads nowhere, and so do the rows of a narrowed
log. The page of a spoke or of a gateway lists the same history. The chain is checked over the
whole log whatever the filter.

The chain shows changes made on the volume alone. Whoever can write both the volume and the
ConfigMap, such as a cluster admin, can rewrite the log unnoticed by the console; the head in the
pod log, if your log store keeps it, is the third copy to compare.

## Observed changes and cleanup

At start and then every minute the console compares every TailnetGrant, from Git and `kubectl`
too, with the state its log gives:

1. The state is tailnet, recipients, target, ports, `expiresAt`, description and the label
   `app.kubernetes.io/managed-by: tailnet-console`. A grant the log does not know, a different
   state or a missing grant becomes one entry `grant.observed` without a person, with
   `details.change` `created`, `changed` or `deleted` and the state. The first run records every
   grant once as the starting state.
2. A console change whose write failed (`grant.failed`) leaves the state as before. A grant that
   was written although its answer was lost therefore shows up as `grant.observed`.
3. When the operator reports a grant `Ready=False/Expired` for its current generation, the console
   records `grant.expired` once per `expiresAt`.
4. A change undone within the minute leaves no entry, and the log does not name who made an
   observed change; the API server's audit log does.
5. When the console cannot read its log or the grants, the run records nothing and the next one
   catches up.
6. The same run compares every spoke's hashes with the log and records a state it does not know as
   `spoke.observed` with `details.change` `seen`, `fetched`, `approved` or `removed`. A fragment
   released with `kubectl` therefore appears as `approved` without a person, see
   [Release spoke fragments and restart gateways](spokes-gateways.md#history).

With `retentionDays` N above 0 the console cleans up at start and then every hour:

1. It deletes a console grant once the operator reports it `Expired` and its `expiresAt` lies N
   days back. It never deletes other grants, nor a grant whose expiry the operator has not
   confirmed.
2. A pending request N days old gets the phase `Expired`; approvals so far do not extend it. A
   request whose grant is written already does not expire.
3. It deletes a request whose `decidedAt` lies N days back.
4. Each step is in the log first (`grant.delete`, `request.expire`, `request.delete`, with the last
   state and `details.retentionDays`). A deletion carries the `resourceVersion` it read: an object
   changed meanwhile stays, `grant.failed` follows, and the cleanup waits for the next hour.

## Metrics

With access management the console serves `GET /metrics` on port 8081:

| Metric | Labels | Meaning |
| --- | --- | --- |
| `tailnet_console_access_requests_pending` | `tailnet` | Requests waiting for a decision; no series for a tailnet without one |
| `tailnet_console_access_requests_refused_total` | `limit` | Requests of users that the console refused at a limit of `requestLimits`: `open` or `rate` per person, `open_total` or `rate_total` over everybody; starts at 0 with every console start |
| `tailnet_console_audit_chain_breaks` | — | Breaks the last check found; a recorded break stays |

No label names a person. The bundled alerts `TailnetConsoleAccessRequestPending` and
`TailnetConsoleAuditChainBroken` use them, see [Alerts](../reference/alerts.md).

## Console API

The console has no Headscale key. It asks the operator, which reads Headscale with the Tailnet's
working key:

| Path | Answer |
| --- | --- |
| `GET /v1/tailnets/<name>/users` | `id`, `name`, `displayName`, `email`, `providerId` of every Headscale user |
| `GET /v1/tailnets/<name>/nodes` | `name`, `online`, `lastSeen`, `tags` of tagged nodes only; personal devices are left out |
| `GET /v1/tailnets/<name>/policy` | The live policy as Headscale returns it |
| `GET /v1/tailnets/<name>/gateways` | Every `TailnetGateway` of this cluster and of the spokes that allow it: cluster, name, hostname, `Ready`, `WorkloadCurrent` with its message, the Pod's UID and whether it may be restarted |
| `GET /v1/tailnets/<name>/spokes/<spoke>/fragment` | The spoke's fetched, approved and waiting hash and what the waiting fragment adds and removes |
| `POST /v1/tailnets/<name>/spokes/<spoke>/approve` | `{"hash":…}` writes the approve annotation while that hash is the pending one, else 409 |
| `POST /v1/tailnets/<name>/gateways/<gateway>/restart` | `{"cluster":…,"podUID":…}` deletes `<gateway>-0` with that UID as a precondition while the gateway reports `PodTemplateStale`, else 409 |
| `POST /v1/tailnets/<name>/spokes/<spoke>/key` | `{"key":…,"step":"first"\|"final"}` approves that public key while it is the key the spoke asked with and still publishes, else 409; `first` only records it |
| `DELETE /v1/tailnets/<name>/spokes/<spoke>/key` | withdraws the approval of the spoke's key; 409 when there is none |

The `POST` and `DELETE` paths exist only with `CONSOLE_API_ACTIONS=true`, which the chart sets with
`console.accessManagement.enabled`; without it they answer 404 like any unknown path, and no
gateway is reported restartable. See
[Release spoke fragments and restart gateways](spokes-gateways.md).

The API speaks TLS 1.3 and nothing else. The operator issues the certificate itself, for the name
of its Service (`<name>-console-api.<namespace>.svc`) and for 365 days, with a CA that signs this
one certificate; it keeps the pair in the Secret `<name>-console-api-tls` and the CA in the
ConfigMap `<name>-console-api-ca`, both owned by the Service. Thirty days before the end it issues
the next pair, adds its CA to the ConfigMap and changes over an hour later, so neither pod
restarts. The chart gives the operator `CONSOLE_API_SERVICE` (the Service, and so the name of the
certificate) and the console `CONSOLE_OPERATOR_CA_FILE`
(`/var/run/secrets/tsunaro.io/console-api-ca/ca.crt`, the ConfigMap mounted read-only and
`optional`). The console trusts that file alone, reads it again at every call and follows no
redirect. In the minutes after an install or an upgrade the file is still missing or old: the
console's pages then say the operator cannot provide the Tailnet until the kubelet has brought the
CA in.

Every request carries a ServiceAccount token with the audience `tailnet-operator`, which the kubelet
projects into the console pod and rotates (lifetime 10 minutes). The operator checks it with a
`TokenReview` and accepts only the console's ServiceAccount
(`CONSOLE_API_SUBJECT=system:serviceaccount:<namespace>:<name>-console`). A token for the API
server's own audience is rejected. Answers: 401 without a valid token, 403 for another
ServiceAccount, 429 above 20 token checks per second (40 at once), 404 for an unknown Tailnet or
path, 405 for a write, 503 without a working key, 502
when Headscale fails. On a spoke with `spec.hub` the operator asks the hub instead: the user list
answers 502, the node list names the spoke's own nodes only, and the policy carries names and the
spoke's own grants. Error answers have no body, and logs name only the reason.

The console keeps each Tailnet's answers, and its errors, for 15 seconds in memory and asks the API
once per Tailnet at a time, so a change appears on the page up to 15 seconds late. With
`networkPolicy.enabled` only the console reaches the API (see [Network policy](setup.md#network-policy)).

## Sessions

The console keeps no tokens. After the sign-in it sets the cookie `__Host-tsunaro-session`
(`Secure`, `HttpOnly`, `SameSite=Lax`). The cookie holds issuer, subject, display name and role,
encrypted and authenticated with AES-256-GCM. An admin session expires after 15 minutes, a user
session after one hour; neither is a setting. The key is generated at every start, so a restart or
a rollout signs everybody out. **Sign out** deletes the cookie and bars it in the console until it
would expire anyway, so a copy of it opens nothing; the person's other sessions and the session at
the identity provider stay. Logs record the outcome of a sign-in and the role, never a
subject, a name or a mail address.
