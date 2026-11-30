---
title: "Manage grants and requests"
weight: 30
description: "Admins create, extend and revoke TailnetGrants; people request access that admins approve or reject, with four-eyes approval as an option."
---

These pages exist only with `console.accessManagement.enabled`, see [Set up the console](setup.md#access-management). Every change goes to the [audit log](reference.md#audit-log) first.

## Grants

**Grants** lists every TailnetGrant in the cluster with target, ports, recipients, expiry and
`Ready`. Recipients show with the Headscale user's name; only admins see this page. The console
changes only the grants it created, which carry the label
`app.kubernetes.io/managed-by: tailnet-console`; for all others the page says "Git or kubectl".

**New grant** has two steps and works without JavaScript:

1. Choose a target. The list holds, for every Tailnet that writes its policy (mode `DryRun` or
   `Apply` with a base ConfigMap), its TailnetIngresses with a `status.tag`, its spoke tags as the
   [map](use.md#map) assigns them, and its TailnetSites.
2. Ports are prefilled with the target's current ports (an ingress's `exposes`, the TCP ports of
   the live rules for a spoke tag) and stored as a fixed list; a later change of the target does
   not change the grant. For a site, give addresses or masked prefixes inside the site's
   prefixes; an address becomes a `/32` or `/128`. Recipients are Headscale users with a provider
   identifier, stored as `<providerId>@`, and the groups of the live policy. A user who never
   signed in to the tailnet with the identity provider cannot be chosen. The duration is 1 hour,
   8 hours, 24 hours, 7 days, 30 days or permanent, counted from now.

The server checks every field again against the same lists. The grant is named `console-` plus ten
random characters. **Extend** sets a new `expiresAt` from now with the same durations; on an
expired grant the button says **Renew**. **Revoke** sets `expiresAt` to now: the operator removes
the rule at its next reconcile, and the object stays until the
[cleanup](reference.md#observed-changes-and-cleanup) deletes it. A grant that expired already cannot be
revoked ("Already expired", 409). To change ports or recipients, revoke the grant and create a new
one. The operator's checks still apply: a grant whose target goes away
reports `TargetUnknown`, see [Grant temporary access](../how-to/grants.md).

With `fourEyes`, **Create grant** and **Extend** make a request instead (the button says
**Request grant**), which another admin approves on **Requests**; **Revoke** still acts at once. A
notice on the page says so.

A user revokes a console grant that names them alone on **Requests**; it acts at once, also with
`fourEyes`, and the audit log names the user. Any other grant answers "Not your grant" (403).

## Requests

**Requests** shows a user their own requests and the console grants that name them alone, and an
admin every request. A request asks for a new grant or for a new expiry of a console grant.

1. **New request** has the steps of **New grant**, with one difference: the only recipient is the
   person who asks, as `<providerId>@`. The list holds only Tailnets whose Headscale knows that
   person by the provider identifier (see [My access](use.md#my-access)); whoever never signed in to the
   tailnet with the identity provider is offered nothing.
2. **Ask to extend** and **Revoke** are offered for console grants whose `sources` are exactly the
   person's own reference. Admins extend on **Grants**.
3. A request needs approvals by admins other than the requester:

   | Requested by | `fourEyes: false` | `fourEyes: true` |
   | --- | --- | --- |
   | user | 1 admin | 2 different admins |
   | admin (only with `fourEyes`, from **Grants**) | 1 other admin | 1 other admin |

   The setting counts when an admin decides, not when the request was made. Nobody decides their
   own request, and nobody approves twice. With only one admin, nothing that needs another admin
   can be approved.
4. **Reject**: any admin except the requester; one rejection ends the request. **Withdraw**: the
   requester, while the request is pending.
5. The last approval checks the request again: the target, ports and recipients must still be
   offered, and an extended grant must still exist, be a console grant and, for a user, name only
   that user. Otherwise the console answers "Request no longer valid" (409) and changes nothing;
   reject the request then.
6. The duration counts from the last approval. A new grant is named `console-` plus the ten
   characters of the request's name `request-<ten>`, and carries the annotation
   `tsunaro.io/access-request: <request>`. An extended grant gets
   `tsunaro.io/extended-by: <request>`.
7. When the last approval wrote the grant but not the request's status, the request stays pending
   with "grant written; approve to close". It counts as decided: **Reject** and **Withdraw** answer
   "Request not changed" (409), and **Approve** by any admin other than the requester only closes
   it (`request.close`), without a new check and without changing the grant. To take the access
   back, revoke the grant. When a later extension has replaced `tsunaro.io/extended-by`, the older
   request is an ordinary pending request again.

The request's status names nobody: `phase` (`Pending`, `Approved`, `Rejected`, `Withdrawn`,
`Expired`; empty means pending), `decidedAt` and `grantName`. Who approved, rejected or withdrew is only in the
[audit log](reference.md#audit-log): the console counts a request's approvals from its `request.approve`
entries, one per person. When the console cannot read the log, it shows and decides no request
("Requests unavailable", 503). Admins see the approvers and the deciding person by name; the
requester sees how many approved and when the request was decided. Its `spec` never changes.
With `retentionDays`, a request nobody decided expires and decided requests are deleted, see
[Observed changes and cleanup](reference.md#observed-changes-and-cleanup); `kubectl get tnar` lists them.
