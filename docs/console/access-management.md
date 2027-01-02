---
title: "Manage grants and requests"
weight: 30
description: "Admins create, extend and revoke TailnetGrants; people request access that admins approve or reject, with four-eyes approval as an option."
---

These pages exist only with `console.accessManagement.enabled`, see [Set up the console](setup.md#access-management). Every change goes to the [audit log](reference.md#audit-log) first.

The audit log holds only what the console wrote. To make the console (and the ServiceAccounts you
list) the only writers of grants and approvals, so that nothing bypasses the log and four-eyes
approval, set the chart value `admissionPolicy.enabled`, see
[Restrict who writes grants](../how-to/grants.md#restrict-who-writes-grants).

## Grants

**Grants** lists every TailnetGrant in the cluster with target, ports, recipients, expiry and
`Ready`. Recipients show with the Headscale user's name; only admins see this page. The console
changes only the grants it created, which carry the label
`app.kubernetes.io/managed-by: tailnet-console`; for all others the page says "Git or kubectl".

Grants in effect come first: the next to expire at the top, grants without an expiry last. The
ended grants follow, the latest end first. See [Long lists](#long-lists) for the search and the
number of grants shown.

**New grant** has two steps and works without JavaScript:

1. Choose a target. A table for every Tailnet that writes its policy (mode `DryRun` or `Apply`
   with a base ConfigMap) lists its TailnetIngresses with a `status.tag`, its spoke tags as the
   [map](use.md#map) assigns them, and its TailnetSites. Each row shows the address (the hosts of
   an ingress, else the tag or every prefix of a site) and the known TCP ports. A row folds more
   than 8 prefixes; the filter reads the folded ones too.
2. Fill in the grant:
   - **Ports.** The known ports of the target stand in a list to tick: an ingress's `exposes` with
     their names, the TCP ports of the live rules for a spoke tag. Each port stands once, in
     ascending order. With 1 to 16 known ports all are ticked; with more than 16 none is. **Other
     ports** takes ports that the target does not list. A target without known ports has one
     port field. The grant stores the ports as a fixed list; a later change of the target does
     not change the grant.
   - **Addresses.** For a site, give addresses or masked prefixes inside the site's prefixes; an
     address becomes a `/32` or `/128`. The form says that a connection to a site host that is
     open at the expiry or the revocation stays open
     ([Grants § Expiry](../how-to/grants.md#expiry)). The form says so for every site: the
     console does not know which gateway serves a target, or whether that gateway runs with
     `flowEnforcement` and ends such a connection.
   - **Recipients** stand in three blocks. **Everyone** holds one predefined recipient,
     "Everyone signed in to the tailnet" (`autogroup:member`), see
     [Grants for everyone](#grants-for-everyone). **Groups** holds the groups of the live policy.
     **People** holds the Headscale users with a provider identifier, stored as `<providerId>@`.
     A user who never signed in to the tailnet with the identity provider cannot be chosen.
     The field **Filter people** shows the persons whose name or e-mail address contains every
     word typed, whatever the case and the accents. A ticked person always stays in view. The
     filter needs JavaScript; without it the block lists every person. The form is built for
     about 5,000 people in a tailnet.
   - **Duration.** 30 minutes, 1 hour, 4 hours, 8 hours, 24 hours, 7 days, 30 days, 1 year (365
     days) or permanent, counted from now.

The server checks every field again against the same lists. The grant is named `console-` plus ten
random characters. A grant without an expiry shows "never" under **Expires**; the audit log
writes `permanent` for it. **Extend** sets a new `expiresAt` from now with the same durations; on an
expired grant the button says **Renew**. **Revoke** sets `expiresAt` to now: the operator removes
the rule at its next reconcile, and the object stays until the
[cleanup](reference.md#observed-changes-and-cleanup) deletes it. A grant that expired already cannot be
revoked ("Already expired", 409). A revocation also sets the annotation
`tsunaro.io/revoked-at` to its time. **A revoked grant is not extended**, by nobody and on no
way: its page shows "Revoked" in place of the buttons, and the console answers "Grant revoked"
(409). An expired grant can run again; a revoked grant needs a new grant. An extension is written
against the grant as the console read it. When somebody revokes the grant in between, the
extension fails with "Changed meanwhile" (409). To change ports or recipients, revoke the grant and
create a new one. The operator's checks still apply: a grant whose target goes away
reports `TargetUnknown`, see [Grant temporary access](../how-to/grants.md).

With `fourEyes`, **Create grant** and **Extend** make a request instead (the button says
**Request grant**), which another admin approves on **Requests**; **Revoke** still acts at once. A
notice on the page says so.

### Grants for everyone

The recipient "Everyone signed in to the tailnet" is offered only for a Tailnet whose
`policy.grantSourceAllowlist` contains `autogroup:member`
([Grants § Sources](../how-to/grants.md#sources)). Without it the block **Everyone** names that
field, and the server refuses the recipient. Only **New grant** offers it; a request never does.

- The recipient stands alone: the server refuses a grant that names it together with a group or a
  person.
- The form first leads to a confirmation page with the target, the ports, the duration and a
  warning. Until the admin confirms, the console writes no grant, no request and no audit entry.
- With `fourEyes`, the confirmed grant becomes a request that another admin approves. The
  approval shows no second confirmation page. It fails with "Request no longer valid" (409) when
  the Tailnet no longer permits the recipient.
- The lists show the recipient as "Everyone signed in" with `autogroup:member` below it.

A user revokes a console grant that names them alone on **Requests**; it acts at once, also with
`fourEyes`, and the audit log names the user. Another console grant answers "Not your grant"
(403), a grant from Git or `kubectl` "Not a console grant" (403).

## Requests

**My requests** shows a user their own requests and the console grants that name them alone.
**Requests** shows an admin every request. Pending requests come first. For admins, **Needs my decision (N)** lists the
requests they can approve, including requests they can close after the grant was written. **All
requests** lists these first, followed by requests the admin already approved and can still reject,
other pending requests, then history. An admin's own requests never count toward **Needs my decision**.
Within each of these groups the newest request comes first.

A request carries the same lifetimes as a grant, with one difference: somebody who asks as a user
chooses at most one year. "Permanent" belongs to admins, who may write such a grant without asking;
an admin who asks for themselves still sees it. A user who needs access for longer asks for a year
and an admin sets the grant to **Permanent** afterwards, on **Grants**. A user's permanent request
from an older console, or one written with `kubectl`, can only be rejected or withdrawn.

### Long lists

**Grants**, **Requests** and a user's grants on **Requests** show 25 entries each. Below the
list, "25 of N shown" gives the total, and **Show 25 more** loads the page with 25 more entries.

The field above the list searches all entries, also those the page does not show. An entry
matches when it contains every word; upper and lower case are equal. The search reads what the
entry shows: target, ports, tailnet, description, recipients, grant name, and for a request also
its ID, state, duration and requester. It takes 100 characters. On a user's **Requests** page
one search covers the requests and the grants. The number in **Needs my decision (N)** does not
follow the search.

**Approve**, **Reject**, **Withdraw**, **Extend** and **Revoke** lead back to the same search and
the same number of entries. The search and **Show 25 more** need no JavaScript.

Review the target, ports, duration and recipients on the request itself before choosing **Approve** or **Reject**. For a pending extension, admins
see the current grant's scope when it is available. **Simple** keeps the request ID and history
under **Request details**. **Advanced** opens those details for every request; it does not change
who may see the approvers or take an action.

1. **New request** has the two steps of **New grant**. The only recipient is the person who asks,
   as `<providerId>@`. The tables hold only Tailnets whose Headscale knows that person by the
   provider identifier (see [My access](use.md#my-access)); whoever never signed in to the
   tailnet with the identity provider is offered nothing. Select a target by its name, or switch
   modes above the target list. Neither step needs JavaScript. With JavaScript, **Find a target**
   filters by name, address or tailnet within the selected mode.
   - The **simple request** opens by default. It lists ingresses and spoke tags with known ports.
     Select 1 to 16 ports. If the target lists only one port, it is selected for you. Otherwise,
     none are selected. You cannot add an unlisted port here.
   - The **advanced request** (`/requests/new?mode=advanced`) lists sites and targets without
     known ports. Enter the TCP ports you need. For a site, the address field starts empty:
     enter only the addresses or prefixes you need within the allowed prefixes shown below it.
     Read the note about connections that stay open after expiry or revocation.

   Choose a duration. The optional **Description** lets you tell the admins why you need access.
   **Request grant** submits the request for approval; it does not grant access. The duration
   starts at the last approval. After submission, the list highlights your new request.
   The server checks both modes in the same way.
2. **Ask to extend** and **Revoke** are offered for console grants whose `sources` are exactly the
   person's own reference. Admins extend on **Grants**. A revoked grant offers neither.
3. A request needs approvals by admins other than the requester:

   | Requested by | `fourEyes: false` | `fourEyes: true` |
   | --- | --- | --- |
   | user | 1 admin | 2 different admins |
   | admin (from **New request**, or from **Grants** with `fourEyes`) | 1 other admin | 1 other admin |

   The setting counts when an admin decides, not when the request was made. Nobody decides their
   own request, and nobody approves twice. With only one admin, nothing that needs another admin
   can be approved.
4. **Reject**: any admin except the requester; one rejection ends the request. **Withdraw**: the
   requester, while the request is pending.
5. The last approval checks the request again: the target, ports and recipients must still be
   offered, and an extended grant must still exist, be a console grant, not be revoked and, for a
   user, name only that user. Otherwise the console answers "Request no longer valid" (409) and changes nothing;
   reject the request then.
6. The duration counts from the last approval. A new grant is named `console-` plus the ten
   characters of the request's name `request-<ten>`, and carries the annotation
   `tsunaro.io/access-request: <request>`. An extended grant gets
   `tsunaro.io/extended-by: <request>`.
7. When the last approval wrote the grant but not the request's status, the request stays pending
   with a notice that the grant was written. It counts as decided: **Reject** and **Withdraw** answer
   "Request not changed" (409), and **Approve** by any admin other than the requester only closes
   it (`request.close`), without a new check and without changing the grant. To take the access
   back, revoke the grant. When a later extension has replaced `tsunaro.io/extended-by`, the older
   request is an ordinary pending request again.

**Limits.** The console limits what one person asks for as a user, and what everybody asks for
together. The chart sets the four limits in `console.accessManagement.requestLimits`; 0 switches
a limit off.

| Value | Default | The console refuses a request when |
| --- | --- | --- |
| `open` | 15 | this many requests of the person wait for a decision |
| `per15Minutes` | 3 | the person made this many requests in the last 15 minutes |
| `openTotal` | 150 | this many requests of all persons wait for a decision |
| `per15MinutesTotal` | 30 | all persons together made this many requests in the last 15 minutes |

A request to extend counts like a request for a new grant. A withdrawn, rejected or approved
request no longer waits, but it counts for its 15 minutes. The console answers "Too many open
requests" or "Too many requests" (429) and writes neither a request nor an audit entry. The
requests of an admin are not limited and count for no limit: with `fourEyes` every grant and
extension of an admin is a request. A person's own limits are read first, so the message names
the person's own requests where both hold. While a limit over everybody holds, no user may ask:
an admin decides some of the waiting requests, or the window of 15 minutes passes.

The request's status names nobody: `phase` (`Pending`, `Approved`, `Rejected`, `Withdrawn`,
`Expired`; empty means pending), `decidedAt` and `grantName`. Who approved, rejected or withdrew is only in the
[audit log](reference.md#audit-log): the console counts a request's approvals from its `request.approve`
entries, one per person. When the console cannot read the log, it shows and decides no request
("Requests unavailable", 503). Admins see the approvers and the deciding person by name; the
requester sees how many approved and when the request was decided. Its `spec` never changes.
With `retentionDays`, a request nobody decided expires and decided requests are deleted, see
[Observed changes and cleanup](reference.md#observed-changes-and-cleanup); `kubectl get tnar` lists them.
