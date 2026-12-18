---
title: "Read the overview and My access"
weight: 20
description: "What the overview map shows, how the pages update themselves, how My access finds the rules of the live policy that name a person, and what an admin reads on Policy."
---

Both roles see the overview and **My access**. A console admin also reads the live **Policy** of
each Tailnet and the access of another person.

## Needs attention

**Needs attention** appears above the map when the hub reports any of the following:

- A gateway Pod no longer matches its spec. The message names the routes it does not advertise yet.
- A fetched spoke fragment waits for release. The entry counts what it would add and remove.
- A spoke key waits for approval to use the control server through this hub. The entry shows whether a second admin must approve.

Both roles see these entries. An admin with access management also gets the review and restart links. See
[Release spoke fragments and restart gateways](spokes-gateways.md).

## Tables

The seven inventories start closed. Select a heading to open it. Live updates refresh the
counts and contents without opening or closing a section.

Each heading counts known objects. **To check** counts objects with a displayed negative
condition or offline node state. **Unknown** counts objects with a missing or unknown signal and
no negative one. Each object counts at most once in these two groups. A reason that only names
the chosen way of working counts in neither group (the list is under **Tailnets** below).
**API data incomplete** means the counts cover only the data available. Zero known gateways or
tags does not mean none exist.

The inventories list Tailnets, reported spokes, gateways, TailnetIngresses, TailnetEgresses,
TailnetSites and known spoke tags.
The first column pairs each name with its status. For ingresses, it shows both the Kubernetes
`Ready` condition and the state of nodes with the ingress tag. An online node does not guarantee
that the application behind it responds.
The **Spokes** table counts what a waiting fragment would change (`+2 / −1`) instead of saying
yes or no. The **Gateways** table lists each `TailnetGateway` in this cluster and in spokes that let
the hub read their gateways. Each row shows `Ready` and `WorkloadCurrent`. The
message of a stale gateway stands in the block above, next to the link that restarts it. The
**Ingresses** table marks an ingress "Broad source" when its sources name everyone or a whole
class of nodes (`BroadSource=True`).

The **Tailnets** table pairs each name with every condition of its status, written `Type: Reason`,
in a fixed order: `ApiReachable`, `ApiKeyValid`, `HeadscaleCompatible`, `PolicyMode`, `SplitDNS`,
`UsersUnique`, `NodeExpiry`, `PolicyRendered`, `PolicyApplied`, `UnexpectedAdvertiser`,
`SpokesReady`. A condition the status does not carry is not shown; a condition this console does
not know comes last and stays grey. `True` is in order and `False` wants a look, except for
`UnexpectedAdvertiser`, where the finding is `True`. These reasons only name the chosen way of
working and count in neither group: `PolicyApplied=False` with `DryRun`, `PolicyModeFile` or
`Export`, `PolicyMode=False` with `File`, `UnexpectedAdvertiser=False` with `TagBinding`, and any
condition a hub passes on as `Unknown` with `ViaHub`. A Tailnet without any condition counts as
unknown. The message of a condition never reaches the page: it can quote a policy or a node. The
column **API key expires** shows `status.apiKeyExpiresAt`, or `—`.

The **Egresses** table lists each `TailnetEgress` of this cluster with its `Ready` condition, the
node state of its tag, and its targets as name, address and port. A target whose route is missing
shows the reason (`NotAdvertised`, `NotApproved`, `NoGrant`); a target that has its route but does
not answer shows `unreachable`; a target the status does not mention yet shows nothing. An egress
of a spoke cluster has no object here: the hub sees it as a spoke tag with its node state. A
`TailnetEgress` that is not ready is not repeated in **Needs attention** and is no entry of its
own on the map.

**Overview** covers every kind of the operator's API group except `TailnetGrant` and
`TailnetAccessRequest`. Those two name the people they are for and stand on **Grants** and
**Requests** instead.

## Map

The map stays visible below any attention items and has a direct link at `/#map`.
The count beside **Jump to inventory** includes the Tailnets, configured spokes,
ingresses, sites and known tags on the maps, including entries beyond the display limit.
The server draws one SVG map per Tailnet. When there are several, select a Tailnet name at the
start of the map section to jump to it. The hub is on the left. On the right, one box per
`spec.policy.spokes[]` entry connects to the hub. The boxes are sorted by spoke name.

1. The hub box shows the Tailnet's server, Headscale version, policy mode, `PolicyApplied` and a
   **Conditions** line that counts all its conditions as `all ok`, `N to check` or `N unknown`,
   then its TailnetIngresses and TailnetSites.
2. A spoke box shows `SpokeReachable`, `SpokeFragmentValid`, `SpokeFragmentApproved`, whether a
   change is pending, and the spoke's tags. A spoke the hub cannot reach is drawn dashed.
3. A spoke tag is the tag of a tagged node or a `tag:` destination of a live rule. It belongs to
   the first spoke, by name, whose `tagPatterns` match it (default `tag:*-<spoke>-*`); a tag no
   spoke matches is not drawn. The tags of the hub's own ingresses never count. The details of a
   tag list the ports of all live rules with that tag as destination.
4. A square shows `Ready` (green true, red false, grey unknown). An ingress also has a circle for its tagged nodes.
   A filled circle means at least one node is online. A red ring means nodes exist but none is
   online. A grey ring means the console API knows no node with the tag. A spoke tag has only the
   square, which shows that node state (green online, red offline, grey unknown).
5. A list shows at most 12 entries, sorted by name. Above that, a last field says `+N more` and,
   when some hidden entries are not ready, `, k not ready`. The tables below list the known entries without that limit.

Ingress labels show the resource name rather than the namespace first. For example, the spoke
label `billing` can stand for `tag:egress-prod-2-billing` in the `prod-2` box. Hover or focus an
entry for its full identity, ports, hosts, condition and node state where available.
Click, tap or press Enter on a map link to open its inventory and jump to the highlighted row.
These links also work without JavaScript. `+N more` links to the first omitted entry. For a spoke tag, the target is its full tag, not an inferred
Kubernetes object.

The map shows no user references, node names, rule sources or owners. If the console API does not
answer for a Tailnet within 3 seconds, the map shows a notice. Node state is then unknown and
the spoke boxes show no tags. In `DryRun`, the operator does not write spoke fragments to the
live policy. A spoke tag whose rules are not live appears only through its nodes, without ports.

## Live updates

The console uses one script, `/static/console.js`. Under a table wider than its panel it puts a bar that stays at the bottom of the window while the table is in view, so a long
list scrolls sideways without a trip to its end:

- The bar shows as long as the table is wider than its panel. Drag its handle, or click beside
  the handle to move by most of a panel width. The touchpad, Shift and the wheel, and a swipe on
  the table work as before.
- The table fades out at each edge that hides more of it.

In the **Audit log** the script makes the whole row a link: a click opens the history of its
grant, spoke fragment or gateway, with its requests, approvals, creation, extensions and end. A
click with Ctrl, Shift, Alt or the command key and a click that ends a text selection do
nothing. Without the script the name under the action is that link.

On **New request** and **New grant** the script filters the target list. On **New grant** it also
filters the people of the recipient list
([Manage grants and requests](access-management.md#grants)).

On the overview, **Grants** and **Requests** the script fetches the page again every 10 seconds;
it pauses while the browser tab is hidden. The line under the heading shows the time of the last
check, or that the console is unreachable and the page shows the last state.

- On the **overview**, the map stays open and the inventories start folded. A check
  replaces the content of each section that changed, keeps the sideways position of its tables,
  and leaves the folding as it is. It waits, and says so, while an entry inside a changed section
  has the focus. A page from another console version is loaded whole.
- **Grants** and **Requests** never replace the displayed records, so no button moves under the pointer. When
  the list changed since the page loaded, a notice above it asks to reload. The time a grant has
  left does not count as a change. The number of undecided requests next to **Requests** in the
  navigation follows every check.

When the session has expired, the script stops and shows a notice with a sign-in link: on the
overview in place of the map and the tables, on **Grants** and **Requests** above the lists, which
stay. Without JavaScript every page works as before: it shows the state of its load, every
inventory stays foldable, and a wide table has its own scrollbar at its end. **New grant** and
**New request** work in full; **New grant** then lists every person without the filter. The search
and **Show 25 more** on **Grants**, **Requests** and **Audit log** are plain links and forms
([Long lists](access-management.md#long-lists)).

The Content Security Policy allows scripts and fetches from the console's own origin only
(`script-src 'self'; connect-src 'self'`), and no inline script or style.

## My access

The page groups access by Tailnet. It evaluates the live policy that Headscale serves, not the
rendered one, so a `DryRun` Tailnet shows what is in force. Two links above the page switch the
view:

- **Simple**, the default, groups rules for the same policy destination within a Tailnet. An
  ingress shows its first hostname, namespace/name and any additional hostnames. A site shows
  its prefix and name. The ports are the union of the matching rules, including rules for all
  members that cover a personal destination. Open **Why do I have access?** to see each rule's
  ports, source, match and reported expiry. A time on one rule does not apply to the others.
  Masked user destinations are not combined. Tailnets with no personal results are omitted.
  An unreadable policy still shows a warning; missing data is not proof of no access.
- **Advanced** (`/access?view=advanced`) has the two lists **Personal** and **For everyone**, one
  row per rule, with the entry of `src` that matched and the object behind the source.

**Find accessible destinations** searches both personal and **For everyone** rules in either view.
Type a resource name, address, tag, port or Tailnet. Results update as you type; without
JavaScript, press Enter to search. Words are
case-insensitive and must match the same destination. In Simple, matches that come only from
rules for all members appear under **For everyone**. A destination that matches both groups
appears once under **Personal**, with both rules in its details. Switching views keeps the search; **Clear** restores
the unfiltered view.

A word that is an IP address (IPv4 or IPv6, without a prefix length) also matches a destination
whose network contains it: a host alias of the live policy (`hosts`), a destination written as an
address or a CIDR, and `*`, which covers every address. A host alias shows the value it stands
for, and that value is part of the text every other word is compared against. Tags, ingresses and
`autogroup:` destinations have no network. A rule that allows an address does not promise that
anything answers there. Use Advanced without a search to see empty Tailnets and sign-in diagnostics.

If nothing matches and requests are enabled, **Request access** opens the target picker with your
search. Switching request modes keeps the filter. Without JavaScript, the picker shows your search
and lists all targets in that mode. Choose a target explicitly; the search does not select one.

1. You are the Headscale user whose provider identifier is the one Headscale builds from the
   console's issuer and your `sub` claim: both joined by one `/`, empty path segments dropped, the
   URL encoded (`auth0|abc` becomes `auth0%7Cabc`). Headscale stores that identifier when you sign
   in to the tailnet with the same identity provider. Without such a user, both lists stay empty and
   the page says so.
2. A reference names you as Headscale resolves it: one trailing `@` is dropped, and the rest must
   equal your provider identifier, your e-mail address or your user name. A provider identifier
   match counts at once. A reference that matches more than one user by e-mail or name names
   nobody. Empty fields never match. A user name that contains `@` (an Entra sign-in name, for
   example) is therefore written with a second `@`: `Ada.Lovelace@example.com@`.
3. Your policy groups are the groups that list such a reference.
4. The page reads all `grants` and all `acls` with `action: accept`.
5. **Personal**: `src` names you or one of your groups. **For everyone**: `src` names
   `autogroup:member` or `*`, and the rule is not personal.
6. Tags, hosts, addresses, `autogroup:tagged` and `autogroup:danger-all` name devices, not people;
   such rules do not appear.

Each row shows the destinations and ports as the rule writes them, with the name of a known
ingress or site, the entry of `src` that matched (`you`, a group, `autogroup:member` or `*`), the
origin and, for a grant with `expiresAt`, the remaining time. An ACL gives one row per distinct set
of ports, with exactly the destinations that have these ports. Another person's reference never
appears: a destination that names a user shows as "a user's devices".

The source comes from the operator's record of what added each grant to the rendered policy (key
`origins`, see [Let the operator own the policy](../how-to/policy.md)). The console API passes it
on only while the live policy equals the render:

| Source | Simple view adds | Advanced view adds | When |
| --- | --- | --- | --- |
| Console | `TailnetGrant <name>` | `TailnetGrant <name>` | A TailnetGrant the console created (label `app.kubernetes.io/managed-by: tailnet-console`) |
| Operator CR | `TailnetGrant <name>` or `application <namespace>` for an ingress or egress | `TailnetGrant <name>`, `TailnetIngress <namespace>/<name>` | Another TailnetGrant, a TailnetIngress or a TailnetEgress |
| Spoke: `<spoke>` | — | — | A spoke's fragment (or a committed fragment ConfigMap); the spoke's name stands in the label |
| Base policy | — | — | A rule the record does not list, every ACL included |
| unknown | — | — | No record: the live policy differs from the render (`DryRun`, file mode, a spoke, an older operator) |

A recorded TailnetGrant gives the row its expiry. SSH rules, `via` and app capabilities are not
shown.

## Another person's access

A console admin reads the access of somebody else, with or without access management. **View
another person's access** on **My access** leads to `/access/people`, which lists every tailnet
user with an identity-provider sign-in, each provider identifier once, over all Tailnets, named
and sorted like the recipients of a new grant. A user who cannot be chosen there has never signed
in to a tailnet with the identity provider. A Tailnet the operator cannot provide is named above
the list.

Choosing a person opens `/access?person=<provider identifier>`. The page evaluates the same way
as **My access**, with the same views and the same search; it only changes the words. Where the
own page says "you" it says "this person", and a destination that names the person reads "this
person's devices". A third person stays "a user's devices". There is no link to a request: an
admin never asks for access in somebody else's name. No tailnet that knows the person means the
page says so instead of showing an empty result.

A user who asks for `?person=…` or opens `/access/people` gets HTTP 403, and the answer names
nobody. Reading another person's access writes no audit entry; the log of the console names
neither the person nor their identifier.

## Policy

**Policy** (`/policy`) is for console admins, with or without access management; everybody else
gets HTTP 403. The page has one section per Tailnet of this cluster, sorted by name, with the
policy mode and `PolicyApplied` as the overview shows them.

Each section shows the document the operator reports as the live policy — what Headscale serves,
not the render. Valid JSON is indented with two spaces and keeps the order of its keys; any other
document, HuJSON with comments above all, stands word for word. An empty document and a Tailnet
the operator cannot provide each get a notice instead of a document.

The console only reads: there is no download, no rendered view and no way to change the policy
from this page. Nothing of a document reaches the console's log.
