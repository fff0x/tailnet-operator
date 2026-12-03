---
title: "Read the overview and My access"
weight: 20
description: "What the overview map shows, how the pages update themselves, and how My access finds the rules of the live policy that name the signed-in person."
---

Both roles see the overview and **My access**.

## Needs attention

Above the panels the overview repeats what somebody has to act on: every gateway whose Pod no
longer matches its spec, with the message naming the routes it does not advertise yet, and every
spoke whose fetched fragment waits for a release, with how many entries it would add and remove.
The block stays away when there is nothing. Both roles see it; an admin with access management
also gets the links that lead to the change, see
[Release spoke fragments and restart gateways](spokes-gateways.md).

## Tables

Below the map the overview lists Tailnets, spokes, gateways, TailnetIngresses and TailnetSites.
The **Spokes** table counts what a waiting fragment would change (`+2 / −1`) instead of saying
yes or no. The **Gateways** table has one row per `TailnetGateway` of this cluster and of every
spoke that lets the hub look (see the page above); it shows `Ready` and `WorkloadCurrent`. The
message of a stale gateway stands in the block above, next to the link that restarts it. The
**Ingresses** table marks an ingress "Broad source" when its sources name everyone or a whole
class of nodes (`BroadSource=True`).

## Map

The overview draws one SVG map per Tailnet, rendered by the server. The hub is on the left, one
box per `spec.policy.spokes[]` entry on the right, sorted by name, with a line from the hub to each
spoke.

1. The hub box shows the Tailnet's server, Headscale version, policy mode and `PolicyApplied`, then
   its TailnetIngresses and TailnetSites.
2. A spoke box shows `SpokeReachable`, `SpokeFragmentValid`, `SpokeFragmentApproved`, whether a
   change is pending, and the spoke's tags. A spoke the hub cannot reach is drawn dashed.
3. A spoke tag is the tag of a tagged node or a `tag:` destination of a live rule. It belongs to
   the first spoke, by name, whose `tagPatterns` match it (default `tag:*-<spoke>-*`); a tag no
   spoke matches is not drawn. The tags of the hub's own ingresses never count. The details of a
   tag list the ports of all live rules with that tag as destination.
4. A square shows `Ready` (green true, red false, grey unknown). An ingress also has a circle for
   its node: filled when a node with its tag is online, a red ring when nodes exist but none is
   online, a grey ring when the console API knows no node with the tag. A spoke tag has only the
   square, which shows that node state (green online, red offline, grey unknown).
5. A list shows at most 12 entries, sorted by name. Above that, a last field says `+N more` and,
   when some hidden entries are not ready, `, k not ready`. The tables below list everything.

Hover, focus or tap an entry for its details (ports, hosts, condition, node state). The map shows
no user references, node names, rule sources or owners. When the console API does not answer for a
Tailnet within 3 seconds, the map says so: node state is unknown and the spoke boxes show no tags.
While a Tailnet is in `DryRun`, the operator does not write the spoke fragments to the live policy:
a spoke tag whose rules are not live appears only through its nodes, without ports.

## Live updates

Every page with a table loads `/static/console.js`, the console's only script: the overview,
**Grants**, **Requests**, **My access** and **Audit log**. Under a table wider than its panel the
script puts a bar that stays at the bottom of the window while the table is in view, so a long
list scrolls sideways without a trip to its end:

- The bar shows as long as the table is wider than its panel. Drag its handle, or click beside
  the handle to move by most of a panel width. The touchpad, Shift and the wheel, and a swipe on
  the table work as before.
- The table fades out at each edge that hides more of it.

In the **Audit log** the script marks every row of the grant under the pointer, so the history of
one grant stands out: its requests, approvals, creation, extensions and end. It marks the rows of
the page shown, not those of older pages. A log narrowed to one grant, spoke fragment or gateway
marks only the row under the pointer.

On **New grant** the script filters the people of the recipient list
([Manage grants and requests](access-management.md#grants)).

On the overview, **Grants** and **Requests** the script fetches the page again every 10 seconds;
it pauses while the browser tab is hidden. The line under the heading shows the time of the last
check, or that the console is unreachable and the page shows the last state.

- The **overview** folds each section by its heading; all are open when the page loads. A check
  replaces the content of each section that changed, keeps the sideways position of its tables,
  and leaves the folding as it is. It waits, and says so, while an entry inside a changed section
  has the focus. A page from another console version is loaded whole.
- **Grants** and **Requests** never replace their rows, so no button moves under the pointer. When
  the list changed since the page loaded, a notice above it asks to reload. The time a grant has
  left does not count as a change. The number of undecided requests next to **Requests** in the
  navigation follows every check.

When the session has expired, the script stops and shows a notice with a sign-in link: on the
overview in place of the map and the tables, on **Grants** and **Requests** above the lists, which
stay. Without JavaScript every page works as before: it shows the state of its load, every
section stays foldable, and a wide table has its own scrollbar at its end. **New grant** and
**New request** work in full; **New grant** then lists every person without the filter.

The Content Security Policy allows scripts and fetches from the console's own origin only
(`script-src 'self'; connect-src 'self'`), and no inline script or style.

## My access

The page has one section per Tailnet. It evaluates the live policy that Headscale serves, not the
rendered one, so a `DryRun` Tailnet shows what is in force. Two links above the page switch the
view:

- **Simple**, the default, lists the destinations the personal rules give you: one row per
  destination, equal rows once, by name. **Access to** is the application (the namespace of an
  ingress), the site or the destination as written; **Address** the ingress's host names, one
  per line, or the site's prefix.
- **Advanced** (`/access?view=advanced`) has the two lists **Personal** and **For everyone**, one
  row per rule, with the entry of `src` that matched and the object behind the source.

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
| Console | — | `TailnetGrant <name>` | A TailnetGrant the console created (label `app.kubernetes.io/managed-by: tailnet-console`) |
| Operator CR | `application <namespace>` for an ingress or egress | `TailnetGrant <name>`, `TailnetIngress <namespace>/<name>` | Another TailnetGrant, a TailnetIngress or a TailnetEgress |
| Spoke: `<spoke>` | — | — | A spoke's fragment (or a committed fragment ConfigMap); the spoke's name stands in the label |
| Base policy | — | — | A rule the record does not list, every ACL included |
| unknown | — | — | No record: the live policy differs from the render (`DryRun`, file mode, a spoke, an older operator) |

A recorded TailnetGrant gives the row its expiry. SSH rules, `via` and app capabilities are not
shown.
