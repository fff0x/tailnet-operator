---
title: "Console"
weight: 60
description: "The web console: OIDC sign-in, a map of the hub and its spokes, what the live policy lets a person reach, and, with access management, TailnetGrants and access requests behind an audit log."
---

*The team wants to see which ingresses exist, who may reach them and whether the policy applied,
without `kubectl` access to the hub.*

The console is a third program in the operator image (`/tailnet-console`). It signs people in with
OIDC, takes their role from the `groups` claim and has three pages for everybody plus one for admins.
**Overview** shows one map per Tailnet, what needs attention and seven tables: Tailnets, spokes,
gateways, TailnetIngresses, TailnetEgresses, TailnetSites and spoke tags; it updates itself every
10 seconds. **My access** shows what the live policy lets the signed-in person reach; an admin
also reads the access of another person there and the live policy of each Tailnet on **Policy**. The console reads the kinds through a watch cache and gets Headscale users,
tagged nodes, the live policy, the gateways and the spoke fragments from the operator. It writes
nothing unless `console.accessManagement.enabled` is set; then admins also create, extend and
revoke TailnetGrants, people request access that admins approve, release a waiting spoke fragment
and restart a stale gateway Pod, and every change goes to an audit log first (see
[Manage grants and requests](access-management.md) and
[Release spoke fragments and restart gateways](spokes-gateways.md)).
The chart renders the console only with `console.enabled: true`.

| Page | Task |
| --- | --- |
| [Set up the console](setup.md) | Register the OIDC client, enable the console and access management, publish it with a TailnetIngress, network policy |
| [Read the overview and My access](use.md) | The map, live updates, and how "My access" evaluates the live policy |
| [Manage grants and requests](access-management.md) | Create, extend and revoke TailnetGrants; request, approve, reject and withdraw access |
| [Release spoke fragments and restart gateways](spokes-gateways.md) | What needs attention, the fragment diff and its release, the gateway Pod restart, and the spoke's opt-in |
| [Audit log, cleanup, metrics and API](reference.md) | Audit log format and chain, observed changes and cleanup, metrics, the console API, sessions |
| [Troubleshoot the console](troubleshooting.md) | Symptom, cause and fix |

## Roles

| Role | Who | Sees |
| --- | --- | --- |
| admin | Member of `adminGroup` | Overview, My access, another person's access, Policy; with access management also Requests (all of them), Grants, Audit log, the spoke and gateway pages |
| user | Member of `userGroup`, or every signed-in person when `userGroup` is empty | Overview, My access; with access management also Requests (their own) |
| none | Everybody else | "No access" (HTTP 403), no session |

On the overview, user references in `allowFrom` (entries with `@`) appear only as a count, such as
`2 user(s)`, for both roles. A user who opens the policy page, another person's access, or a grant or audit page gets HTTP
403; without access management the grant, request and audit pages do not exist (404) and no role
sees a link to them.
