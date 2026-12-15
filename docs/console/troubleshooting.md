---
title: "Troubleshoot the console"
weight: 50
description: "Symptom, cause and fix for sign-in, My access, the map, live updates, grants, requests and the audit log."
---

| Symptom | Cause | Fix |
| --- | --- | --- |
| "Sign-in unavailable" (503) | The console cannot fetch the issuer's discovery document | Check `issuer`, DNS and egress from the console pod; the console stays ready and retries at the next sign-in |
| "Sign-in failed" (400) | The sign-in took longer than 10 minutes, or it started in another browser | Sign in again |
| "Sign-in failed" (401) | Token exchange or ID token check failed: wrong client secret, redirect URI, audience or clock | Compare the client at the IdP with `console.oidc`; check the console log line `sign-in rejected` |
| "No access" (403) | The account is in neither group, or the IdP sends no `groups` | Add the account to a group; make the IdP release `groups` in the ID token or UserInfo |
| The console pod restarts and never becomes ready | It cannot list or watch the four kinds: the ClusterRoleBinding `<name>-console` is missing, or the cluster lacks one of the CRDs. The console serves HTTP only after its cache has synced, so the liveness probe fails | Check the binding; apply the current CRDs ([Upgrade](../how-to/upgrade-rollback.md)) |
| "My access" says the operator cannot provide a tailnet | The console API answered with an error or was not reachable. The console log line `access read failed` names the status: 401 (token audience or projection), 403 (`CONSOLE_API_SUBJECT` does not name the console), 503 (no working key, see `ApiKeyValid`), 502 (Headscale) | Compare the operator's `CONSOLE_API_SUBJECT` with the console's ServiceAccount; check the network policies for TCP/8082 |
| The map says the console API did not answer; nodes show a grey ring | Same causes as the row above; the overview does not log them | Open "My access" for the status in the log line `access read failed`; fix as above |
| The page stops updating and asks to sign in again | The session expired (one hour) or the console restarted | Sign in again |
| The line under the heading says the console is unreachable | The fetch failed: the console pod, its ingress or the network is down | The page keeps the last state and retries every 10 seconds |
| A spoke entry sits under the wrong spoke, or under none | It belongs to the first spoke, by name, whose `tagPatterns` match it | Make the patterns of the spokes disjoint |
| "Change refused" (503) | The console cannot write `audit.jsonl` or the ConfigMap `<name>-console-audit`; the console log line `audit write failed` has the error | Check that the volume is bound and writable (`fsGroup`), and that the ConfigMap and the Role `<name>-console-audit` exist |
| "Change failed" (502) | The API server rejected the grant or request; the page shows the status, the audit log has `grant.failed` | 403: the ClusterRole lacks the write verbs (`accessManagement.enabled`); 404 on a request: the TailnetAccessRequest CRD is missing, apply it ([Upgrade](../how-to/upgrade-rollback.md)); 409: a grant of that name exists without the request's annotation; 422: the object does not pass admission, compare with [Grant temporary access](../how-to/grants.md) |
| "Changed meanwhile" (409) | Somebody changed the request or grant at the same time | Reload the page and decide again |
| "Grant revoked" (409) | Somebody revoked the grant in the console; it carries the annotation `tsunaro.io/revoked-at`. A revoked grant is not extended | Create a new grant, or ask for one on **New request** |
| "Request no longer valid" (409) | Since the request, the target, its ports or the recipient left the lists, or the grant to extend is gone, was revoked or names somebody else | Reject the request; the requester may ask again |
| "Request not changed" (409) | The request is decided already, it is your own, you approved it already, or its grant is written already and only **Approve** closes it | With `fourEyes`, another admin must approve; revoke a written grant to take the access back |
| "Too many open requests" or "Too many requests" (429) | The person reached a limit of `console.accessManagement.requestLimits`: requests that wait for a decision, or requests made within 15 minutes. The console wrote no request and no audit entry; the log line `request refused` names the limit, not the person | Withdraw a request, wait for a decision or for the time the page names; raise the limit or set it to 0 ([Requests](access-management.md#requests)) |
| "Requests unavailable" (503), or the console log says `request list failed` | The console cannot list TailnetAccessRequests: the CRD or the ClusterRole rule is missing | Apply the CRD; check `accessManagement.enabled` |
| "Requests unavailable" (503), and the console log says `audit check failed` | The console cannot read its audit log, which keeps the approvals | Check the audit volume and the ConfigMap `<name>-console-audit` |
| **New request** offers no tailnet | Headscale knows no user with your provider identifier in a tailnet that writes its policy | Sign in to the tailnet once with the same identity provider |
| The Gateways table misses a spoke's gateways | The spoke's chart names none under `policy.fragmentReader.restartGateways`, the spoke's `SpokeReachable` is `False`, or it did not answer within 2 seconds | Set the value on the spoke ([Release spoke fragments and restart gateways](spokes-gateways.md#gateways-of-a-spoke)); check the spoke's condition |
| A stale gateway offers no "Restart…" | The console runs without access management, the session is a user, or the hub may not read the Pod `<gateway>-0` of that spoke | Enable `console.accessManagement.enabled`; add the gateway to the spoke's `restartGateways` |
| "Nothing to restart" (409) | The restart was sent from a page older than the change: the gateway's Pod already runs what the spec asks for, or the spoke no longer lets the hub restart it | Reload the gateway's page; it then shows no restart |
| "Changed meanwhile" (409) on a restart or a release | The Pod is no longer the one the page showed, or the spoke exports another fragment meanwhile | Reload the page; the audit log keeps the attempt |
| A released fragment stays pending, the spoke says `ApprovalStale` | The hub fetched a newer fragment between the page and the release | Open the spoke page again and release the hash it now shows |
| "Not your grant" (403) | The grant names more than you, or not you | Ask an admin |
| "Not a console grant" (403) | The grant has no label `app.kubernetes.io/managed-by: tailnet-console` | Change it where it is defined, in Git or with `kubectl` |
| The audit page says the chain is broken | A line was changed, removed or cut, or the ConfigMap was reset or deleted, for example by a restore of only one of the two | Compare the listed entry numbers with a backup and the `audit head` lines of the pod log; the break stays listed |
| A recipient is missing from the list | The Headscale user has no provider identifier: it never signed in with the identity provider | Let the person sign in to the tailnet once; or choose a group of the live policy |
| A target is missing from the list | The Tailnet does not write its policy, the ingress has no `status.tag` yet, or the spoke tag has no node and no live rule | Set the policy mode to `DryRun` or `Apply`; wait for the ingress to be Ready |
| The audit log has many `grant.observed` entries for one grant | Something changes the grant outside the console again and again, for example Flux reverting a `kubectl` change | Change the grant where it is defined, in Git or in the console |
| An expired console grant is not deleted | `retentionDays` is 0, fewer than that many days passed since `expiresAt`, or the operator has not reported `Ready=False/Expired` (policy not written, operator down) | Check the grant's `Ready` condition and the Tailnet's `PolicyApplied` |
| A request shows `Expired` | Nobody decided it within `retentionDays` | Ask again; route `TailnetConsoleAccessRequestPending` to the admins |
| "My access" says the tailnet has no user for you | No Headscale user has the provider identifier that Headscale builds from the console's issuer and your `sub` | Sign in to the tailnet once with the same identity provider; check that Headscale's OIDC issuer equals `console.oidc.issuer` |
