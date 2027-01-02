# Changelog

Notable changes are recorded here using [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.33.1] - 2027-01-02

### Fixed

- Docs: the tutorial, the how-to guides, the reference and the explanation pages describe the
  current behaviour again. The samples show the current columns, among them `SPOKES`, the reason
  in `READY` and the ingress `HOSTS` only with `-o wide`. The tutorial's hub policy gives the
  generated tags no owner. The reason tables name the reasons that were missing, among them the
  `Backend*` reasons, `TLSInvalidDNSName` and the order in which `Ready` takes them. The backup
  table names the objects that were missing, and the console pages name its current pages,
  answers and audit check.
- `TailnetIngress`: the CRD description of `exposes[].alias` names the reason
  `TLSInvalidDNSName`, which the operator reports, instead of `InvalidDNSName`.

### Changed

- Release: `task release-prepare` sets the version in the install commands, image references and
  release record of `README.md` and `docs/` (`hack/docs-version.sh`), and `task
  release-tag-check` refuses a tag while one of them names another version.

## [0.33.0] - 2027-01-01

### Added

- `TailnetGateway`: with `spec.routes.fromHub` a gateway on a spoke takes further routes from a
  ConfigMap in its own cluster that the hub writes. The key `routes` holds a JSON object from
  Headscale node ID to a list of routes; the gateway takes the entry of its own node, at most 256
  routes. `fromHub.allowed` is required: the gateway never advertises a route outside these
  networks. The condition `HubRoutes` reports the result (`Accepted`, `Rejected`, `NotPublished`,
  `Invalid`, `NoNode`). While the ConfigMap has no entry for the node, the operator does not write
  the Pod template, so a Pod restart cannot remove routes. The Pod keeps its routes until you
  delete it, as with every route change. The routes from the hub are not part of the exported
  fragment. Without the field nothing changes. **Before a rollback, write the routes into
  `routes.lan` and remove the field:** the CRDs of an older version drop it
  ([Site network](docs/how-to/site-network.md#let-the-hub-name-the-routes-of-a-spoke-gateway)).
- Chart: `policy.fragmentReader.routeConfigMaps` names the ConfigMaps that the hub may read and
  update through the fragment kubeconfig. The default is an empty list, which adds no right.
- `Tailnet`: with `policy.spokes[].routesConfigMap` the hub writes the routes of the spoke's
  routers into that ConfigMap on the spoke. For each router that the spoke names, the document
  holds the prefixes of every unblocked `TailnetSite` of the hub that names the router in
  `advertisedBy.nodes`. A new host behind a spoke gateway is then one change, in the site on the
  hub, and one Pod restart. The hub writes at each policy reconcile in which it reads the spoke's
  fragment ConfigMap, only on a difference and without a wait for the release of the fragment.
  The condition `SpokeRoutesPublished` in `status.spokes[]` reports the result (`Published`,
  `Missing`, `Forbidden`, `Unreachable`, `TooManyRoutes`); it does not change `SpokesReady`, and a
  failed write never stops the policy. Without the field nothing changes.
- `TailnetSite`: `spec.egressTargetsWithin` names up to 16 networks whose egress targets belong
  to the site. Each IP target of a `TailnetEgress` of the same `Tailnet` in the operator
  namespace inside one of them is a host route of the site: the operator renders its approval
  for the site's advertisers, and a hub with `routesConfigMap` names it to the site's routers. A
  new `TailnetEgress` on the hub for a host behind a spoke gateway then needs no prefix in a
  site and no change on the spoke. A target inside `Tailnet.spec.reservedNetworks` gives no
  route, and `PolicyRendered` names it as `site/<name>/<route>`; a target that a prefix of an
  unblocked site covers gives none either. Neither blocks the site. Such a route is not a prefix
  of the site: `Advertised` and `Approved` do not count it. Without the field nothing changes
  ([Site network](docs/how-to/site-network.md#egress-targets-inside-a-site)).
- The operator withdraws the approval of a host route inside `egressTargetsWithin` once the policy
  no longer covers it, for example after the `TailnetEgress` is deleted (event `RoutesRevoked` on
  the `Tailnet`). The route then leaves the tailnet without a restart of the gateway Pod. This
  also holds for an approval given by hand inside these networks; every other approval stays
  ([When an egress target goes](docs/how-to/site-network.md#when-an-egress-target-goes)).

### Changed

- `TailnetGateway`: `RoutesInSync` judges only the advertised routes that the spec still plans. A
  route that the Pod offers beyond the spec until its restart no longer gives
  `False/NotApproved`; the message names it.
- The tests run against Headscale 0.29.9 instead of 0.29.8: Tier 1 with the pinned release
  binaries, the kind suites with the image pinned by digest. 0.28.0 stays the oldest tested
  version. 0.29.8 stays the lower bound once a client runs Tailscale 1.106 or later, but no test
  runs against it any more ([Compatibility](docs/reference/compatibility.md)).

## [0.32.4] - 2026-12-30

### Added

- `TailnetGateway`: `spec.egress.cilium.destinationsFromRoutes: true` takes the destinations of
  the `CiliumEgressGatewayPolicy` from the routes the gateway advertises, so a new route needs no
  second entry. A route inside `excludedCIDRs` or inside `service.tailnetLBCIDR` is no
  destination, and the policy excludes `service.tailnetLBCIDR`. Set the field or
  `destinationCIDRs`, not both; without the field nothing changes. When no route gives a
  destination, the gateway reports `EgressPolicy=False/NoDestinations` and the operator writes
  nothing. **Before a rollback, set `destinationCIDRs` again and remove the field:** the CRDs of
  an older version refuse a gateway without the list
  ([A dedicated egress address](docs/how-to/gateway.md#a-dedicated-egress-address)).

### Changed

- `TailnetGateway`: `spec.egress.cilium.destinationCIDRs` takes 128 entries instead of 64, as
  many as `routes.lan`. Apply the CRDs before you use more than 64.

- **`task e2e-full` runs the CI gate once**, in the CI test container (`task ci-local`). It then
  runs both packet filter tests of the flow enforcer on the host and every kind suite. Before, the
  gate ran a second time with the host toolchain ([CONTRIBUTING.md](CONTRIBUTING.md)).
- **Releases have a runbook and two tasks.** `task release-prepare -- X.Y.Z` sets the version,
  dates the changelog section and regenerates the files that name the version.
  `task release-tag-check -- X.Y.Z BUILD_LOG` refuses a tag unless the `main` build of the commit
  accepted the image without a warning ([RELEASING.md](RELEASING.md)).
- **`shell.nix` pins nixpkgs**, so helm-docs and the host tools of `task e2e-full` are the same
  for every contributor, and it supplies the `ip` command that the packet filter tests need. The
  documented entry is `nix develop -f ./shell.nix`.

## [0.32.3] - 2026-12-19

### Added

- Console: **My access** finds a destination by an address it contains. A search word that is an
  IPv4 or IPv6 address matches a host alias of the live policy, a destination written as an
  address or a CIDR, and `*`; a host alias also shows the value it stands for
  ([My access](docs/console/use.md#my-access)).
- Console: an admin reads the access of another person. **View another person's access** leads to
  a list of every tailnet user with an identity-provider sign-in; the page then evaluates the
  same rules in the words of a third person, without a way to request access in their name. A
  user gets HTTP 403, and nothing of it reaches the audit log
  ([Another person's access](docs/console/use.md#another-persons-access)).
- Console: new page **Policy** with the live policy of each Tailnet as the operator reports it,
  for admins only. Valid JSON is indented and keeps the order of its keys, HuJSON stands word for
  word, and there is no download and no way to change it ([Policy](docs/console/use.md#policy)).
- Console: **Overview** has the table **Egresses** with every `TailnetEgress` of this cluster, its
  `Ready` condition, the node state of its tag and its targets. A target names the reason its
  route is missing, or `unreachable` when it has the route but does not answer
  ([Tables](docs/console/use.md#tables)).
- Console: the **Tailnets** table shows every condition of a Tailnet as `Type: Reason` and when
  the Headscale API key expires; the hub box of the map counts them as `all ok`, `N to check` or
  `N unknown`. A reason that only names the chosen way of working stays neutral
  ([Tables](docs/console/use.md#tables)).
- Console: the lifetimes of a grant and a request now also offer **30 minutes**, **4 hours** and
  **1 year** (365 days). The preselected one stays 8 hours
  ([Manage access](docs/console/access-management.md)).
- Console: two limits over everybody who asks as a user, next to the two per person:
  `console.accessManagement.requestLimits.openTotal` (150 requests waiting for a decision) and
  `per15MinutesTotal` (30 requests within 15 minutes); 0 switches a limit off. A refusal answers
  429 and writes neither a request nor an audit entry, and
  `tailnet_console_access_requests_refused_total` counts it under `limit="open_total"` or
  `limit="rate_total"` ([Manage access](docs/console/access-management.md)).
- A token the hub's broker already answered gets no second answer: the hub records the time of
  the newest token request of each spoke under `last` in the annotation `tsunaro.io/spoke-keys`,
  and a request that is not newer is refused with the same 401 as any other. A copy of a request
  caught on the way is therefore worth nothing, at every replica of the hub
  ([Spokes and gateways](docs/console/spokes-gateways.md)).
- The broker speaks TLS inside the cluster with a certificate the operator issues for its Service,
  as the console API does (`broker.tls`, on by default). With `broker.httpRoute.parentRefs` the
  chart renders the matching `BackendTLSPolicy`
  ([Second cluster](docs/how-to/second-cluster.md)).
- The operator's console API checks at most 20 tokens per second, 40 at once and for every caller
  together; above that it answers 429 and asks the API server nothing
  ([Limitations](docs/reference/limitations.md)).

### Changed

- A request made as a user lasts one year at most: **Permanent** belongs to admins, who may write
  such a grant without asking, and an admin raises a user's grant to permanent afterwards. Apply
  the CRDs before the operator and the console (`task crd-upgrade`), or the API server refuses a
  request with one of the three new lifetimes. A user's permanent request made before this change
  stays open and can only be rejected or withdrawn
  ([Manage access](docs/console/access-management.md)).
- The operator's console API speaks TLS 1.3 and no longer plain HTTP. The operator issues the
  certificate itself, for the name of its Service and for 365 days, keeps it in the Secret
  `<name>-console-api-tls` with its CA in the ConfigMap `<name>-console-api-ca`, and renews it
  thirty days before the end with an hour in which both are good. The console trusts that CA
  alone ([Console API](docs/console/reference.md#console-api)).
- Raise chart and image together. An older image with the new chart ignores the certificate and
  the console reaches nothing. A newer image with an older chart does not run the console: the
  operator switches its console API off and says so in one log line, and the console exits at its
  start because it has no CA file.
- In the first minutes after an install or an upgrade the console's pages lack the data from
  Headscale: the operator writes the certificate after its start, and the kubelet brings the CA
  into the console pod with a delay ([Troubleshooting](docs/console/troubleshooting.md)).
- The console's ClusterRole reads `tailnetegresses` as well, five kinds in all. `helm upgrade`
  renews it ([Set up the console](docs/console/setup.md)).
- The example names of a `TailnetGrant` name target and purpose, not a person: the object name
  stands in the `name` label of `tailnet_resource_ready` and in log lines
  ([Grant time-bound access](docs/how-to/grants.md)).
- A console session of an admin lasts 15 minutes, one of a user stays at an hour; neither is a
  setting. **Sign out** now also bars the cookie in the console until it would expire anyway, so
  a copy of it opens nothing; the person's other sessions and the session at the identity
  provider stay ([Console reference](docs/console/reference.md#sessions)).
- The console reads its audit log whole at its start and every 10 minutes; in between a check
  reads only the lines appended since the last one. A line changed in place therefore shows as a
  chain break with the next full read, after up to 10 minutes, instead of at the next page view
  ([Limitations](docs/reference/limitations.md)).
- The operator and the console follow no redirect any more: not of Headscale, of a hub's broker,
  of the console API or of the identity provider. A 3xx is the answer and counts as a failure, so
  enter the final address where one of them redirects today, for example from `http` to `https`
  ([Limitations](docs/reference/limitations.md)).
- With `broker.tls` the broker no longer answers plain HTTP. A Gateway that is not the chart's
  own `HTTPRoute` needs a `BackendTLSPolicy` for the broker's Service that trusts the ConfigMap
  `<name>-broker-ca`, or `broker.tls: false` keeps the old plain hop
  ([Second cluster](docs/how-to/second-cluster.md)).

### Fixed

- Console: on the map, `+N more` stands in a row of its own over the width of its box. Before it
  shared a row with an entry, so a count of four digits with `, k not ready` ran out of its cell.

## [0.32.2] - 2026-12-15

### Changed

- The upgrade guide says that a pinned `agentImage` keeps the Go version and the dependencies of
  its build, and to move the digest for a security fix that the agents need
  ([Upgrade and roll back](docs/how-to/upgrade-rollback.md)).
- The tests run against Headscale 0.29.8 instead of 0.29.7: Tier 1 with the pinned release
  binaries, the kind suites with the image pinned by digest. 0.28.0 stays the oldest tested
  version. 0.29.8 is the lower bound once a client runs Tailscale 1.106 or later
  ([Compatibility](docs/reference/compatibility.md)).
- Console: **Grants** lists the grants in effect first, the next to expire at the top, then the
  ended grants, the latest end first. Before, the list was sorted by the random grant name.
  **Grants**, **Requests** and a user's grants show 25 entries with the total and **Show 25
  more**. A search field above **Grants**, **Requests** and **Audit log** searches every entry
  on the server, also those the page does not show. A decision or a change leads back to the
  same search. None of it needs JavaScript
  ([Long lists](docs/console/access-management.md#long-lists)).
- Console: a click on a row of the **Audit log** opens the history of its grant, spoke fragment
  or gateway. The log no longer marks the rows of the same grant, spoke fragment or gateway
  under the pointer. The name under the action leads to the same history and looks like text.
  Before, the name of a spoke or of a gateway led to its page; that page still lists the history
  ([Audit log](docs/console/reference.md#audit-log)).
- Console: a grant without an expiry shows "never" under **Expires**, not "permanent". The
  duration **Permanent** and the audit log keep their word.

### Fixed

- Console: **Find a target** on **New request** and **New grant** finds a site by any of its
  prefixes. Before, the target table named the first three prefixes of a site and "and N more",
  so a search for a later prefix found nothing.
- Console: a message page, for example "Grant revoked" or "Too many requests", leads a
  signed-in person back to the overview. Before, its only button was **Sign in**, also for a
  person with a valid session.
- The upgrade guide ended a sentence after "Breaking changes per version are". It now names
  [Compatibility](docs/reference/compatibility.md) and asks to read every section between the
  two versions.
- The compatibility note of v0.32.1 said that cert-manager issues every Certificate of the
  operator again after the upgrade. cert-manager does not do so for a Certificate without the
  CertificateRequest of its current leaf, for example one that took over a leftover Secret. Such
  a leaf has no extended key usage until the next issuance. The note now names the case, two
  commands that find it, the manual renewal and what the ingress reports during it
  ([Compatibility](docs/reference/compatibility.md#server-authentication-on-issued-certificates-v0321)).
- Console API: the operator gives the API server five seconds for the token review of a request
  and answers 503 after that. Before, a request waited for the API server for as long as the
  caller kept the connection open.

### Security

- Hub broker: the hub takes a published spoke key only when it is the one encoding of a point of
  the prime-order group of Ed25519. Before, it took any 32 bytes. For the neutral point and the
  other points of small order a signature can be made without a private key, so a spoke with
  such a key, once approved, could be used by anybody who reaches the broker. A key from the
  operator is never such a point; only whoever can write the spoke's fragment ConfigMap can
  publish one. The hub now issues no token for such a key, the console shows no fingerprint for
  it, and a token that an older hub issued for it is refused
  ([Security model](docs/explanation/security-model.md)).
- Console API: the operator approves a spoke's key only while the spoke publishes that key.
  Before, it compared the key with the one the spoke last asked with. In the time between a new
  key and the spoke's next request with it, an approval of the old key was recorded, and it took
  effect when the spoke published the old key again. The console answers "Changed meanwhile" in
  this case.
- Console API: with `console.accessManagement.fourEyes` the operator gives the second approval
  of a spoke's key only when the record holds the first approval for the same key. Before, only
  the console kept this order, and one call to the console API could approve a key. The chart
  passes the setting to the operator as `CONSOLE_API_FOUR_EYES`
  ([Spokes and gateways](docs/console/spokes-gateways.md#approve-a-spokes-access-to-the-control-server)).
- Console: one person may have 15 requests that wait for a decision and may make 3 requests
  within 15 minutes, as a user. Before, a signed-in user could make any number of requests, each
  with an object, an audit entry and a row in the admins' queue. The console refuses a request
  beyond a limit with status 429 and writes nothing. Set the limits in
  `console.accessManagement.requestLimits`; 0 switches a limit off. The requests of an admin are
  not limited. The new counter `tailnet_console_access_requests_refused_total` counts the
  refusals by limit ([Requests](docs/console/access-management.md#requests),
  [Compatibility](docs/reference/compatibility.md#console-limits-and-checks-v0322)).
- Console: a revoked grant is not extended. Before, **Renew** and **Ask to renew** treated a
  revoked grant like an expired one, so one admin, or a user's request with one approval, put
  revoked access back. An extension that was written while somebody revoked the grant could also
  replace the revocation. A revocation now marks the grant with the annotation
  `tsunaro.io/revoked-at`. The console refuses every extension of a marked grant with "Grant
  revoked" (409), and it writes an extension only against the grant as it was read. A grant that
  was revoked before this version has no mark
  ([Grants](docs/console/access-management.md#grants),
  [Compatibility](docs/reference/compatibility.md#console-limits-and-checks-v0322)).
- Console: the sign-in uses the discovery document of the identity provider only when its
  authorization, token, JWKS and UserInfo endpoints are absolute `https://` URLs. Before, the
  console checked the issuer URL alone and sent the client secret and the access token to the
  endpoints that the document named, also over `http://`. The console also accepts an ID token
  only with a signature of the RS, PS or ES family with SHA-256, SHA-384 or SHA-512, and of these
  the ones the document names. Before, the document chose among all algorithms of the OIDC
  library, EdDSA included. A provider that signs with EdDSA only can no longer be used
  ([Set up the console](docs/console/setup.md#1-register-a-client-at-the-identity-provider),
  [Compatibility](docs/reference/compatibility.md#console-limits-and-checks-v0322)).

## [0.32.1] - 2026-12-12

### Changed

- Console: the overview keeps the map visible below **Needs attention**. Each entry of the map
  leads to its row in an inventory, also without JavaScript. The six inventories (Tailnets,
  spokes, gateways, TailnetIngresses, TailnetSites and spoke tags) start closed; each heading
  counts its objects and says how many to check
  ([Map](docs/console/use.md#map), [Tables](docs/console/use.md#tables)).
- Console: **Requests** lists the pending requests first, and an admin gets
  **Needs my decision** with the requests they can approve or close. Target, ports, duration and
  recipients stand beside **Approve** and **Reject**. **New request** opens with the simple
  request, and **Find a target** filters the list of targets
  ([Requests](docs/console/access-management.md#requests)).
- Console: **My access** has the search **Find accessible destinations** over the personal rules
  and the rules for everyone. The simple view groups the rules of a destination and shows each
  of them under **Why do I have access?** with its ports, source and expiry. A search without a
  result leads to **Request access**, which opens the target list with the search
  ([My access](docs/console/use.md#my-access)).
- Console: the audit log shows the affected grant, spoke or gateway in the first column, beside
  the action. The explanation of the log opens on demand.

### Fixed

- A route in `100.64.0.0/10` works through a `TailnetGateway` with `spec.flowEnforcement`. Before,
  a host in such a site or LAN network got the packets of a peer, but kernel-mode `tailscaled`
  dropped its replies as forged tailnet addresses. The flow enforcer now marks the replies of the
  routes that the gateway advertises, for every protocol, so that they pass. A connection that
  such a host starts stays dropped, and a gateway without such a route keeps its rules. The
  correction is in the image of `flowEnforcement.image`: set the new version there and delete the
  gateway Pod ([Gateway reference](docs/reference/gateway.md#flow-enforcement),
  [Limitations](docs/reference/limitations.md)).
- The certificate that the operator requests for a `TailnetIngress` carries the extended key usage
  `server auth`. Before, the leaf had none, and Apple platforms require it of a TLS server
  certificate. The operator now sets `usages` on its Certificate, so cert-manager issues every
  such certificate again after the upgrade
  ([Compatibility](docs/reference/compatibility.md)).
- The `Tailnet` in the README set `policy.routeBinding: Node`. With it the operator approves the
  routes of the `TailnetEgress` only on known routers, and the three manifests name none. The
  README no longer sets the field. The example `TailnetSite` now lists a router in
  `advertisedBy.nodes`, which the example `Tailnet` needs once it is in mode `Apply`, and the
  egress guide names the binding as a cause of `NotApproved`.
- The compatibility matrix names Headscale 0.29.8 as the lower bound once a client runs Tailscale
  1.106 or later, and has a row for Tailscale: the gateway image needs 1.102.4 or later with
  `flowEnforcement`, the agents embed tsnet 1.94.1. The integration tests still run against
  0.28.0 and 0.29.7 ([Compatibility](docs/reference/compatibility.md)).
- Console: the ports of a destination stand in ascending order of the port number, in the simple
  view of My access and for the tags of a spoke. Before, `tcp:443` stood before `tcp:80`.

### Security

- Go 1.26.12 and `golang.org/x/net` 0.64.0 (GO-2026-7049, GO-2026-7039 and GO-2026-7037 in
  `net/http` and `mime/multipart`; GO-2026-7052 and GO-2026-7051 in `golang.org/x/net`). The
  module and the CI test image now require Go 1.26.12; the scan is clean.

## [0.32.0] - 2026-12-09

### Added

- A `TailnetGrant` or `TailnetAccessRequest` lists up to 512 target prefixes instead of 16.
- The rendered policy and its origin record of a `Tailnet` are at most 900 KiB. While they are
  larger, the operator leaves out the youngest grant and reports `Ready=False/PolicyTooLarge` on
  it; the grant is rendered once it fits. Before, a large render failed the write for every grant.

### Changed

- The console takes up to 512 addresses of a site in a text area, separated by commas or line
  breaks. Lists with more than eight entries are folded with their count.
- The opt-in kind run of the gateway (`hack/e2e-kind-projection.sh --gateway-fresh-only`) also
  proves a person's `TailnetGrant` to a site host through the real policy reconciler: another
  port and another person are refused, and the held connection carries no data after `expiresAt`.
  With a second grant to the host it ends with a reset. When the last grant expires, Headscale
  withdraws the route: the connection is not closed, but its data stops and a new connection has
  no route. The documentation said before that such a connection continues without flow
  enforcement; that holds only while another rule keeps the route.
- The example base policy `deploy/examples/policy-base.jsonc` gives members ICMP only to tailnet
  nodes (`autogroup:member`, `autogroup:tagged`) instead of to `*`. The old grant broke the
  default `policy.rules`, so a copy of the example stopped every write once the rules were on. A
  unit test now checks the example against the default rules. Installed policies are not changed.
  The example `Tailnet` and the one in the README set `tagOwners: []`, `routeBinding: Node` and
  `rules: {}`, the hub example sets `tagOwners: []`, and the example base gives `tag:fabric` no
  owner.
- The tests run against Headscale 0.29.7 instead of 0.29.6: Tier 1 with the pinned release
  binaries, the kind suites with the image pinned by digest. 0.28.0 stays the oldest tested
  version. The console's `providerID` still matches Headscale, whose `hscontrol/types/users.go` is
  the same in both releases.
- The flow enforcer puts the target networks of a filter rule in one set per port range instead
  of one rule per destination. Measured in a network namespace: a round trip through the
  forward path takes 24 µs with 20679 destinations in 61 filter rules, against 15 µs without the
  table; before, 2034 destinations took 358 µs. It writes sets in messages of at most 512
  elements and asks for netlink buffers of 32 MiB. `github.com/google/nftables` is now v0.3.0,
  which reports an overflowed receive buffer as an error.

### Fixed

- The conditions in `Tailnet.status.spokes[]` kept their `lastTransitionTime` only within one
  reconcile: every reconcile set it to the current time, also when the status stayed the same. The
  time now changes only when the status of the condition changes, not on a changed reason or
  message.
- The flow enforcer of a gateway stopped at about 48 destinations in the node's packet filter:
  the kernel's answers to the netlink batch overflowed the socket buffer, `Apply` waited for them
  without end, the container `flow-enforcer` became not ready and later policy changes were not
  mirrored. A gateway gets the fix only with a new `spec.flowEnforcement.image`, which recreates
  its Pod.

## [0.31.0] - 2026-12-07

### Added

- A DNS upstream of an extra zone can be a Tailnet node: `dns.extraZones[].upstreamNodes` with
  the node's `name` and a `tag` it must carry. The operator resolves the node's IPv4 address
  and follows a new address by Corefile reload, without recreating the gateway. Condition
  `DNSUpstreams` reports the lookup (`Resolved`, `NodeUnknown`, `NodesUnavailable`). The names
  are pinned identity: a gateway takes the field only when it is created. `upstreams` is now
  optional when `upstreamNodes` is set. Apply the CRDs before use. After a rollback, an older
  operator does not update the DNS of a gateway with a zone that has only `upstreamNodes`
  (`DNSReady=False/DNSUpdateBlocked`)
  ([Upstream nodes](docs/reference/gateway.md#upstream-nodes-dnsextrazonesupstreamnodes)).
- `Tailnet.spec.policy.rules` checks the form of every grant before the policy is written. A
  grant with a broad source (`*` and `autogroup:member` by default) reaches only single hosts,
  identities or listed exceptions; the destination `*` is only for listed sources; the policy has
  no `acls`. A `TailnetGrant` that breaks a rule is not rendered (`Ready=False/RuleViolated`), a
  pulled spoke fragment is refused, any other violation stops the write
  (`PolicyRendered=False/RuleViolated`) and the live policy stays. Off when the field is absent.
  Switch it on in `DryRun` first ([Rules](docs/how-to/policy.md#stop-broad-grants-before-they-are-written)).
- The opt-in kind run `--gateway-fresh-only` proves flow enforcement in a gateway Pod: after a
  policy revoke, a held connection ends with a reset with `spec.flowEnforcement` and stays open
  without it. The run's test budget is 14 minutes
  ([kind suite](test/e2e-kind/README.md)).

## [0.30.1] - 2026-12-04

### Fixed

- Flow enforcement (`spec.flowEnforcement`) follows a policy change. The enforcer of v0.30.0
  read the packet filter from a call of `tailscaled` that, from Tailscale 1.102.4 on, answers
  with the filter of the last full netmap. It reset a connection that a new grant allowed and
  kept a connection open that the policy no longer allowed. The enforcer now reads the filter
  that `tailscaled` applies. Set the image of the field to v0.30.1 and delete the gateway Pod.
- Flow enforcement needs Tailscale 1.102.4 or later in `spec.image` of the gateway. With an
  older image the enforcer installs nothing and the Pod does not become ready
  ([Compatibility](docs/reference/compatibility.md)).

## [0.30.0] - 2026-12-03

### Added

- `TailnetGrant` and `TailnetAccessRequest` accept the source `autogroup:member`: every person
  signed in to the tailnet. The operator renders such a grant only when the `Tailnet` that writes
  the policy lists the source in the new field `policy.grantSourceAllowlist`. Otherwise it renders
  nothing for the grant and reports `Ready=False/SourceNotAllowed`. Apply the CRDs before use;
  revoke such grants before a rollback ([Compatibility](docs/reference/compatibility.md)).
- Console: **New grant** offers the recipient "Everyone signed in to the tailnet" for a Tailnet
  that permits it. A confirmation page shows the grant and a warning before anything is written.
  The lists show the recipient as "Everyone signed in".
- Console: **New request** has a simple and an advanced mode. The simple request lists the
  ingresses and spoke tags with known ports; the person can untick ports. The advanced request
  lists the sites and the targets without known ports; only there can a person ask for a host
  inside a site.
- Console: **New grant** filters the people of the recipient list by the words typed. A ticked
  person stays in view. The form is built for about 5,000 people; without JavaScript it lists
  every person.
- The operator counts each foreign policy change that it overwrites in
  `tailnet_policy_drift_overwritten_total`. The new alert `TailnetPolicyDrift` fires when the
  counter rose in the last 60 minutes. The new field `policy.driftCheckInterval` (30 s to 1 h,
  default 5 min) sets how often the operator compares the live policy with its render.
- `policy.tagOwners` may be empty. The operator then declares each generated tag with no owner:
  only a pre-auth key from the API can carry the tag, and no person can give it to a device.
  `policy.routeApprovers` stays required. A hub accepts a spoke fragment that declares a tag with
  an empty owner list. Set owners again before a rollback
  ([Compatibility](docs/reference/compatibility.md)).
- `Tailnet` condition `NodeExpiry`: `False/NoExpiry` when a node without tags never expires. Such
  a device keeps the access of its person until somebody deletes it. The condition is a warning
  only and carries counts, no names.
- `policy.ingressSourceAllowlistL4`: an optional, narrower allowlist for every `TailnetIngress`
  with at least one expose in mode `l4`. Without the field nothing changes. The new condition
  `BroadSource=True/Broad` marks an ingress whose `allowFrom` holds `*` or an `autogroup:` that
  the allowlist admits; the console overview shows "Broad source" for it.
- Chart: `admissionPolicy.enabled` renders a `ValidatingAdmissionPolicy` with its binding. Only
  the console's ServiceAccount and the ServiceAccounts in `admissionPolicy.serviceAccounts` may
  then create or update a `TailnetGrant` and update the status of a `TailnetAccessRequest`.
  Deleting stays with RBAC. Off by default; needs Kubernetes 1.30 or later.
- `policy.routeBinding: Node` binds route approval to known routers. The operator then approves a
  route only on a node that carries an approver tag and is the node of one of its gateways, a
  router that an adopted spoke fragment names, or a node in the new field `advertisedBy.nodes` of
  a `TailnetSite`. The rendered policy carries no generated `autoApprovers`. The condition
  `UnexpectedAdvertiser` on the `Tailnet` and on each site, and the alert
  `TailnetUnexpectedAdvertiser`, report a node that offers such a route but is no known router.
  The default `Tag` keeps the behaviour of v0.29.x. A spoke writes its routers into the key
  `routers` of its fragment ConfigMap. The operator approves at once when a gateway's node or
  routes change ([Policy](docs/how-to/policy.md#bind-route-approval-to-nodes)).
- `TailnetGateway` has the optional field `spec.egress.cilium`. The operator renders a
  `CiliumEgressGatewayPolicy` from it that selects the Pod of that gateway and no other Pod, so
  that the gateway's traffic into the networks behind it gets a source address of its own. The
  field can be set, changed and removed without a Pod restart. The condition `EgressPolicy`
  reports `Applied`, `CiliumUnavailable`, `Forbidden`, `Conflict` or `Rejected` and does not
  change `Ready`. The right to write the policy kind needs the new chart value
  `gateway.ciliumEgressPolicy` (default off). Needs Cilium with the egress gateway enabled; not
  tested with Cilium's WireGuard encryption or with native routing
  ([how-to](docs/how-to/gateway.md#a-dedicated-egress-address)).
- `TailnetGateway` has the optional field `spec.flowEnforcement.image`. It adds the container
  `flow-enforcer` to the gateway Pod. The container copies the TCP rules of the node's packet
  filter into the forward path of the Pod, so that an open TCP connection through the gateway
  gets a reset with the next packet after the policy stopped allowing it. Without the field a
  connection that was open when a grant ended stays open, as before, and the Pod template is
  unchanged. The container runs as root with `NET_ADMIN` and needs nftables in the node kernel.
  The kernel rules are tested in network namespaces, not in a cluster
  ([how-to](docs/how-to/gateway.md#end-open-connections-when-access-ends)).
- A spoke can work without a Headscale API key. With the new field `spec.hub` of its `Tailnet`
  the spoke's operator sends its Headscale calls to the hub's operator, which carries them out
  with the hub's key and only for the spoke's own tags: list nodes, delete and rename own nodes,
  create and expire own pre-auth keys, read a reduced policy. The spoke proves itself with an
  Ed25519 key that it publishes in its fragment ConfigMap. An admin approves that key in the
  hub's console, with `fourEyes` two admins, and can withdraw the approval; a withdrawal takes
  effect with the spoke's next call. The hub issues tokens for `policy.spokes[].tokenLifetime`
  (5 min to 24 h, default 1 h). The spoke reports `ApiKeyValid=False/HubApprovalPending` or
  `HubRefused` while it has no token, and `Unknown/ViaHub` for the checks only the hub can make.
  The hub needs the new chart value `broker.enabled` (default off), which serves the broker on
  TCP 8083 behind the Service `<name>-broker`; `broker.httpRoute` and
  `networkPolicy.brokerPeers` publish and admit it. New counter
  `tailnet_broker_requests_total`. `apiSecretRef` is now optional: a `Tailnet` sets exactly one
  of `apiSecretRef` and `hub`. A spoke gateway needs a tag of the spoke
  ([Second cluster](docs/how-to/second-cluster.md#2b-a-spoke-without-a-headscale-api-key)).
- Console: the overview lists a spoke that waits for access to the control server under **Needs
  attention**. The spoke's page shows the fingerprint of its key and carries the approval and the
  withdrawal. The audit log records them as `spoke.access.approve` and `spoke.access.withdraw`.

### Changed

- Console: the grant form and the request form show the targets in a table with address and
  ports, the known ports as a list to tick with the names of the exposes, and the recipients in
  the blocks **Everyone**, **Groups** and **People**.
- Console: for a site target, the forms and the confirmation page say that a connection that is
  open at the expiry or the revocation stays open.

### Fixed

- Console: the audit log narrowed to one grant, spoke fragment or gateway marks only the row
  under the pointer. Before, it marked every entry of the same key, which was nearly every row.
- Console: the port list of a target names every TCP port once, in ascending order. Before, an
  ingress with two HTTP exposes listed 443 twice, and a spoke tag listed a port once for each
  way the live rules write it.

## [0.29.1] - 2026-12-02

### Changed

- Console: the audit log highlights a whole lifecycle at once. Pointing at a row marks every entry
  of the same spoke fragment or gateway, each in its own colour, next to the grant highlighting
  that was already there. A failed release or restart joins its group; its entry now carries the
  `spoke`, or the `gateway` and its `cluster`.
- Console: the audit log narrows to one grant, spoke fragment or gateway
  (`/audit?grant=…`, `?spoke=…`, `?gateway=…`). A grant's name in the log leads to its entries; a
  spoke's or a gateway's name leads to its page, and both pages link to their entries.
- Console: every gateway has a page with its conditions and its restarts from the audit log,
  reached from the **Gateways** table. The restart is offered there only while the Pod is stale;
  before, the page existed only for such a gateway and answered 409 otherwise.

### Fixed

- Console: after a restart or a release, refused or not, the next page reads the Tailnet again.
  Before, the overview could show the gateways as they were up to 15 seconds earlier.
- Console: the audit log tells a gateway of the hub from a gateway of a spoke with the same name.
- Console: a code word inside a paragraph has the size of the text around it. In the introduction
  of the audit log, `unknown` and `operator` were smaller than the sentence they stand in.
- Console: releasing a spoke fragment now returns to the overview, like the gateway restart.
  Before, it landed back on the spoke page, which still showed the waiting diff until the hub
  adopted the fragment and so looked as if the release had done nothing.

## [0.29.0] - 2026-12-02

### Added

- Console: the overview names what needs attention — every gateway whose Pod no longer matches its
  spec, with the routes it does not advertise yet, and every spoke fragment waiting for a release,
  with how many entries it adds and removes. A **Gateways** panel lists the gateways of this
  cluster and of the spokes that allow it. Both roles see all of this.
- Console: with `console.accessManagement.enabled` an admin restarts a stale gateway Pod and
  releases a waiting spoke fragment, each behind a page that shows the consequences or the diff
  and asks again, and each in the audit log first (`gateway.restart`, `spoke.approve`). The
  operator carries the change out: it deletes `<gateway>-0` with the UID the console saw, and it
  writes the annotation `tsunaro.io/approve-spoke.<spoke>`, the same one `kubectl annotate`
  writes. See [Release spoke fragments and restart gateways](docs/console/spokes-gateways.md).
- Console: a spoke page shows the waiting fragment entry by entry, says that removals already took
  effect, and lists the spoke's history. Once a minute the console records every fragment state it
  does not know yet as `spoke.observed`, so a release made with `kubectl` is in the log too.
- Operator: the console API answers `GET /v1/tailnets/{name}/gateways` and
  `GET /v1/tailnets/{name}/spokes/{spoke}/fragment`, and with `CONSOLE_API_ACTIONS=true` (set by
  the chart with `console.accessManagement.enabled`) the two matching `POST` paths. The operator
  then gains `patch` on `tailnets` and `delete` on Pods in its namespace.
- Chart: `policy.fragmentReader.restartGateways` lets a spoke name the gateways whose Pod the
  hub's console may restart. The fragment reader then also reads that cluster's `TailnetGateway`
  objects. Without the value a spoke contributes no gateway row at all.

## [0.28.5] - 2026-11-30

### Fixed

- Console: the bar under a wide table is the console's own instead of a second native scrollbar,
  which most browsers show only under the pointer. It shows as long as the table is wider than its
  panel, has a strip 20 px high to grab, and its handle grows under the pointer. A click beside
  the handle moves the table by most of a panel width. The table fades out at each edge that hides
  more of it.
- Console: **My access** shows the host names of an ingress one per line and wraps the name under
  a destination of the advanced view, so a rule with many hosts no longer stretches the table.
- Console: a description under a grant or request name wraps at word boundaries; it used to break
  inside words when the column was narrow.
- Console: the state in the **Chain** section of the audit log has the size of the sentence next
  to it.

### Changed

- Console: the source label of a spoke's rule in **My access** carries the spoke's name
  (`Spoke: kc`) instead of a line under the label.
- Console: the audit log marks every row of the grant under the pointer.

## [0.28.4] - 2026-11-30

### Fixed

- Console: **My access** resolves a user reference as Headscale does: it drops one trailing `@`
  and compares the rest with the provider identifier, the e-mail address and the user name. A user
  whose name contains `@`, such as an Entra sign-in name written `name@domain@` in the policy,
  used to see no personal rule. A reference that two users share by e-mail or name names nobody.

### Changed

- Policy: the rendered ConfigMap records in key `origins` which TailnetEgress, TailnetIngress,
  TailnetGrant or spoke fragment added each grant. The console API passes the record on with the
  live policy while that policy equals the render.
- Console: **My access** opens in a simple view with one row per destination of the personal
  rules: application or site, address, ports, source and expiry. `?view=advanced` keeps the two
  lists, now with the source. The source follows the operator's record (Console, Operator CR with
  the application, Spoke, Base policy) and is "unknown" without it; it replaces the origin the
  console guessed by comparison.
- Console: a table wider than its panel scrolls under a bar that stays at the bottom of the window
  while the table is in view. **My access** and **Audit log** load the page module for it.
- Console: the overview folds each section by its heading. A check replaces only the sections that
  changed and keeps their sideways position.
- Console: the introduction of a page uses the full width again; v0.28.3 limited its line length,
  which left the text half as wide as the list under it.

## [0.28.3] - 2026-11-30

### Fixed

- Console: a target with a long label no longer pushes the target field of **New grant** and
  **New request** out of its panel. A site with more than three prefixes names the first three in
  its label; the form still lists every prefix.
- Console: table cells and the navigation keep their words on one line. A table that runs out of
  room scrolls sideways; only free text and long identifiers wrap.

### Changed

- Console: the navigation bar stays at the top of a long page, the buttons of a table row stand
  side by side while there is room, and the introduction of a page keeps a readable line length.
- Console: a grant's expiry shows the time left with the instant on a second line, and a recipient
  the person's name with the reference on a second line. The two tables of **My access** share
  their column widths, and a long list of recipients in **New grant** scrolls inside its box.
- Console: **Grants** and **Requests** check every 10 seconds whether their list changed. A notice
  then asks to reload; the rows never move under the pointer, and the time a grant has left does
  not count as a change. The number of undecided requests in the navigation follows every check.
  **New grant** and **New request** still load no script
  ([Live updates](docs/console/use.md#live-updates)).
- Documentation: the console has its own section, [Console](docs/console/_index.md), with pages for
  setup, the overview and My access, grants and requests, the audit log and troubleshooting.
  `docs/how-to/console.md` remains and lists where each part moved.

## [0.28.2] - 2026-11-28

### Fixed

- Console: the **Ports** and **Matched by** columns of the My Access table no longer break a value
  across lines.

## [0.28.1] - 2026-11-28

### Security

- `github.com/go-jose/go-jose/v4` 4.1.9 (CVE-2026-116587, reachable through the console's OIDC
  sign-in). The v0.28.0 image carries the affected version and failed the release audit; it is
  not accepted for use. Use v0.28.1.

### Added

- **Web console (`console.enabled`).** A third program in the operator image,
  `/tailnet-console`, shows Tailnets, spokes, TailnetIngresses and TailnetSites in four tables. It
  signs people in with OIDC (authorization code with PKCE S256, `state` and `nonce`) and takes the
  role from the `groups` claim: members of `console.oidc.adminGroup` are admins, members of
  `console.oidc.userGroup` (or every signed-in person when it is empty) are users. The session is
  a sealed cookie (AES-256-GCM, one hour, key generated at every start); no tokens are kept. User
  references in `allowFrom` appear only as a count, and logs carry no identity. The chart renders
  a Deployment, a Service, a ServiceAccount and a ClusterRole with `get`, `list` and `watch` on
  Tailnets, TailnetIngresses, TailnetSites and TailnetGrants, all named `<name>-console`; publish
  the console with a `TailnetIngress` in `mode: http` ([Console](docs/how-to/console.md)). Off by
  default.
  - **My access.** A page with two lists per Tailnet from the live policy: rules whose `src` names
    the person (e-mail, user name or provider identifier, built as Headscale builds it) or one of
    their policy groups, and rules for `autogroup:member` or `*`. Each row names the destination,
    the matching source, the origin (`TailnetGrant`, `TailnetIngress` or `Policy`, by comparison)
    and a grant's remaining time.
  - **Operator console API.** With `console.enabled` every operator replica serves
    `GET /v1/tailnets/<name>/{users,nodes,policy}` on port 8082 (Service `<name>-console-api`). It
    reads Headscale with the working key and admits only the console's ServiceAccount, checked by a
    `TokenReview` for the audience `tailnet-operator` (ClusterRole `<name>-console-api`). Nodes are
    tagged nodes only.
  - **Map.** The overview draws one server-rendered SVG map per Tailnet: the hub with its
    ingresses and sites, one box per spoke with its conditions and the tags it owns, each entry
    with `Ready` and node state. A list shows up to 12 entries and then `+N more`; the map carries
    no user references, node names or rule sources.
  - **Live updates.** The overview fetches itself every 10 seconds with the console's only script,
    `/static/console.js`, and shows a sign-in notice when the session has expired. The Content
    Security Policy now allows `script-src 'self'` and `connect-src 'self'`.
  - **Console network policy.** With `networkPolicy.enabled` the chart isolates the console pod
    for both providers and admits it on the operator's port 8082; `console.networkPolicy.idpCIDRs`
    is then required. Under `cilium` the console admits only `ingressPeers` and the node, and the
    operator's policy gains an ingress section: the console on 8082, everybody on metrics and
    health.
  - **Grant management (`console.accessManagement.enabled`, off by default).** Admins list all
    TailnetGrants and create, extend and revoke their own: one target (an ingress tag, a spoke
    tag or addresses inside a TailnetSite of a policy-owning Tailnet), ports prefilled from the
    target, recipients from the Headscale users with a provider identifier and the live policy's
    groups, and a fixed duration from 1 hour to 30 days or permanent. Revoking sets `expiresAt` to
    now; the console changes only grants labelled
    `app.kubernetes.io/managed-by: tailnet-console`. Users get 403; without the switch the pages
    do not exist. The chart adds `create`, `update` and `patch` on TailnetGrants, a
    PersistentVolumeClaim and a ConfigMap `<name>-console-audit` (both kept on uninstall), and a
    Role on exactly that ConfigMap.
  - **Audit log.** Every change is appended and synced to `audit.jsonl` on that volume before it
    is made, one JSON line with actor, grant, details and the SHA-256 of the previous line. The
    head goes to the ConfigMap and to the pod log (without identity); without both writes the
    change is refused (503), and a write the API server rejects is followed by `grant.failed`. The
    console checks the chain at start and on every view of the audit page, records each new break
    once and continues; nothing is rotated.
  - **Access requests.** New cluster-scoped kind `TailnetAccessRequest` (`tnar`), read only by the
    console; its `spec` is immutable. With access management every signed-in person requests a
    grant for themselves, on a tailnet whose Headscale knows them, or the extension of a console
    grant that names them alone; admins approve or reject on **Requests**. Nobody decides their own
    request; one rejection ends it, the requester may withdraw it. The last approval checks the
    request against the current targets, ports and recipients, records `grant.create` or
    `grant.extend` with requester and approvers, and the duration counts from then. The request's
    status names nobody: approvals are counted from the audit log, and only admins see who
    decided. A request whose grant was written but whose status was not counts as decided; only
    **Approve** closes it (`request.close`). Apply the CRD before upgrading (`task crd-upgrade`).
  - **Observed changes and cleanup.** Every minute the console compares all TailnetGrants with
    its log and records changes made outside it as `grant.observed`, without a person, and an
    expiry the operator confirmed as `grant.expired`. With `console.accessManagement.retentionDays`
    (default 30, 0 turns it off) it deletes its own grants that the operator reports `Expired`
    and decided requests that many days later, and lets pending requests expire (phase
    `Expired`); each step is in the log first. The chart grants `delete` only with a retention
    above 0. A user revokes a console grant that names them alone, at once; a grant that expired
    already cannot be revoked (409).
  - **Four-eyes approval (`console.accessManagement.fourEyes`, off by default).** An admin's new
    grant or extension becomes a request that another admin approves, and a user's request needs
    two admins; revoking acts at once.
  - **Console metrics and alerts.** With access management the console serves
    `tailnet_console_access_requests_pending{tailnet}` and `tailnet_console_audit_chain_breaks` on
    port 8081 (ServiceMonitor `<name>-console`, network policies for the port), checks its audit
    chain every 10 minutes, and the bundled rules add `TailnetConsoleAccessRequestPending` (info)
    and `TailnetConsoleAuditChainBroken` (warning).
  - The Headscale client decodes `displayName` and `providerId` of users.
- **`TailnetGrant`: time-bound TCP access for people and policy groups.** A cluster-scoped kind in
  the policy-owning cluster (`policy.mode: Apply`). It grants user references or base-policy groups
  access to the tag of a `TailnetIngress`, to an ingress tag of a merged spoke fragment or to
  prefixes inside a `TailnetSite`, on 1 to 16 TCP ports. With `expiresAt` the operator removes the
  grant from the policy by its own clock and reports `Ready=False/Expired`; the object stays. A
  grant with an invalid target is not rendered (`TargetUnknown`, `TargetOutsideSites`), so it
  cannot make Headscale reject the policy. The kind is administrative: a grant bypasses `allowFrom`
  and the spoke allowlist. After the expiry new connections are refused, and the agent closes
  the established connections to an ingress. An established connection to a host inside a
  `TailnetSite` is not closed ([Grants](docs/how-to/grants.md#expiry)).
  **Upgrade:** apply the new CRD before the operator (`task crd-upgrade`, or `CreateReplace` on a
  Flux `HelmRelease`). Without the `TailnetGrant` CRD the policy controller cannot
  start its watch, and the operator exits after the cache sync timeout (2 minutes) and restarts in
  a loop.

### Changed

- **The ingress agent closes open connections that the policy no longer permits.** Until now a
  policy change refused new connections only; a session that was open before continued while the
  two nodes stayed peers. Once per second the agent now compares each open connection of a
  `TailnetIngress` (`mode: l4` and `mode: http`, including WebSockets) with its packet filter and
  closes it, with the connection to the backend, when the filter would not admit it again. This
  applies to every policy change: an expired or deleted `TailnetGrant`, a changed `allowFrom`, a
  changed base policy. Measured with an L4 ingress: the connection failed 0.7 to 2.5 seconds
  after the revocation. Sessions that survived a revocation before now end;
  connections of peers that stay permitted are not touched. Not covered: a target inside a
  `TailnetSite` (no agent in the path) and an agent that has no contact to Headscale
  ([Grants](docs/how-to/grants.md#expiry)). The change is in the agent image: with a pinned
  `agentImage`, move the pin to get it.
- **A generated grant that loses an undeclared source is rendered once.** When the drop of an
  undeclared tag or group makes a generated or spoke grant equal to another grant of the rendered
  policy, the operator no longer renders the duplicate. Base grants stay unchanged.

## [0.28.0] - 2026-11-28

Tagged but not released: the image failed the release audit (see 0.28.1, *Security*). All of its
changes are listed under 0.28.1.

## [0.27.1] - 2026-11-25

### Changed

- **Local tests and the CI test image use Helm v4.3.2** instead of v3.19.0. The projection runner
  now requires Helm 4.
- **The kind suites run on kind v0.33.0 with Kubernetes v1.37.0** (node image pinned by digest)
  instead of kind v0.32.0 with v1.36.1.

### Fixed

- **The transition failure reasons survive as metric labels.** `Ready=False/WorkloadMigrationBlocked`
  and `HTTPTransitionBlocked` reached `tailnet_resource_condition` as `reason="Other"`. Both are
  now in the allowlist, and the drift test also scans the reasons passed to `fail()` and returned
  by the condition helpers, so the next one cannot collapse silently either.
- **An undeclared group in `allowFrom` no longer freezes the policy.** Headscale 0.29 rejects the
  whole policy when a grant names a group the policy does not define. The operator now drops an
  `allowFrom` `group:` source that the base `groups` do not declare from generated and spoke
  grants, as it does for undeclared tags; base grants stay unchanged. The ingress reports
  `PolicyGranted=False/SourceGroupUnknown` and `Ready=False` until the base declares the group;
  with an undeclared tag as well it reports `SourceTagUnknown` and names both. The `PolicyApplied`
  message now reads `skipped undeclared sources: …`.
- **`ReadyChanged` events name the right from-reason.** `TailnetIngress` and `TailnetEgress` take
  it from the Ready reason the operator last determined for the object, not from the informer
  cache, which can still hold the status from before the last write. A stale cache no longer
  produces a wrong from-reason, a duplicate event or a missed flip. Deleting a resource emits no
  event.
- **Local kind suites: the L4 denial check uses the HTTP ACL categories.** The L4 peer probe
  now reports the same dial-error category as the HTTP ACL probe, and a denial counts only for
  `timeout`, `noRoute` or `unreachable`; refused, reset, canceled and unclassified dials fail the
  check.
- **Local kind suites: projected files reach running pods in time.** The HTTP kind cluster syncs
  the kubelet every 10 s, so rotated ConfigMaps and Secrets arrive inside the 90 s wait budget.
- **Local kind suites: the startup gate release is decided by the pod state.** A release exec that
  the exiting gate container kills (exit 137) no longer fails the test; the same gate container
  must still exit 0 and the application must start.

## [0.27.0] - 2026-11-25

### Added

- **`TailnetGateway` `spec.dns.aliasZones`** ([Gateway](docs/how-to/gateway.md#alias-zones-for-names-of-another-cluster),
  [reference](docs/reference/gateway.md#alias-zones-dnsaliaszones)). Up to 16 zones that the
  gateway answers only from the Tailnet hosts source, without an upstream — typically another
  cluster's tailnet zone whose names this cluster reaches through `TailnetEgress` aliases. The
  entries are rendered inline into the `Corefile`, so the field is live DNS: it can change at any
  time without a Pod restart. Unknown names in such a zone answer SERVFAIL. Gateways without the
  field render byte-identical to earlier releases.

### Changed

- **Docs: reach a spoke service from a pod on the hub** ([Connect a second cluster § 3a](docs/how-to/second-cluster.md#3a-reach-a-spoke-service-from-a-pod-on-the-hub)).
  The standard path for hub workloads without a tailnet client: the spoke ingress admits the hub
  egress tag, a hub `TailnetEgress` targets the ingress node by MagicDNS name with the ingress
  name as alias, and the hub gateway serves the spoke zone through `dns.aliasZones`. The egress
  guide and the limitations table point there.

### Fixed

- **Docs and the local CoreDNS gate describe CoreDNS 1.15.** In a `dns.extraZones` zone, CoreDNS
  1.15 answers a non-address query for a name the hosts source overrides with NODATA; 1.14
  forwarded it to the upstream. The reference still described the 1.14 behaviour, and two tests
  of `task test-gateway-dns` failed against 1.15.0, the release the gateways pin. The operator's
  rendering is unchanged.

## [0.26.1] - 2026-11-20

### Changed

- **Docs: first contact with a spoke API** ([Connect a second cluster](docs/how-to/second-cluster.md)).
  The hub declares the spoke's network as a `TailnetSite` before the first fetch, the egress targets
  the API server's private address, and `routeAllowlist` carries the spoke gateway's tailnet-LB
  range. New troubleshooting rows for the hub egress, and a note that the approval annotation is
  read once.
- **Docs and examples: what `reservedNetworks` holds.** Only address space that must never become
  a tailnet route: the node prefix and each cluster's pod and service ranges. The site guide, the
  field description and two examples also listed the LAN and the tailnet-LB range, which blocks
  the gateway's own site and every spoke fragment with a route in them. A network a router
  advertises is declared as a `TailnetSite` or through the gateway, never reserved. Behaviour is
  unchanged; the CRD description text changes.
- **`task ci-local`** runs the CI gate in the CI test container (the `Dockerfile` `TEST` stage)
  with Podman, so a local run uses the toolchain the CI broker uses.
- **`shell.nix` pins kind v0.32.0 and Helm v3.19.0**, the releases the kind runners require (Helm
  as in the CI test image), so `task e2e-full` runs from the dev shell again after nixpkgs moved to
  a newer kind and to Helm 4. The runner contract test follows the rest selection again; it had
  kept `hack/e2e-kind.sh` from reaching a cluster test.

### Fixed

- **`TailnetEgress` route diagnosis ignores default routes.** An exit node's `0.0.0.0/0` or `::/0`
  no longer counts as covering a target. A target that only a default route reaches reports
  `NotAdvertised` instead of `NoGrant`, and a default route in the agent's netmap no longer makes
  such a target look routed.
- **`TailnetSite` on an Export tailnet reports its observed state.** A site on a spoke stayed
  `Advertised`/`Approved`/`Ready` = `Unknown/NotObserved` forever. It now reads the control
  server's node list like a site in Apply mode: `NotApproved` until the hub has merged the
  fragment, then `Ready`. The spoke still never approves a route, and an unreadable node list
  stays `NotObserved`.

## [0.26.0] - 2026-11-20

### Added

- **Status reason `TailnetIngress` `PolicyGranted=False/SourceTagUnknown`.** When an `allowFrom`
  `tag:` source is not declared in the live tailnet policy, that one source is left out of the
  grant while the other sources stay granted; the ingress reports `SourceTagUnknown` and
  `Ready=False` until the tag exists, instead of the policy freezing. Skipped sources are named in
  the `Tailnet` `PolicyApplied` message (`skipped undeclared source tags: …`).
- **Status reason `TailnetIngress` `TLSReady=False/TLSChainInvalid`** (`mode: http`). When the TLS
  Secret carries a `ca.crt`, the controller verifies the served leaf against it (issuer and the
  CA's name constraints). A leaf that does not verify reports `TLSChainInvalid`; the agent keeps
  serving the leaf — the check is report-only. Without `ca.crt`, no chain check runs.
- **Status reason `TailnetEgress` `TargetsReachable=False/NameUnresolved`** and per-target
  `status.targets[].reason=NameUnresolved`, distinguishing a target name that did not resolve (use
  the MagicDNS name, or grant the egress tag `:53` to the split-DNS zone) from a plain `Unreachable`
  dial failure.
- **`ReadyChanged` events.** `TailnetIngress` and `TailnetEgress` emit a `ReadyChanged` event on
  every Ready-reason transition, visible in `kubectl describe`.

### Changed

- **`kubectl get` columns.** The `READY` column now shows the Ready **reason** instead of
  `True`/`False`; `TailnetEgress` gains an `ADDRESS` column and `TailnetGateway` an `AGE` column
  (both in `-o wide`). Scripts that parsed `READY=True`/`False` must read
  `.status.conditions[?(@.type=="Ready")].status` instead. Apply the v0.26.0 CRDs
  (`task crd-upgrade`) to refresh the columns.
- **Metrics reason labels.** The exported `reason` label now covers every condition reason the
  controllers emit; previously a dozen reasons (including the TLS-backend, gateway-workload and
  spoke `HubMerged` reasons) collapsed silently to `Other`. A regression test guards the allowlist
  against drift.
- Grant rendering is now independent of the order the API server lists objects in, so two ingresses
  sharing a source tag no longer flap the policy between reconciles.

## [0.25.0] - 2026-11-18

### Added

- **Bridge names: `TailnetIngress.spec.exposes[].bridgeNames`.** An HTTP expose may serve up to
  four names outside the tailnet zone — the names a site's own DNS gives a
  [bridge](docs/how-to/legacy-bridge.md), so that LAN clients without a tailnet client dial the
  ingress by the site name and the agent still finds a matching SNI route and certificate SAN.
  Bridge names are SANs and routes only: never rendered into the hosts file, never claimed across
  CRs, never MagicDNS. Accepted names appear in `status.exposes[].bridgeNames` and `status.hosts`.
- **`Tailnet.spec.bridgeNameAllowlist`** — the admin's veto: a bridge name must be a proper
  subdomain of a listed zone and must not lie in the `ingressNameTemplate`/`ingressAliasTemplate`
  zone; otherwise `TLSReady=False/BridgeNameDenied` (new bounded reason). Empty list denies.
- Admission: `bridgeNames` require `mode: http`, are lowercase multi-label DNS names (no IP
  literals, no trailing dot), unique per expose; `bridgeNameAllowlist` entries are zones of the
  same shape (max 16).

### Changed

- The agent config and certificate name bound grows from 51 to 301 names (base + per HTTP expose
  its name, one alias and four bridge names). Ingresses without `bridgeNames` render identical
  targets and do not roll.

## [0.24.0] - 2026-11-13

### Added

- **Bridge: `TailnetEgress.spec.expose`.** Hosts on the site LAN without a tailnet client reach a
  service published on the tailnet through the site cluster. With `expose`, every target Service
  is rendered as `type: LoadBalancer` with `externalTrafficPolicy: Local` (fixed), no NodePorts and
  the given `loadBalancer.class`/`annotations`/`labels` passed through — address assignment stays
  with the cluster's LB implementation. The agent NetworkPolicy gains an `ipBlock` rule admitting
  exactly `expose.allowFrom` to the proxy listen ports. `allowFrom` is required and bounded at
  admission (canonical CIDR, no default route, at most `/16` IPv4 or `/48` IPv6); user labels may
  not set `app.kubernetes.io/*`. Status: condition `Exposed` (`AddressAssigned`, `PendingAddress`,
  `Denied`) and `status.expose.addresses`; a `False` `Exposed` blocks `Ready`.
- **`Tailnet.spec.exposeSourceAllowlist`** — the admin's veto: every `expose.allowFrom` prefix must
  lie inside one of these prefixes, otherwise the egress is rendered *without* the expose
  (ClusterIP, no `ipBlock`) and reports `Exposed=False/Denied`. Empty denies all; shrinking the
  list closes running bridges on the next reconcile.
- How-to [Bridge: let a legacy network reach the tailnet](docs/how-to/legacy-bridge.md) with the
  two-sided consent model, DNS/firewall hand-offs, the security properties and their limits
  (client-address preservation), the proxy-box fallback for sites without a cluster and why a NAT
  subnet router is the wrong tool. Example `deploy/examples/tailnetegress-bridge.yaml`.

### Fixed

- A **MagicDNS-named egress target** (e.g. the name of a `TailnetIngress` in another cluster) no
  longer waits for a `/32` route it can never get: `status.targets[].route` is empty, `present`
  is true, and the target's `Ready` hinges on reachability only. A missing grant on the far
  ingress now shows as `TargetsReachable=False/Unreachable` instead of a standing
  `RoutesGranted=False/RoutesMissing`.

### Changed

- Egress target Services carry an explicit `type: ClusterIP` (API default; no behavioural change).

### Security

- Go 1.26.11 (GO-2026-6859, `net/http` MaxBytesReader header race). The module and the CI test
  image now require 1.26.11; the scan is clean.

## [0.23.1] - 2026-11-08

### Security

- `golang.org/x/net` 0.62.0 (CVE-2026-78661). The v0.23.0 image carries the affected version and
  failed the release audit; it is not accepted for use. Use v0.23.1.

## [0.23.0] - 2026-11-08

### Changed

- **`TailnetIngress` nodes keep their identity across Pod restarts.** The agent stores its `tsnet`
  state in a Secret of the ingress namespace (`ingress-<name>-state-<hash>`), written through a
  ServiceAccount, Role and RoleBinding named `ingress-<name>` that the operator renders per CR; the
  pre-auth key is reusable and non-ephemeral. A restarted Pod is the same Headscale node with the
  same tailnet IP. A changed tag, server or hostname is a new identity: new Secret, fresh
  registration, the previous node deleted by the operator; deleting the CR deletes its node. On
  upgrade every ingress rolls once; operator and agent images must move together (an older agent
  ignores `TS_STATE_SECRET`). The `tailnet-operator-workloads` ClusterRole gains `get`/`create`/`patch` on
  `serviceaccounts`, `roles` and `rolebindings`. Egress agents stay ephemeral.
- A spoke (`policy.mode: Export`) reads the live policy with its working API key and reports
  `PolicyApplied=True/HubMerged` (with `status.policy.appliedHash`) once the hub carries every
  exported tag, route approver and grant, `False/HubPending` listing what is still missing, and
  the former `False/Export` only while the control server is not readable.
- *Upgrade and roll back* documents pinning `agentImage` separately so an operator bump does not
  roll agents; *Compatibility* names the releases that require new agent images.

### Security

- `github.com/klauspost/compress` 1.20.2 (GO-2026-6865, reachable through `tsnet` and the metrics
  registry).

## [0.22.3] - 2026-10-31

### Fixed

- The `TailnetGateway` StatefulSet carries its `tsunaro.io/template-sha256` annotation from
  creation, so the first reconcile no longer rewrites the Pod template. Before, a create-time
  admission mutation of the template (sysctls, pull policy, sidecars) left the running Pod one
  revision behind with `WorkloadCurrent=False/PodTemplateStale` and nothing to clear it. Gateways
  created by earlier releases already carry the annotation after their first rewrite.

### Changed

- The Kind gateway fixture, the `TailnetGateway` example and the gateway how-to pin Tailscale
  1.104.4 and CoreDNS 1.15.0 (previously 1.102.4 and 1.14.x); the fixture passes with both images.

## [0.22.2] - 2026-10-30

### Fixed

- The `TailnetGateway` PodDisruptionBudget now sets `maxUnavailable: 1` instead of
  `minAvailable: 1`. With a single replica the old budget forbade every voluntary eviction and
  stalled node drains until the PDB was patched by hand. Gateways created by earlier releases keep
  their recorded PDB until recreated with `deletionPolicy: Delete`.

### Changed

- `Tailnet.status.spokes[].fetchedAt` is described as the time the fetched hash last changed, not a
  heartbeat; `SpokeReachable` and `tailnet_spoke_reachable` report every reconcile. The how-to
  *Connect a second cluster* shows the hub reaching the spoke API server through a `TailnetEgress`
  (section 2a) instead of a directly reachable endpoint.

## [0.22.1] - 2026-10-27

### Added

- Chart `networkPolicy.spokePeers`, `networkPolicy.spokeCIDRs` and `networkPolicy.spokePorts`
  (default `[443, 6443]`): with `networkPolicy.enabled` the operator's NetworkPolicy /
  CiliumNetworkPolicy now has a rule for the `Tailnet.spec.policy.spokes[]` fetch — the egress
  agent pod a spoke API server is reached through (label peers on its listen port) or the spoke
  API address itself. Both default to empty, so existing renders are unchanged; before, a hub with
  isolation enabled needed a hand-maintained extra rule and otherwise reported
  `SpokeReachable=False/Unreachable`.

## [0.22.0] - 2026-10-26

### Added

- `Tailnet.spec.policy.spokes[]`: the hub pulls a spoke's exported policy fragment from the
  spoke cluster itself, through a kubeconfig Secret (`kubeconfigSecretRef`) scoped to that one
  ConfigMap, instead of waiting for the fragment to be committed into the hub repository. Each
  fetch is validated like a committed fragment and additionally bounded by the spoke's
  `tagPatterns` (default `tag:*-<spoke>-*`) and `routeAllowlist`. `approval: Auto` (default)
  merges every valid fetch; `Manual` keeps the last approved fragment merged, publishes a changed
  fetch as `<spoke>-policy-fragment-pending` with `status.spokes[].pendingDelta`, and adopts it
  once the Tailnet carries `tsunaro.io/approve-spoke.<spoke>: <pendingHash>` — until then the hub
  merges approved ∩ fetched, so a spoke's removals land without approval and its additions wait.
  An unreachable spoke, a forbidden read or an invalid fetch keeps the last approved fragment.
  New: Tailnet condition `SpokesReady` and printer column `SPOKES`, `status.spokes[]` with
  `SpokeReachable` / `SpokeFragmentValid` / `SpokeFragmentApproved`, events `SpokeFragmentAdopted`
  and `SpokeFragmentApproved`, gauges `tailnet_spoke_reachable`, `tailnet_spoke_fragment_valid`,
  `tailnet_spoke_fragment_pending`, alerts `TailnetSpokeUnreachable`, `TailnetSpokeFragmentInvalid`,
  `TailnetSpokeApprovalPending`, dashboard row "Spokes", example
  `deploy/examples/tailnet-hub-spokes.yaml`.
- Chart `policy.fragmentReader`: on a spoke, renders the ServiceAccount, a Role limited to
  `get/list/watch` on the named fragment ConfigMaps, the RoleBinding and a token Secret
  `<release>-fragment-reader-token` from which the hub's spoke kubeconfig is built.

### Changed

- The spoke's `PolicyApplied=False/Export` message now names both ways the hub can take the
  fragment (`policy.spokes` pull or a committed `fragmentConfigMaps` entry).
- The Headscale test matrix row 0.29.3 is now 0.29.6 (Tier 1 binaries, the kind image pinned by
  digest, the projection runner's fixture). 0.29.4–0.29.6 change nothing the operator depends on
  (release notes: rejected policies no longer pass the filter, re-authentication after key expiry,
  long-poll shutdown for deleted nodes, Go 1.27.3 / x/net security fixes); the capability matrix
  stays `0.29.x`.

### Security

- Hub `policy.fragmentConfigMaps`: a fragment is now validated against the hub's limits before
  it is merged, not only for unexpected top-level blocks — tag owners must come from the hub's
  `policy.tagOwners`, route approvers from the fragment's own tags or `policy.routeApprovers`,
  grant sources from its own tags or `policy.ingressSourceAllowlist`, destinations are own tags or
  canonical CIDRs, ports `tcp:<n>` only, and nothing may touch `spec.reservedNetworks`. A fragment
  that breaks a limit fails the render closed with `PolicyRendered=False/FragmentInvalid` naming
  the ConfigMap and the offending path.
- Agent pre-auth keys are expired on Headscale when they are superseded (half-life rotation,
  changed tag or server) and when their `TailnetEgress`/`TailnetIngress` is deleted. The authkey
  Secret records the key's Headscale ID (`tsunaro.io/authkey-id`); a finalizer `tsunaro.io/authkey`
  performs the delete-time expiry best-effort — an unreachable Headscale never blocks the delete.
  The operator gains `patch` on `tailnetegresses` and `tailnetingresses` for that finalizer; keys
  minted by earlier releases carry no ID and age out at their own expiry as before.

## [0.21.1] - 2026-10-22

### Security

- SBOM and provenance attestations are uploaded to the public Rekor transparency log, and the
  post-publication audit (`hack/audit-image.sh`) now requires log evidence for the signature and
  every attestation instead of passing `--insecure-ignore-tlog`. Image and chart signatures were
  already logged by the CI publisher; plain `cosign verify` / `verify-attestation` therefore work
  without the flag from this release on. Attestations of earlier releases remain unlogged.

## [0.21.0] - 2026-10-22

### Added

- Docs: [Connect a second cluster](docs/how-to/second-cluster.md) — hub and spokes on one Headscale
  in one walk-through (per-cluster names, exported fragments, grants between clusters, one DNS zone
  per cluster, repository layout); [Limitations](docs/reference/limitations.md) — the functional
  boundaries in one table per area, each checked against the code.

### Changed

- `Tailnet` condition `SplitDNS` is verified instead of permanently `Unknown/CannotVerify`. The
  agent exposes the split-DNS routes of its netmap on the health port (`/dns`); the operator reads
  them from one running ingress or egress agent of the Tailnet and compares the zone from
  `dns.ingressNameTemplate` with the `loadBalancerIP` of every bound `TailnetGateway`:
  `True/Configured`, `False/Missing` (zone absent), `False/Mismatch` (other resolver). `CannotVerify`
  remains only while no gateway or no online agent binds the Tailnet. Agents of the previous image
  answer `/dns` with 404 and keep `CannotVerify` until rolled.
- `Tailnet.spec.apiUrl` no longer participates in the HTTP ingress agent identity. Agents dial
  `server`, never `apiUrl`, so switching the operator's API endpoint (for example `http` → `https`)
  keeps every agent running. One-time effect: the first upgrade to this version re-rolls the HTTP
  ingress agents once, together with the image rollout that upgrade performs anyway.

### Removed

- `TailnetGateway.spec.adoption` (types `GatewayAdoption`/`GatewayAdoptionObject`, their CEL rules
  and the internal `PlanAdoption` planner). The field was never wired to a controller — every
  reconcile path refused a gateway that set it — and the hand-built routers it was meant to take over
  are gone; all known gateways are fresh. The operator is fresh-only by design; a lost state Secret
  or receipt is a new node ([no adoption](docs/reference/gateway.md#no-adoption)). CRD upgrade: a
  stored object that set the field loses it on the next write and, since the field blocked
  bootstrap, starts its fresh bootstrap afterwards — none is known to exist.

### Security

- Go 1.26.10: `govulncheck` reported the reachable `crypto/x509` advisory GO-2026-6809 against
  Go 1.26.9. The module and the CI test image now require 1.26.10; the scan is clean again.

### Fixed

- Gateway bootstrap survives status and metadata writes on the Gateway and Tailnet CRs. The mint
  guard and the `-auth-receipt` record (now format 2) pin UID, generation and spec, not
  `resourceVersion`: the Tailnet controller re-rendering the policy for the new gateway's tags used
  to land inside the mint window and strand the set in `Ready=False/FreshBlocked`. A gateway already
  stranded that way is still cleared the documented way (`deletionPolicy: Delete`, delete, recreate).
  [Gateway reference](docs/reference/gateway.md#minimal-fresh-lifecycle)

### Documentation

- Ephemeral agent identity spelled out: a restarted agent is a new node with a new tailnet IP, names
  are the stable handle, records carry a 30 s TTL ([Limitations](docs/reference/limitations.md),
  [Troubleshooting](docs/how-to/troubleshooting.md#clients-time-out-right-after-an-agent-restart),
  [Model](docs/explanation/model.md)).

## [0.20.0] - 2026-10-19

### Added

- `TailnetEgress`/`TailnetIngress` report `Registered=False/WorkloadBlocked` with the admission
  message when the agent pod is refused (LimitRange, ResourceQuota, PodSecurity), instead of the
  generic "no online node yet". [Agent resources](docs/how-to/install-operator.md#namespaces-with-a-limitrange)
  shows how to clear it.
- Chart value `headscale.caConfigMapRef` mounts a PEM bundle from a ConfigMap and sets
  `SSL_CERT_DIR`, so an `https://` `apiUrl` signed by a site CA verifies next to the public
  roots. No Go change: Go merges `SSL_CERT_DIR` with `SSL_CERT_FILE`. Unset, the Deployment is
  byte-identical to before. [Prepare Headscale § API over TLS](docs/how-to/install-headscale.md#api-over-tls)
  explains the Headscale side; the security model names the clear-text hop that `http://` leaves.
- Docs: [Architecture by scenario](docs/explanation/architecture.md) — a diagram per scenario
  (egress, ingress, HTTPS ingress, gateway, policy and key flow) and a table of every object a CR
  creates; [Reach the Kubernetes API over the tailnet](docs/how-to/kubernetes-api.md); the
  documentation index opens with what the operator lets you do.
- Second-cluster policy without hand-copied grants: `policy.mode: Export` renders a spoke's own
  tagOwners, route approvals and grants into a fragment ConfigMap, and the hub's
  `policy.fragmentConfigMaps` merges reviewed fragments after its base and own CRs (base and hub win,
  fragments only add; a non-additive block is `FragmentInvalid`, a missing fragment is
  `FragmentMissing` — both fail the render closed). New reasons `Export`, `FragmentMissing`,
  `FragmentInvalid`. [Policy § Second cluster](docs/how-to/policy.md#second-cluster-export-on-the-spoke-merge-on-the-hub).

### Fixed

- An ownerRef-less operator ConfigMap (hosts, rendered or fragment — e.g. left behind when a Tailnet
  is re-created) is now re-adopted instead of refused forever: the guard recognises our own
  `tsunaro.io/role` label on a ConfigMap with no controller and takes it back over on the next
  reconcile. A ConfigMap controlled by another resource, or without that label, stays refused and now
  surfaces as a `ConfigMapNotOwned` warning event instead of an operator log line only.

## [0.19.0] - 2026-10-19

### Changed

- Gateway bootstrap no longer freezes the *content* of its sources: between the first Create and
  the completion receipt the writer re-checks the Gateway/Tailnet snapshots and the hosts
  ConfigMap's identity (UID, liveness), not its `resourceVersion` or the TailnetEgress revisions.
  Agents registering during the bootstrap (which rewrite the hosts file) therefore no longer turn
  the mint into `Ready=False/FreshBlocked`; the live DNS and route reconcilers converge the zone
  and routes after completion, as they already did for every later change.

### Fixed

- Gateway teardown of a bootstrap that stopped halfway (no `<gateway>-fresh` receipt) now removes
  the children that bootstrap wrote — ServiceAccount, Role, RoleBinding, Services,
  PodDisruptionBudget, `-coredns` ConfigMap and StatefulSet — by the operator's own
  `tsunaro.io/gateway-uid` label, each with a UID precondition. Previously only the state/auth
  Secrets and receipts went, and the leftovers blocked every further attempt until deleted by
  hand. Unlabelled objects, even under the gateway's names, are still never touched.

### Docs

- `how-to/gateway.md`: *Cloud load-balancer controllers* (`service.loadBalancerClass` when a cloud
  controller manager would claim the gateway's LoadBalancer Service) and *Replace a hand-built
  gateway* (side-by-side bootstrap, resolver flips, retiring the old router with immediate route
  failover).
- `how-to/ingress-tcp.md`, `how-to/ingress-https.md`: *Tailnet without a policy writer (spoke
  cluster)* — pin `spec.tag`/`hostname` and declare `tagOwners` + grant in the hub base policy;
  cross-referenced from `how-to/policy.md`.
- Gateway reference and FreshBlocked runbook state the recovery path for a partial bootstrap
  (`deletionPolicy: Delete`, delete, recreate).

### Removed

- The `docs/{INSTALL,USAGE,SECURITY,COMPATIBILITY}.md` redirect stubs, as announced in 0.17.0 and
  0.18.0; the Diátaxis pages under `docs/how-to`, `docs/reference` and `docs/explanation` are the
  only locations.

## [0.18.0] - 2026-10-17

### Added

- Chart: the operator Deployment sets `GOMEMLIMIT` from its own `resources.limits.memory` through
  the Downward API, so the Go runtime collects before the cgroup limit instead of being OOM-killed
  at it. Asserted in `test/chart`.

### Changed

- Chart: default operator `resources.limits.memory` 128Mi → 192Mi (requests unchanged). Operators
  with a few dozen CRs settled a few MiB below the old limit. The agent default block is unchanged;
  its comment states that tenant LimitRanges must admit these values.
- Docs, examples and test fixtures use RFC 2606/5737 names and addresses throughout
  (`corp.example`, `partner.example`, `prod-1.tailnet.example.internal`, `198.51.100.0/24`, …).
  The gateway reference drops the "Verified platforms" table; `compatibility.md` lists
  `linux/amd64` and `linux/arm64`, and the preflight note states that the image is multi-arch.
- Docs describe the `TailnetGateway` as the operator-managed router and resolver; "bring your own
  resolver" ([Serve DNS names with CoreDNS](docs/how-to/dns-coredns.md#serve-the-file)) remains a
  documented option. `TailnetSite.spec.advertisedBy` is described as "any tagged router" — CRD
  description only, no schema change.

### Known issues

- Ingress agents take a new tailnet identity on every restart (new IP, stale client DNS until the
  30 s record TTL expires); tracked as issue `6929f01`.

The `docs/{INSTALL,USAGE,SECURITY,COMPATIBILITY}.md` redirect stubs are removed in 0.19.0, as
announced in 0.17.0.

## [0.17.0] - 2026-10-16

### Changed

- Docs restructured along [Diátaxis](https://diataxis.fr/): `docs/tutorials` (getting started),
  `docs/how-to` (one task per page, split from `INSTALL.md`/`USAGE.md`), `docs/reference`
  (generated `crds.md` and `values.md` via `task docs`, `rbac.md`, `compatibility.md`, `gateway.md`,
  curated `metrics.md`/`alerts.md`/`reasons.md`), `docs/explanation` (`model.md`,
  `security-model.md`), `docs/operations` (keys, state and backup, validation). `docs/OPERATIONS.md`
  keeps the alert runbooks under unchanged anchors (alert `runbook_url`s stay valid). The README CRD
  field tables moved to `docs/reference/crds.md`. `docs/{INSTALL,USAGE,SECURITY,COMPATIBILITY}.md`
  remain as redirect stubs and are removed in the release after next. Documentation is licensed
  CC BY 4.0 (`docs/LICENSE`); the code stays Apache-2.0.
- `deploy/examples/*.yaml`: comments wrapped to 72 columns and their `USAGE §`/`INSTALL §`/README
  pointers replaced by the Diátaxis how-to pages. The YAML documents are unchanged.

## [0.16.0] - 2026-10-14

### Added

- Chart: `networkPolicy.cilium.headscalePeers` and `networkPolicy.headscaleCIDRs` may now coexist
  under `provider: cilium`. The template adds a `toCIDR` egress for `headscaleCIDRs` on
  `headscalePorts`, so a cluster whose Headscale control plane lives outside the cluster
  (shared/spoke clusters) is covered by the chart's own CiliumNetworkPolicy and no longer needs a
  side-car CNP. A fail guard rejects `provider: cilium` with both blocks empty. Default values keep
  the in-cluster label peer and `headscaleCIDRs: []`, so existing hub clusters render byte-identical
  specs on upgrade — verified in `test/chart`.

### Fixed

- Gateway metrics stay observable across an operator restart. `Metrics.Observe` is now called on
  every reconcile (not only when the status actually changed), so after a fresh Prometheus registry
  the `tailnet_resource_ready{kind="TailnetGateway",…}` and `tailnet_resource_condition{…}` gauges
  reappear without waiting for the next real status event. Observe is idempotent under the Metrics
  mutex, and suspended gateways still withdraw their series. Covered by the unit test
  `TestGatewayMetricsSurviveRestart` and the envtest subtest
  `TestGatewayFreshWriter/metrics survive operator restart in fresh path` (both red before, green
  after).

## [0.15.1] - 2026-10-14

### Changed

- `TailnetGateway.spec.routes.lan[]` accepts up to 128 prefixes (was 32), so a single gateway can
  advertise a LAN plus the dozens of single-host site routes a corporate fabric fans out, without
  route aggregation the Headscale policy forbids.

## [0.15.0] - 2026-10-14

### Added

- `TailnetGateway.spec.dns.extraZones[]` is rendered: each zone becomes a CoreDNS `hosts … { fallthrough }`
  + `cache 30` + `forward . <upstreams>` block next to the strict primary zone, for legacy networks whose
  internal resolvers carry authoritative overrides. Hosts-source names inside an extra zone are written
  to a third `-coredns` ConfigMap key `hosts` (live-reconciled and fingerprint-excluded like `zone.db`)
  and answered locally (A/AAAA); everything else, including non-address types for a known name, is
  forwarded — the documented weaker hosts+forward contract, opted into per zone. The renderer enforces
  non-overlapping zones, 1–8 unique canonical unicast upstreams and never the gateway's LB IP. A
  Gateway without extra zones renders byte-identical to 0.14.x (same keys, content hash and Pod
  template), so upgrading does not touch its ConfigMap or serial. `task test-gateway-dns` covers the
  rendered block against real CoreDNS 1.14.6 (local override, forward, NXDOMAIN, TXT fallthrough,
  hosts reload without restart, strict primary zone).

### Changed

- Alert `runbook_url` annotations point to `docs/OPERATIONS.md#monitoring-*`; USAGE §10–14 (keys, diagnosis,
  upgrade, state and backup, validation, alert runbooks) moved there unchanged.

### Documentation

- `TailnetGateway` is documented end to end: README model bullet, field table and status row; INSTALL §7a
  (prerequisites, order, afterwards); USAGE §9b worked example (gateway, LB pool, iBGP, split-DNS, cluster
  CoreDNS forward, `TailnetSite`, checks, change classes, fields the writer rejects). `deploy/examples/tailnetgateway.yaml`
  is that manifest with `suspend: true`; gateway.md drops its planning-phase wording.
- `docs/README.md` indexes every page with reading paths by role; USAGE §12a lists what the operator
  persists, what must be backed up and what happens while the operator is down.
- The chart README's permissions paragraph describes the shipped RBAC (no CR spec writes, gateway `patch`
  only for the teardown finalizer) instead of a planned DNS claim history; stale `0.7.1` version pins
  updated; the gateway is described by its scope (fresh-only, no adoption, IPv4) rather than as
  "experimental".

## [0.14.2] - 2026-10-13

### Added

- `networkPolicy.provider: cilium` renders an egress-only `CiliumNetworkPolicy` (`toEntities: kube-apiserver`,
  label peers, no CIDRs) in place of the ipBlock-based NetworkPolicy; `kubernetes` stays the default.

- `TailnetGateway` conditions are exported through `tailnet_resource_ready`/`tailnet_resource_condition`
  (suspended gateways are withdrawn), and the chart alert `TailnetGatewayFreshBlocked` (warning, 5 min)
  pages when the fresh writer blocks — follow-up to the 2026-10-07 expired-key incident (Issue `cdcfb19`).

### Changed

- `task e2e-full` runs the CI gate (`hack/ci-test.sh`) followed by every Tier-2 kind suite; the
  dev shell now ships `govulncheck`, and `hack/ci-test.sh`/`hack/e2e-kind.sh` honour a pre-set
  `GOTOOLCHAIN` (CI keeps `local`). No runtime change.

## [0.14.1] - 2026-10-13

### Fixed

- `TailnetSite`: an exit node's default routes (`0.0.0.0/0`, `::/0`) no longer count as an
  `UnmanagedOverlap` — they offer the internet, not a subnet. Before, every site on a tailnet
  with an exit node reported `Unmanaged` and `TailnetUnmanagedRouteOverlap` fired after 30 min.
- Metrics: `Ready` with reason `RouteConflict` is exported as such instead of `Other`.
- `PolicyRendered` names blocked sites (`site/<name>`) in its skipped list wording.

## [0.14.0] - 2026-10-12

### Added

- `TailnetSite` (cluster-scoped): declare a remote network — branch `/24`, management range or a
  single host as `/32` — advertised by routers identified **by tag** (`advertisedBy.tags`, default
  `policy.routeApprovers`). The policy controller appends `autoApprovers.routes` for the prefixes,
  the existing replay approves them on every node carrying an advertiser tag (including a hand-built
  router in another cluster), and the site reports `Advertised`, `Approved`, `Ready` from the node
  list. Grants are not rendered: who may reach a site stays in the base policy.
- `Tailnet.spec.reservedNetworks[]`: address space no site may overlap (node prefix, each
  cluster's LAN/pod/service/LB ranges). The pure registry `internal/routes.Build` blocks a site that
  overlaps a reserved network (`RouteConflict/OverlapsReserved`) or an **older** site
  (`OverlapsSite`; the older site is never affected), and reports — never blocks — a node without
  an advertiser tag that advertises an overlapping route (`UnmanagedOverlap`). Blocked sites are
  listed as `site/<name>` in `PolicyRendered`'s skipped inputs.
- Alerts `TailnetRouteConflict` (warning, 15 min) and `TailnetUnmanagedRouteOverlap` (info,
  30 min); dashboard row "8. Routes"; `tailnet_resource_ready`/`_condition` carry
  `kind="TailnetSite"`. Runbooks in USAGE §9a and §14. RBAC: read `tailnetsites`, write their status.
- Without `TailnetSite` CRs the rendered policy is byte-identical to before, so upgrading never
  triggers a policy write.

### Changed

- Pre-auth keys are bound to the identity they were minted for: the authkey Secret carries
  `tsunaro.io/server`, `tsunaro.io/tag` and `tsunaro.io/tailnet-uid`. A key is reused only while
  its server and effective tag match the CR; a changed server or tag mints a new key at once and the
  agent pod restarts so the node re-registers with the new identity (the tag is now a pod-template
  annotation; the Tailnet UID is recorded only). Legacy and transferred Secrets without a binding
  keep their key and are labelled in place — `TestTransferredKeysReuseCredentials` still holds.
  Upgrading rolls every agent pod once because the pod template changed.

### Fixed

- After `PolicyApplied=False/PolicyRejected` the write is retried at most every minute (was: up to
  5 min). The blocker typically clears on the Headscale side — duplicate users deleted, a
  short-lived test `src` re-registered — without any Kubernetes event, so only the retry cadence
  decides how fast the live policy catches up. Transport failures (`ApplyFailed`) keep the 5-min cap.

- Test flake `TestVirtualHostReloadFencesDelayedSNIMetrics` (cmd/agent): the metric
  snapshot could race the new generation's own byte accounting, which the HTTP
  listener records after `Conn.Write` returns. The test now closes its keep-alive
  connection and waits for the connection gauge to drop before snapshotting; the
  fencing assertion itself is unchanged. No runtime change.

## [0.13.0] - 2026-10-09

### Added

- `Tailnet` condition `UsersUnique` and gauge `tailnet_headscale_user_conflicts`
  (`status.userConflicts`): the operator lists Headscale users every reconcile
  and reports names shared by more than one user. Headscale rejects every policy
  write while such a collision exists (`multiple users found`), which used to
  surface only as `PolicyApplied=False/PolicyRejected` with a bare HTTP status;
  that message now points at `UsersUnique`. Only the count and the user IDs are
  published, never a name. The check is informational and does not block writes.
- Dashboard: row 2 gains a stacked bar chart of resources per active `Ready`
  reason, row 3 a history of egress targets in `NotApproved`.

### Changed

- `Ready=False` on `TailnetEgress` and `TailnetIngress` now repeats the reason
  and message of the first blocking condition (egress: `Registered`,
  `RoutesGranted`, `TargetsReachable`; ingress: `Registered`, `PolicyGranted`,
  `BackendsReachable`) instead of the generic `NotReady`, so the
  `TailnetResourceNotReady` alert label and the dashboard name the failure class.
  `NotReady` remains only before the first complete reconcile.
- `TailnetGateway` keeps `WorkloadCurrent` as `Unknown/Suspended`,
  `Unknown/RuntimeUnavailable` or `Unknown/TearingDown` instead of removing the
  condition; a suspended or draining gateway now shows seven conditions.
- The agent no longer defaults `AGENT_MODE` to `egress`. An unset or unknown
  value is a startup error, and the egress Deployment now sets `AGENT_MODE=egress`
  explicitly, as the ingress Deployment always did. An ingress agent that lost the
  variable used to come up silently as an egress; it now fails loudly. Upgrade
  the operator before or together with the agent image: an older operator renders
  egress Deployments without the variable, and this agent refuses to start from
  them. The chart ships both at matching versions.
- The post-publication image audit (`hack/audit-image.sh`) pins the tools the CI
  broker v1.4.1 ships: syft 1.54.1, trivy 0.75.0, and `cosign-legacy` v2.5.0 for
  every signature and attestation operation. The broker now dual-signs with
  cosign v3 (OCI referrers bundles) and the legacy tag form; the audit stays on
  the legacy binary because that is the form the registry's trust extension and
  Kyverno verify. Every `main` build since 2026-10-08 had failed at the audit's
  tool preflight after the broker upgrade; those commits were published without
  SBOM or provenance attestations. The same broker also writes `artifactType`
  (image config) and empty base-image annotations into every index descriptor;
  the audit's index contract now accepts exactly that and still rejects any
  other artifact type or key.

### Security

- Go 1.26.9 and `golang.org/x/net` v0.60.0: `govulncheck` reported ten reachable
  `net/http`, `net/textproto` and `crypto/tls` advisories (GO-2026-6603 … 6617)
  against Go 1.26.7 / x/net v0.58.0, on the agent's TLS and health paths among
  others. The module now requires Go 1.26.9, the CI test image is pinned to it,
  and the scan is clean with the fixed toolchain. The single remaining finding
  is the unfixed `x/crypto/openpgp` advisory (GO-2026-5932) in a module we
  require but never import.

### Documentation

- Gateway reference: when to set `routes.advertiseEgressTargets: false`, why
  the DNS zone's `NS`/SOA primary point at the apex itself, and that container
  images are the only mutable part of the gateway Pod template.
- `status.dnsName`/`status.hosts` are gateway-zone names rendered from the CR
  name and do not follow `spec.hostname`; `status.hostname` is the MagicDNS
  identity. INSTALL and USAGE now state that the `ingressNameTemplate` zone must
  differ from the MagicDNS `base_domain`, and the Kind rename test pins the
  invariant instead of recording it as a divergence.

## [0.12.1] - 2026-10-07

### Fixed

- A fresh `TailnetGateway` fell into permanent `Ready=False/FreshBlocked` exactly
  24 hours after creation: completed-set observation re-validated the minted
  pre-auth key's expiry (`gatewayKeyLifetime`) and rejected the spent key. While
  blocked, the live DNS reconciler (`UpdateDNSRevision`) did not run, so the
  gateway's zone kept stale agent addresses after ingress restarts. Expiry is now
  enforced only on the bootstrap paths (mint, record write, record recovery);
  observation of a set with a completion receipt still binds Secret name, UID,
  resourceVersion, key ID and the recorded expiry value, but no longer compares
  that value against the clock. No re-mint, no Headscale write, no CRD change.

## [0.12.0] - 2026-10-07

### Release notes

The generated ingress agent is now named `ingress-<CR name>` (Deployment and
NetworkPolicy), matching its Headscale host. A `TailnetIngress` may therefore share
its name with a user workload in the same namespace; before, such a CR stopped with
`HTTPTransitionBlocked`. On upgrade the operator drains and deletes the legacy
Deployment and NetworkPolicy named like the CR (only if the CR controls them; a
foreign object of that name is left alone) before the new agent starts, so every
ingress restarts once (`Ready=False/WorkloadMigrating`, normally under a minute).
Pod labels, ConfigMap, Secrets and the Headscale node identity are unchanged.

A TLS Secret that cert-manager issued for this CR's own Certificate name and that
nothing owns any more (the leftover of a deleted CR) is taken over instead of
blocking the new CR with `TLSSecretConflict`.

The `DNS` printer column of `TailnetIngress` is replaced by `HOSTS`
(`status.hosts`), the names the agent actually serves: HTTP expose names and
aliases, or the node name for L4-only ingresses. `status.dnsName` stays the node's
identity and first certificate name; it is not a route once every HTTP expose has a
`dnsLabel`. A request to a certificate name without a route now completes the TLS
handshake instead of ending in an alert and gets `308` to the only served host or
`404` listing the served hosts (SNI and `Host` must still agree; unknown names are
still rejected).

`monitoring.podMonitor.scrapeFrom` (NetworkPolicy peers) is passed to the operator as
`AGENT_SCRAPE_PEERS` and adds one ingress rule on the agents' health/metrics port to
every generated ingress and egress NetworkPolicy, replacing site-owned,
CNI-specific policies for Prometheus. Default: none.

### Added

- `TailnetIngress.status.hosts` and the `HOSTS` printer column (replaces `DNS`).
- `TailnetGateway` condition `ServiceReady` (`True/LoadBalancerAssigned`,
  `False/LBPending`); `Ready` does not wait for it.
- Event `GatewayTeardownFinished` when a gateway teardown releases its finalizer.
- Chart value `monitoring.podMonitor.scrapeFrom`, env `AGENT_SCRAPE_PEERS`.

### Changed

- Ingress agent Deployment and NetworkPolicy are named `ingress-<CR>`; the legacy
  objects are retired automatically (`WorkloadMigrating`, `WorkloadMigrationBlocked`).
- Orphaned cert-manager TLS Secrets of the same Certificate name are adopted.
- The agent answers certificate names without a route with 308/404 instead of a TLS alert.

## [0.11.0] - 2026-10-06

### Release notes

A `TailnetGateway` static DNS record can now be a CNAME inside the same zone:
`dns.staticRecords[]` admits an optional `target` FQDN as a mutually exclusive
alternative to `address`. The target must lie within `dns.zone` (equal to the
zone or ending in `.<zone>`) and must differ from the record's own FQDN. The
rendered Corefile also enables the CoreDNS `prometheus :9153` listener and a
global `reload` plugin so that Corefile changes land without a Pod restart,
and the tailscale sidecar is now started with `TS_ENABLE_METRICS=true` on the
existing `TS_LOCAL_ADDR_PORT` (tcp/8080). The default chart's `PodMonitor`
scrapes both ports. The completion receipt remains format 3; the Pod template
and the derived `Corefile` are now reconciled live, keyed off the operator-
written `tsunaro.io/template-sha256` annotation on the `StatefulSet`
(StatefulSet fields outside the template, like `replicas`, `selector`,
`serviceName` and `updateStrategy`, are still bound). Existing fresh gateways
upgrade in place. A v0.10.0 completion receipt stores the `StatefulSet` and
`Corefile` digests under the old rule; on the first reconcile after upgrade the
operator recognises the old rule, re-verifies the whole retained set and rewrites
the immutable `-fresh` receipt to the new digests. The rewrite is crash-safe
through a transient `-fresh-next` staging `ConfigMap`: if the operator dies
between deleting and recreating `-fresh`, the next reconcile recovers from the
stage instead of minting a new identity. Afterwards the operator (idempotently)
rewrites the Pod template with the new metrics env/port; the running Pod picks up
the new `Corefile` via `reload 1s`, and you delete `Pod <name>-0` once to also
roll the sidecar onto `TS_ENABLE_METRICS`. A format-1/2 receipt still reports
`IdentityChanged` and must be recreated.
No CRD, RBAC or chart contract change beyond the additive `target` field.

### Added

- `GatewayStaticRecord.target`: mutually exclusive with `address`, admits an
  FQDN inside the same `dns.zone` and renders a CNAME in `zone.db`. CRD CEL
  rejects both-set, neither-set, out-of-zone and self-FQDN targets at admission.
- Operator metrics coverage for `TailnetGateway` pods: Tailscale sidecar
  Prometheus endpoint on tcp/8080 (`TS_ENABLE_METRICS=true`), CoreDNS
  Prometheus endpoint on tcp/9153, both scraped by the default `PodMonitor`.

### Changed

- The completion receipt no longer binds the `StatefulSet` Pod template or the
  derived `Corefile`; both are reconciled live. Template drift is tracked
  through a `tsunaro.io/template-sha256` annotation on the `StatefulSet`
  (annotation-keyed CAS), `Corefile` drift through the existing
  `tsunaro.io/dns-content-sha256` annotation on the `-coredns` `ConfigMap`.
  `WorkloadCurrent` now reads `pod.labels[controller-revision-hash]` against
  `sts.Status.UpdateRevision` instead of comparing container images.
- A v0.10.0 (format-3) completion receipt is migrated to the new digest rule in
  place on the first reconcile, via a crash-safe `-fresh-next` staging ConfigMap;
  no gateway identity is reminted. Teardown also removes a leftover `-fresh-next`.

## [0.10.0] - 2026-10-06

### Release notes

A running fresh `TailnetGateway` now reconciles its route set and LoadBalancer pool
labels: changes to `routes.lan`, `routes.advertiseEgressTargets`, `service.tailnetLBCIDR`,
the targets of the Tailnet's `TailnetEgress` objects and `service.poolLabels` reach the
StatefulSet template (`TS_ROUTES`) and the Service without reporting `IdentityChanged`.
The Pod is never restarted (`OnDelete`); `WorkloadCurrent=False/PodTemplateStale` names
the routes it does not advertise yet, and `Ready` binds to the running Pod's own
`TS_ROUTES`. With an operator-owned policy, every gateway's tags and advertised routes
are merged into `tagOwners`/`autoApprovers.routes`, so `RoutesInSync` turns `True/Approved`
without a manual `headscale nodes approve-routes`. The completion receipt is now format 3;
gateways with a format-1 or format-2 receipt report `IdentityChanged` and must be deleted
(`spec.deletionPolicy: Delete`) and recreated. The CRD remains experimental; `spec.suspend`
still defaults to `true`. No CRD, RBAC or chart contract change (Services and StatefulSets
already carry `update`).

### Added

- With an operator-owned policy (`policy.baseConfigMap` set; `Apply` writes and replays approvals, `DryRun` only renders), every fresh
  `TailnetGateway` of the Tailnet contributes its tags to `tagOwners` and its advertised
  routes (LAN, `tailnetLBCIDR`, egress host routes) to `autoApprovers.routes`, approved for
  the gateway's own tags. The existing route-approval replay therefore approves gateway
  routes without a manual `headscale nodes approve-routes`. Gateway create, change and
  delete trigger a re-render. Base `autoApprovers` entries stay and are merged by union.

- A running fresh `TailnetGateway` now follows `routes.lan`, `routes.advertiseEgressTargets`,
  `service.tailnetLBCIDR` and the targets of the Tailnet's `TailnetEgress` objects into
  `TS_ROUTES` of the StatefulSet template, and `service.poolLabels` onto the LoadBalancer
  Service. The Pod is never restarted (`OnDelete`); `WorkloadCurrent=False/PodTemplateStale`
  names the routes it does not advertise yet. New reasons `ServiceUpdateBlocked` and
  `ServiceUpdateConflict`. The policy controller plans the same routes from the spec.

### Changed

- The `TailnetGateway` completion receipt is now format 3: routes, `tailnetLBCIDR` and
  `poolLabels` are no longer pinned, and `Ready` binds to the running Pod's own
  `TS_ROUTES`. Gateways with a format-1 or format-2 receipt report `IdentityChanged`;
  delete (`deletionPolicy: Delete`) and recreate them.
- `TailnetGateway` `RoutesInSync` now reports `True/Approved` or `False/NotApproved`
  (missing prefixes named) for a Ready fresh gateway instead of
  `Unknown/ExternallyManaged`. It is read-only.

## [0.9.0] - 2026-10-06

### Release notes

A completed fresh `TailnetGateway` now tolerates spec updates: the completion
receipt (format 2) pins identity fields only, `image`/`dns.image` flow into the
StatefulSet template without a Pod restart (`WorkloadCurrent` reports staleness),
and a changed identity field reports `Ready=False/IdentityChanged`. The operator
Role gains `update` on `statefulsets`. Gateways created by 0.8.0 or earlier carry a
format-1 receipt and must be deleted (`spec.deletionPolicy: Delete`) and recreated.
The CRD remains experimental; `spec.suspend` still defaults to `true`.

### Changed

- The `TailnetGateway` completion receipt is now format 2 and pins identity fields
  instead of generations and full spec hashes. `deletionPolicy`, `suspend` (including
  a suspend/resume round trip), `dns.staticRecords`, `dns.wildcardAddress`, container
  images and Tailnet fields other than `server` and `dns.hostsConfigMap` no longer
  block a running gateway. A changed identity field reports
  `Ready=False/IdentityChanged` instead of `FreshBlocked`. Gateways created by 0.8.0
  or earlier must be deleted (`deletionPolicy: Delete`) and recreated.
- The operator Role gains `update` on `statefulsets` (operator namespace only).
  The StatefulSet digest in the receipt now excludes container images.

### Added

- `image` and `dns.image` changes are written into the StatefulSet Pod template.
  The `OnDelete` strategy is kept, so the operator never restarts the Pod; the new
  `WorkloadCurrent` condition reports `PodCurrent` or `PodTemplateStale` (delete
  Pod `<gateway>-0` to apply).
- Teardown completion is logged at `info` level with the gateway name and outcome.

## [0.8.0] - 2026-10-05

### Release notes

Experimental fresh-only `TailnetGateway` continues from 0.7.1 with two steps toward
production use: an explicit teardown contract and a live DNS reconcile. The
`TailnetGateway` CRD remains experimental; `spec.suspend` still defaults to `true`
and existing gateways are not adopted. Gateways rendered by 0.7.x carry no DNS CAS
annotations and permanently report `DNSReady=False/DNSUpdateBlocked`; migrate by
deleting with `spec.deletionPolicy: Delete` and recreating.

### Added

- Live DNS reconcile for a fresh `TailnetGateway`: once the completion receipt is
  verified, the controller re-renders the derived `-coredns` ConfigMap from the
  Tailnet hosts source on every reconcile, advancing the SOA serial only on
  semantic change and writing with a resourceVersion CAS. The initial render
  carries the `tsunaro.io/dns-serial` and `tsunaro.io/dns-content-sha256`
  annotations; `zone.db` is excluded from the completion fingerprint while
  `Corefile` and every other key remain digest-bound. The `DNSReady` condition
  reports `DNSInSync`, `DNSUpdateBlocked` or `DNSUpdateConflict` and is
  independent of `Ready`. Gateways rendered by 0.7.x carry no annotations and
  permanently report `DNSUpdateBlocked` until deleted and recreated with
  `deletionPolicy: Delete`.
- `TailnetGateway.spec.deletionPolicy: Delete` tears down the operator-created fresh
  resources on CR deletion: StatefulSet first, then the Headscale node and the minted
  bootstrap key, then the receipt children by recorded UID and the state/auth Secrets
  and receipts last. Every delete is UID-preconditioned; foreign objects or Headscale
  errors block with `Ready=False/TeardownBlocked` and nothing further is removed.
  Switching back to `Retain` releases the finalizer. `Retain` stays the default and
  still deletes nothing.

### Changed

- Chart RBAC: namespace-local `delete` on StatefulSets, PodDisruptionBudgets,
  ServiceAccounts, Roles and RoleBindings, and `patch` on `tailnetgateways` for the
  teardown finalizer.

### Fixed

- Headscale client: expire pre-auth keys by numeric ID as Headscale 0.26+ requires;
  the previous `key` field was silently ignored and expired nothing.

## [0.7.1] - 2026-10-05

### Fixed

- Isolate fixed DNS Service IPs from automatic LoadBalancer Service ClusterIP allocation
  in the Gateway API test fixture. A deterministic regression checks that separation;
  production reconciliation and provenance checks are unchanged.

### Release notes

This release includes the experimental fresh-only Gateway described in 0.7.0 below.
All experimental limits remain unchanged. The v0.7.0 tag is retained, but its failed
release build published no image or chart; use 0.7.1 for installation.

## [0.7.0] - 2026-10-05

### Added

- **Experimental, fresh-only `TailnetGateway`** for a persistent IPv4 kernel subnet router
  with a local authoritative DNS snapshot. `spec.suspend` defaults to `true`; explicit
  `false` enables create-only reconciliation. Existing gateways are never adopted.
- Independently retained State/auth/child provenance, exclusive resource creation and
  runtime Ready checks against the persistent state and online Headscale identity.
  Partial or uncertain creation is retained and blocked, not reminted or repaired.
- Namespace-local `get/create` for StatefulSets, PDBs, ServiceAccounts, Roles and
  RoleBindings. No new update/delete, escalation or binding grants for these resources.
- Real Kubernetes API tests and a controller-driven Kind proof with Headscale 0.29.3,
  Tailscale 1.102.4 and CoreDNS 1.14.6 on Linux amd64: fresh TCP /32 forwarding and local
  UDP/TCP DNS before and after StatefulSet Pod recreation, retaining node/IP/State UID.
  Backend socket-source checks distinguish forwarding from native Kubernetes reachability.
  Route absence before approval/after revocation is not packet-level ACL-denial evidence.

### Experimental limits

Deliberately no adoption, IPv6, update or rollback path. Spec/generation changes and
expired bootstrap keys keep blocking reconciliation.

In detail: no adoption, IPv6 writer, dynamic DNS/route updates, rollback/compensating cleanup, automatic key renewal, arbitrary topology proof, arm64 runtime or live deployment. Initial DNS stays at serial 1 and is never reset/reapplied. Expired auth blocks observation even if a retained router remains running. Spec/generation changes, including suspend/resume, invalidate completion evidence; general resume/lifecycle support is not implemented. Suspension freezes reconciliation, not the running workload. The immutable receipts are privileged Kubernetes trust anchors, not signatures or a transaction. No CR-deletion/GC execution proof is claimed.

Without update/delete permissions for the new workload and RBAC resources, a created
Gateway is effectively immutable. Even an API-admitted spec change invalidates its
completion receipt and blocks reconciliation; the controller cannot update or replace
the retained runtime.

Ready proves bounded bootstrap/runtime health, not route approval, LoadBalancer allocation,
DNS queries or cluster DNS forwarding. The Kind fixture invokes the production reconciler
in-process; it does not prove a separately deployed operator or leader failover. Deployment
compatibility on Talos/Cilium remains unverified. Keep an existing gateway and its state,
routes and split DNS untouched; this release is not a cutover or migration mechanism.
See the [gateway reference](docs/reference/gateway.md) for prerequisites and evidence bounds.

## [0.6.0] - 2026-10-03

### Added

- Virtual hosts: a `TailnetIngress` may publish several `mode: http` exposes behind one node. Each
  expose gets its own DNS name (`spec.exposes[].dnsLabel`, rendered through
  `Tailnet.spec.dns.ingressNameTemplate`); at most one HTTP expose may omit the label. The agent
  terminates TLS on a single certificate covering every name, routes by SNI, and requires the HTTP
  `Host` to equal the SNI. Resolved names appear in `status.exposes[].dnsName`.
- Optional short alias per HTTP expose (`spec.exposes[].alias`) rendered from
  `Tailnet.spec.dns.ingressAliasTemplate`. The alias must resolve in the same DNS zone as
  `ingressNameTemplate`; it becomes an extra certificate SAN and SNI route, reported in
  `status.exposes[].dnsAliases`.
- DNS names and egress aliases are arbitrated oldest-owner-wins across one Tailnet. A younger CR that
  claims a name already held by an older one reports `Ready=False/DNSNameConflict` and is not
  published, replacing the previous lexical hosts-file de-duplication.
- Chart `agent.resources` defaults for ingress and egress: requests CPU `10m` and memory `32Mi`,
  memory limit `128Mi`, no CPU limit. Precedence selects one whole block:
  CR `spec.resources` > `Tailnet.spec.proxy.resources` > chart default, without per-key merging.
  `agent.resources: null` disables the chart fallback; `{}` retains Helm's merged defaults.
  Direct binary runs without `AGENT_RESOURCES` retain the zero default.

### Changed

- Upgrading to v0.6.0 retires every existing HTTP ingress agent once, including single-expose
  v1 and v2 ingresses, because the resolved TLS-source marker is absent. The operator scales the
  Deployment to zero and waits for its Pods to disappear before installing the current configuration.
  All exposes on that CR are briefly interrupted; L4-only ingresses do not use this HTTP barrier.
- Agents that inherit the new defaults restart once per CR with `Recreate` when their effective
  resources change. Ephemeral nodes re-register; expect a brief interruption. Higher-tier overrides
  are preserved.

## [0.5.1] - 2026-10-02

### Fixed

- HTTP ingress no longer negotiates gzip or decompresses backend responses on the client's behalf.
  Stored object bytes, content-encoding metadata and explicit client `Accept-Encoding` are preserved.

## [0.5.0] - 2026-10-02

### Added

- Verified HTTP-ingress backend TLS through `exposes[].backend.tls`: explicit SNI/verification name
  and namespace-local CA ConfigMap key, TLS 1.2 minimum, no system-root or plaintext fallback.
  Backend readiness requires a fresh verified handshake and matching projected trust.
- HTTP expose `timeouts.request` and `timeouts.backendRequest`, with explicit `0s` to disable each
  timer. Omission preserves unlimited whole-response duration and the 30-second backend-header wait.
- Agent configuration envelope v2 and `http-v2` Pod protocol annotation for extended ingresses.
  Older agents reject it; new agents retain legacy L4 and v1 HTTP support.

### Changed

- Backend CA updates replace transports and close idle connections without interrupting established
  streams. Missing or invalid projected trust blocks new backend traffic and readiness.

## [0.4.0] - 2026-10-02

### Changed

- Product name: **Tsunaro**. Go module `tsunaro.io/tailnet-operator`. Chart name, image repository
  and binary names are unchanged.
- **Breaking:** API group `tailnet.this-is-fine.io` → `tsunaro.io`; annotation/label keys become
  `tsunaro.io/<key>`; the leader Lease is `tailnet-operator.tsunaro.io`. There is no conversion:
  install the new CRDs, re-create the CRs under the new group, then delete the old CRDs.
- Agent containers use a read-only root filesystem and no longer mount a ServiceAccount token.
- Headscale error bodies are withheld from logs, Events and status because they can echo credentials.

### Added

- Helm chart (`charts/tailnet-operator`) with generated standalone manifests under `deploy/`,
  configurable agent image and namespace-local image-pull Secret references.
- Leader election (default on), PodDisruptionBudget for `replicas > 1`, topology spread settings.
- Optional ServiceMonitor, PodMonitor, bundled Prometheus alerts and a Grafana dashboard
  (Grafana Operator or ConfigMap).
- `TailnetIngress` HTTP mode: one `mode: http` expose on port 443 terminates TLS on the agent with a
  `kubernetes.io/tls` Secret (`spec.tls.secretName`), a cert-manager issuer (`spec.tls.issuerRef`) or
  the Tailnet-wide default (`Tailnet.spec.defaults.tls.issuerRef`). SNI and Host are bound to the
  ingress DNS name; the backend receives plain HTTP; certificates reload without a restart.
  New condition `TLSReady`, status fields `tlsSecretName`, `tlsNotAfter`, `exposes[].tlsReady`.
- Metrics: per-target/per-expose state, Headscale request duration/count, policy write duration,
  `tailnet_policy_pending`, `tailnet_policy_generated`, node online/last-seen, route replay counter,
  agent connection/byte/dial families.
- RBAC: `Certificate` get/create/patch/delete; `finalizers` update on the managed CRs.
- Signed multi-arch images with SPDX SBOM and SLSA v1 provenance attestations; `govulncheck` in CI.
- `internal/migration`: library helpers for explicit child ownership transfer (not wired into the controllers).
- Security policy, RBAC reference, Renovate configuration.

## [0.3.0]

- Headscale capability preflight: conditions `HeadscaleCompatible`, `PolicyMode`, `SplitDNS`;
  `COMPAT`/`DNS` columns; optional `headscale.version` hint. File mode blocks policy writes and
  route-approval replay; bootstrap works against an empty policy database.
- **Breaking admission rules:** Kubernetes ≥ 1.31; `spec` required; non-empty ingress `allowFrom`;
  stricter names, addresses and templates; unique target/expose names and expose ports; bounded
  list sizes and lifetimes. Validate existing CRs with `task test-validation` before upgrading.

## [0.2.3]

- `ApiReachable` follows Headscale `/health` (new reason `Unhealthy`); `ApiKeyValid` follows a live
  authenticated call (new reason `Rejected`); both re-checked at least every 5 min.

## [0.2.2]

- The policy controller no longer re-reconciles on its own rendered ConfigMap write.

## [0.2.1]

- Missed `autoApprovers` approvals are replayed after every successful policy write/InSync check
  (event `RoutesApproved`). Rejected or failed policy writes retry with backoff (15 s doubling to
  5 min); `TailnetPolicyApplyErrors` therefore counts more increments per outage.

## [0.2.0]

- **Breaking:** API group `tailnet.fr0st.dev` → `tailnet.this-is-fine.io` without conversion.
- Reason `ProbeFailed`; `status.tag` and `TAG` column; ingress DNS names publish IPv4 only;
  MagicDNS name restored after a duplicate; transient `ApplyFailed` logged at info; status-only
  updates no longer re-trigger reconciles.

## [0.1.1]

- Route diagnosis is prefix-aware: a target covered by an aggregate advertised route is `Present`.

## [0.1.0]

- `Tailnet.spec.policy` (operator-owned policy, `DryRun`/`Apply`), `TailnetIngress.spec.allowFrom`,
  conditions `PolicyRendered`/`PolicyApplied`/`PolicyGranted`, reasons `PolicyPending`/`PolicyDenied`.

## [0.0.6]

- `Tailnet.spec.dns`, `TailnetEgress.spec.targets[].aliases`, `TailnetIngress.status.dnsName`,
  `Backend.namespace`.
