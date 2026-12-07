# Kind suite: disposable cluster tests

Two runners create a rootless kind cluster, run the tests against it and delete everything they
created. Neither touches an existing kube-context, Docker socket or host configuration.

| Runner | Tests | Typical duration |
| --- | --- | --- |
| `hack/e2e-kind.sh` | `TestInstall`, `TestLeaderFailover` | 3–4 min |
| `hack/e2e-kind-projection.sh` | `TestPodNetworkGate`, `TestFixtureCAProjection`, `TestHeadscaleHTTPS`, `TestAgentHTTPSPeer`, `TestIngressHTTP`, `TestIngressL4`; opt-in gateway gates below | About 19 min of test time and 22 min in total; full test-process budget 35 min, HTTP-only 22 min, L4-only 18 min with about 8.7 min used (setup/cleanup additional) |
| `hack/e2e-kind-projection.sh --rest-only` | `TestEgressReach`, `TestRestartNoFlap`, `TestMagicDNSRename`, `TestIngressIdentityPersists` | 26-minute test-process budget, about 10 min used; setup/cleanup additional |
| `hack/e2e-kind-projection.sh --gateway-fresh-only` | `TestGatewayFreshPod` | 14-minute test-process budget; setup/cleanup additional |

```sh
# kind must be v0.33.0 (its embedded node image is pinned in kind.yaml / kind-http.yaml)
nix-shell --run 'systemd-run --user --scope -p Delegate=yes -- bash hack/e2e-kind.sh'
nix-shell --run 'systemd-run --user --scope -p Delegate=yes -- bash hack/e2e-kind-projection.sh'
# Focused L4 acceptance; use --http-only instead for the HTTP/cert-manager path.
nix-shell --run 'systemd-run --user --scope -p Delegate=yes -- bash hack/e2e-kind-projection.sh --l4-only'
```

## Requirements

- Linux, rootless Podman (`podman info` must report rootless), kind v0.33.0, kubectl, Helm 4, Go,
  Python 3, `timeout`. The user scope needs cgroup delegation (`Delegate=yes`); the runner stops if
  kind reports it missing and never changes sysctls, services or delegation itself.
- Go builds use the populated module cache with downloads disabled (`GOMODCACHE` if it differs from
  `~/.local/state/go/pkg/mod`).
- Headscale 0.29.6 binary at `~/.cache/tailnet-operator-e2e/headscale/0.29.6/headscale-linux-<arch>`
  (SHA256-checked; copied into the fixture image, never executed on the host).
- For the projection runner: cert-manager v1.21.2 chart and images under
  `~/.cache/tailnet-operator-e2e/cert-manager/v1.21.2/immutable-ref/linux-<arch>/` —
  `chart.tgz` plus `controller.tar`, `cainjector.tar`, `webhook.tar`, `startupapicheck.tar` as OCI
  archives whose `ref.name` is the exact `repository@digest` pinned in `cert-manager-images.json`:

  ```sh
  skopeo copy --src-no-creds --preserve-digests "docker://$repository@$digest" "oci-archive:$archive:$repository@$digest"
  ```

  `python3 -B -I cert-manager-assets.py <cache-dir> <arch>` validates the cache offline.

- For `--gateway-fresh-only`, also provide `tailscale.tar` and `coredns.tar` under
  `~/.cache/tailnet-operator-e2e/gateway/v1.104.4-coredns1.15.0/immutable-ref/linux-<arch>/`.
  Use the platform manifest references from `gateway-images.json`, not its index digests:

  ```sh
  skopeo copy --src-no-creds --preserve-digests "docker://$repository@$platformDigest" \
    "oci-archive:$archive:$repository@$platformDigest"
  python3 -B -I test/e2e-kind/gateway-assets.py /absolute/cache/path amd64
  ```

  The gateway validator reuses the existing bounded OCI archive parser without
  changing the cert-manager contract. The runner imports only verified archives;
  it has no gateway image override or in-cluster download fallback.

`XDG_CACHE_HOME` and `XDG_STATE_HOME` are honoured. Evidence of each run (sanitized logs, proofs,
timings) is written under `~/.local/state/tailnet-operator/evidence/`; nothing is written into the checkout.

## Safety model

- Random cluster name, private temporary kubeconfig; every kubectl/Helm call selects that context.
- Exit and signal traps delete the owned cluster, labelled containers, local image tags and the
  temporary work directory; cleanup also runs on test failure with its own bounded context.
- `TestConfigGuard` rejects foreign contexts, remote endpoints, proxies and credential helpers; the
  runner rejects root and remote Podman.
- No credentials or raw fixture logs are printed; Headscale keys travel through captured CLI stdout
  and the Kubernetes API only. Failure diagnostics are counts, booleans and fixed categories.
- Images are pinned by digest (`kindest/node:v1.37.0`, `ghcr.io/juanfont/headscale:0.29.6`,
  cert-manager v1.21.2); the operator image is built from the checkout per run and never published.
- Fixture subprocesses are cancelled by process-group pidfd (Linux ≥ 6.9); older kernels fail closed.

## What the tests cover

**`TestInstall`** — Helm install of the local chart, CRDs established, manager ready; real Headscale
0.29.6 (SQLite, embedded DERP, no update checks or logtail) in the cluster; `HeadscaleCompatible=True`
and `PolicyApplied=True/InSync`; the live policy read over Headscale's Unix socket equals the
rendered/applied hashes and the base ACL.

**`TestLeaderFailover`** — same installer, two replicas, Lease `tailnet-operator.tsunaro.io` whose
holder identity maps to a running Pod. Deletes the leader and changes the base ACL at once; within
30 s a different leader must have rendered and applied the new policy and the Headscale CLI must
show it. Metrics are sampled per Pod through the API proxy; the survivor's error counter must be
unchanged and the new Pod's zero.

**`TestPodNetworkGate`** — the per-Pod startup gate used by every fixture Pod below. An unprivileged
init container holds the application until the host has verified a fresh network capture from that
Pod *and* its node: ownership, Pod UID, container identity, routes and the dial contract. The host
approves the exact snapshot hash with a random epoch; approvals expire 25 s after node capture and
snapshots after 30 s; the init fails closed after five minutes. The release counts only when the same gate container
then exits 0 and the application starts. The release exec may end with 0 or with 137, when the
gate container exits first and takes the exec with it; any other exec failure fails the test.

*Dial contract* (`test/internal/netproof`): the node capture must return `ENETUNREACH` for both IPv4
and IPv6 documentation addresses (no default or gateway route). A policy-selected Pod must return
`ENETUNREACH` for IPv6 and may return `timeout` for IPv4, because kindnet's embedded
kube-network-policies drops the node's ICMP unreachable reply before conntrack confirmation. This is
CNI-specific behaviour, not an isolation failure; the node capture is authoritative.

**`TestFixtureCAProjection`** — the fixture's own admission webhook (fail-closed, scoped to the
owned namespace) over HTTPS with wrong-CA rejection and recovery; a public-only immutable CA
ConfigMap mounted read-only; kubelet projection at UID/FSGroup 65532 with mode 0440; certificate
replacement, Secret removal and mismatched-pair rejection without replacing the Pod; dry-run and
real Create of an agent-shaped, scheduling-gated Pod to verify CA/init injection. The API server
runs with `--enable-aggregator-routing=true` so webhook Service resolution works on the isolated node.

**`TestHeadscaleHTTPS`** — Headscale behind the fixture CA on TCP 8443/UDP 3478; two gated probe
Pods verify hostname and chain against exactly the mounted CA (`x509.UnknownAuthorityError` for the
wrong CA, success for the right one, no restart in between).

**`TestAgentHTTPSPeer`** — the production `/tailnet-agent` binary (unchanged, source-built image)
serving an HTTP expose, and an independent tsnet peer (`/httppeer`) dialling it over the tailnet:
four HEAD requests (Tailnet IPv4 and MagicDNS × HTTP/1.1 and HTTP/2) with CA and hostname
verification, expected leaf hash, fixed backend body, correct Host/forwarding headers and spoofed
headers stripped. Allow-all policy and explicit Secrets; no reconciler.

**`TestIngressHTTP`** — the full path: real cert-manager v1.21.2 (controller, cainjector, webhook,
startup check; self-signed/CA issuers only), the operator chart, a `Tailnet` and a `mode: http`
`TailnetIngress`, managed Certificate issuance, a gated generated agent Pod, the same four peer checks,
then a forced renewal (`duration: 1h`, `renewBefore: 20m`, `Issuing` intent) — the leaf changes, the
Certificate revision advances, `TLSNotAfter` follows, and the agent Pod, container and Deployment
generation stay unchanged.

The backend-TLS phase switches that CR to the fixture's existing HTTPS Headscale Service.
It checks the `http-v2` Pod replacement, real peer HTTP/1.1 and HTTP/2, a projected CA digest change,
wrong/invalid/deleted CA rejection and recovery without another agent restart.
The existing endpoint returns 404 for the peer's fixed path; a proxy-generated 502 is a failure,
not successful upstream acceptance. No new fixture binary, listener or mode is introduced.

The virtual-host phase observes the real v2 scale-zero acknowledgement before the gated v3 replacement starts.
It checks two HTTP backends, a short alias, and HTTP/1.1 and HTTP/2 Host/SNI mismatch rejection (421).
One owned Certificate must contain the issued SAN union.

The same CR also exposes L4 TCP 8443 to the fixture's existing nonce/hash backend on 8081.
Fresh byte exchanges through tailnet IPv4 and MagicDNS bracket the HTTP checks across certificate rotation.
They also run after backend-TLS recovery and before/after virtual-host routing checks, on the same agent as HTTPS.
Per-phase `l4-coexistence-*.json` files retain every attempt, including convergence and failed observations.
This checks L4+HTTP coexistence in stable phases, not uninterrupted traffic during protocol retirement or concurrent long-lived streams.

WebSocket probes use the same plain-HTTP backend before/after certificate renewal and after the v3 virtual-host transition.
Each fresh connection verifies TLS and the expected leaf, then upgrades HTTP/1.1.
It receives a server greeting and exchanges a random nonce for its SHA256 digest.
Both tailnet IPv4 and MagicDNS must pass. The backend checks sanitized forwarding headers and bounds active upgrades, message sizes and connection lifetimes.
Evidence is retained in `websocket-*.json`. This does not test HTTP/2 extended CONNECT or an established WebSocket surviving rotation or retirement.

The `HTTPACL` phase adds a separately authenticated user, initially outside the CR's allowed group.
It probes the proven `admin` virtual host through deny → allow → deny membership changes in the operator-owned base policy.
Allowed probes require verified TLS, the expected leaf and the upstream's known 404 response under both HTTP/1.1 and HTTP/2.
The original user remains allowed as a positive control; the primary backend's stricter forwarding-header checks remain unchanged.
Each denial requires three fresh IPv4 TCP failures per requested HTTP protocol, with no accepted connection or HTTP response.
Only `timeout`, `noRoute` and `unreachable` are accepted; refused/reset/canceled, DNS/TLS errors and unknown failures are not denial evidence.
The fixture emits a fixed `dialError` category, never raw errors; its nine-field decoder rejects missing, duplicate, unknown or contradictory fields.
Native errors use typed classification. The pinned gonet wrapper additionally needs exact inner-message matching under `net.OpError{Op: "connect", Net: "tcp"}`.
Both initial denial and revocation have separate bounded convergence before each fixed sample set.
Malformed/unavailable control responses fail immediately; contradictory fixed-sample observations fail without retries.
The test requires unchanged agent/peer identities and restart counts, unchanged agent Deployment generation, and Ready ingress/policy status.
`http-acl-observations.json` retains all attempts; `http-acl-result.json` records acceptance and its limits.

**`TestIngressL4`** (`--l4-only` for a focused run) uses the real chart/reconciler, a generated L4 ingress
and two separately authenticated tsnet peers. TCP 8443 forwards to a fixed fixture backend on 8081.
A random nonce and hash response verify byte forwarding through both tailnet IPv4 and MagicDNS.
The generated agent and both peers pass the same pre-start network gates as the HTTP fixture.

One user remains allowed throughout. The other is denied, temporarily added to the allowed group,
then removed again through the operator-owned policy. Positive stages check fresh connections through both address forms.
Each negative stage requires three fresh IPv4 dials that fail with the HTTP ACL categories `timeout`, `noRoute` or
`unreachable`. Any connection, a `refused`, `reset` or `canceled` dial and any other failure fail immediately, without retries.
Only revocation has a separate bounded convergence window before these assertions; initial denial has none.
Unclassified MagicDNS failures do not count as ACL evidence. Positive controls and successful temporary access
help distinguish denial from an unusable peer/backend, but do not prove every ACL behavior.
Four revocation phases follow. Each lets the denied user reach TCP 8443, then revokes that access:

| Phase | Access | Revocation |
| --- | --- | --- |
| `isolated` | `TailnetGrant` with `expiresAt` 120 s ahead; no other rule between the two nodes | `expiresAt`; no object changes |
| `peered` | The same, after a permanent grant to TCP 9 (not exposed) that keeps the nodes peers; three fresh dials prove that this grant alone does not open 8443 | `expiresAt`; no object changes |
| `deleted` | Permanent `TailnetGrant` | The test deletes the grant |
| `group` | The user is in the `allowFrom` group | The test removes the user from the group in the base policy |

A time-bound grant must report `Granted`, then `Expired` not before `expiresAt`. In `deleted` and `group` the
test waits until `status.policy.appliedHash` of the `Tailnet` changed. After a bounded convergence three fresh
dials must be denied in every phase.

In each phase both peers hold one connection open: `/hold-l4` opens it with a first exchange and
`/hold-l4-exchange` runs one more exchange on it, with a 5 s deadline. The test exchanges on both once per second
before the revocation, for up to 5 s after the operator applied it, and for up to 5 s after the denial samples.
The allowed user's connection is the control and must never fail. The denied user's connection must work until
2 s before the revocation and must fail not later than 5 s after the denial samples; in the three phases where
the nodes stay peers the failure must not be a timeout, which shows that the agent closed the connection.
`hold-observations.json` retains every exchange with its time relative to the revocation, and `result.json`
records per phase (`revocations`) the last successful exchange, the first failed exchange, the time when the
operator had applied the revocation and the time of the denial samples.
Three runs (two `--l4-only`, one full) measured the start of the first failed exchange: `isolated` 0.7 to 1.8 s
after the revocation, as a timeout; `peered` 1.5 and 2.5 s; `deleted` 1.2 to 2.2 s; `group` 1.2 to 2.3 s. The
first run sampled `peered` at 1.4 s (success) and 6.5 s (failure) only; the one-second samples after the
revocation were added after it. The control connection had no failed exchange.

Final checks require unchanged peer/agent identities and restart counts, an unchanged agent Deployment generation,
and a Ready ingress. `probe-observations.json` retains every attempt, including convergence and failed-run observations.
Probe results expose only bounded booleans, a fixed dial-error category and fixed phase/address-kind labels, not
credentials or raw network errors. The HTTP cluster runs the kubelet with `syncFrequency: 10s`, so projected ConfigMap
and Secret updates reach running pods well inside the 90 s wait budget.

The peer helper has fixed ports and framing, bounded deadlines/concurrency, strict control JSON and no arbitrary dial mode.
It holds at most one connection; a failed exchange closes it. The backend keeps a held connection for at most 12 minutes
in one of its four slots. The test does not observe the backend end of a held connection; the agent unit tests
cover that the agent closes its backend connection with a revoked connection.
Its optional `--identity=denied` selects one fixed second hostname.
The HTTP ACL fixture combines it with `--serving-ca=cert-manager`; control-server trust remains separate and unchanged.
This runner still preloads verified cert-manager assets for L4-only mode, but that test does not install cert-manager.

Not covered here: NetworkPolicy semantics of production CNIs, DERP/STUN traffic, L4 egress/subnet routing,
published images, arm64 execution, or long-running operation.
Other gaps: DNS-specific ACL denial, immediate revocation of new connections, revocation of an established HTTP
connection or WebSocket (`mode: http`; agent unit tests only), established connections to a site target through the
gateway, a deleted client node, HTTP/2 extended CONNECT,
and long-lived WebSockets across rotation/retirement.
Bounded negative observations are not exhaustive ACL coverage.

**`TestGatewayFreshPod`** is a separate opt-in selection with real kernel Tailscale
1.104.4, CoreDNS 1.15.0 and the same gated HTTPS Headscale 0.29.6 fixture, without
an HTTP peer or agent admission webhook. The fixture drives the production reconciler
in-process against the real API and Headscale REST endpoint. The controller creates
state, mints the non-ephemeral key, persists provenance and creates the rendered
StatefulSet; Kubernetes creates and recreates its Pod. Test code supplies only
working API credentials, owned hosts input and fixture-only template overrides.
The gateway-specific startup contract admits exactly two inits and two apps, or three apps
when the third is the `flow-enforcer` container of `spec.flowEnforcement` (root, only
`NET_ADMIN`, no TUN device) on the agent image the runner loaded;
the existing single-app gate remains unchanged in shape and approval semantics.

The Linux-amd64 run verifies controller Ready, successful kernel preflight, pinned
runtime images, state-to-node public identity and advertised LAN/LB routes. A new Pod must retain
the state Secret UID, Headscale node ID and IPv4 after deleting the first Pod.
Fixture-only sysctl/fsGroup/CA/pull-policy changes and all proof limits are listed
in the [gateway reference](../../docs/reference/gateway.md#isolated-fresh-pod-bootstrap-gate).
An independent UID65532 tsnet peer dials a separate target Pod through the gateway's
explicitly approved target /32. A fresh challenge response carries the target socket's
observed source IP: it must match the gateway Pod, not the peer Pod. A native-underlay
control proves that direct Kubernetes reachability cannot satisfy this assertion.
Before approval and after revocation, the probe observes no selected route and refuses
tsnet's native fallback; this is not packet-level ACL-denial evidence.
Both before and after gateway recreation, UDP and TCP queries to its tailnet IP must
return the authoritative `app.tail.example. A 198.51.100.8` answer with the expected local
NS authority. No recursive or arbitrary-name DNS request is exposed.
After the recreation the peer holds one connection through the gateway to target port 8082
and one to port 8083, and Headscale switches to a policy without port 8082. Without flow
enforcement the connection to 8082 keeps exchanging for 15 s after a new connection to 8082
already fails: tailscaled checks a TCP connection only when it opens. The test then sets
`spec.flowEnforcement`, waits for `PodTemplateStale`, deletes the Pod and repeats the revoke on
the third Pod with the same node: the connection to 8082 must end with a TCP reset within 30 s,
the one to 8083 must keep exchanging, and no container may restart.
IPv6 routing, arbitrary subnet topologies, DNS reload, arm64 execution and adoption remain unproved.

## Offline checks

```sh
bash -n hack/e2e-kind.sh hack/e2e-kind-projection.sh && shellcheck hack/e2e-kind.sh hack/e2e-kind-projection.sh
python3 -B -I test/e2e-kind/network-gate-test.py && python3 -B -I test/e2e-kind/cert-manager-assets-test.py
python3 -B -I test/e2e-kind/gateway-assets-test.py
go test -tags=e2e_kind -count=1 ./test/e2e-kind      # cluster tests skip without a runner-owned environment
go test ./test/e2e-kind/cmd/... ./test/internal/...
```

The offline tests cover the config guard, Lease-to-Pod mapping, metrics parsing, kind/Headscale
config rendering, the certificate renewal patch, command lifecycle and the dial contract.

## Layout

| Path | What |
| --- | --- |
| `kind.yaml`, `kind-http.yaml` | cluster configs (pinned node image; the HTTP config adds aggregator routing) |
| `headscale.yaml`, `headscale-http.json` | Headscale fixture configs (HTTP / HTTPS) |
| `Dockerfile`, `Dockerfile.fixture` | operator image from the checkout; fixture image with Headscale and the helpers below |
| `cmd/netprobe`, `cmd/netgate`, `network-gate.py` | node/Pod network capture, init-container gate, host-side verifier |
| `cmd/proofverify`, `cmd/projection`, `cmd/hold`, `cmd/controlprobe`, `cmd/httppeer`, `cmd/fixture` | proof replay, projection observer, placeholder app, TLS probe, tsnet peer, fixture driver |
| `cert-manager-images.json`, `cert-manager-assets.py` | pinned cert-manager digests and the offline cache validator |
| `gateway-images.json`, `gateway-assets.py` | pinned gateway images, shared archive verification and CRI import binding |
| `cmd/gatewayprobe`, `../internal/gatewayprobe` | guarded tsnet peer/target, socket-source challenge, fixed local DNS query and strict result schema |
| `../internal/{netproof,kindfixture,isolation}` | dial contract, webhook/CA helpers, envtest safety guards |
