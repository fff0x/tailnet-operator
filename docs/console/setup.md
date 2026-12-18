---
title: "Set up the console"
weight: 10
description: "Register an OIDC client, enable the console and access management with the chart, publish it with a TailnetIngress, and admit it in the network policy."
---

Steps 1 to 3 give a read-only console; [Access management](#access-management) adds the writes.

## 1. Register a client at the identity provider

Create a confidential OIDC client with the authorization code flow and PKCE (S256). The redirect
URI is `<console.url>/auth/callback`. The console requests the scopes in `console.oidc.scopes`
(default `openid profile email groups`) and reads the `groups` claim from the ID token; when the ID
token has no `groups` claim, it asks the UserInfo endpoint once. The issuer must have a certificate
from a public CA: the image carries the public roots only.

The console reads the issuer's discovery document at the first sign-in and checks two things:

- `authorization_endpoint`, `token_endpoint` and `jwks_uri` are absolute `https://` URLs, and
  `userinfo_endpoint` too when the document names it. They may be on another host than the issuer.
- The ID token is signed with RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384 or ES512.
  Of these the console accepts the ones in `id_token_signing_alg_values_supported`; a document
  without this field means RS256. The console does not accept EdDSA, HS256 or `none`.

Otherwise the sign-in answers "Sign-in unavailable" (503), and the console log names the field.

Store the client secret in the operator namespace:

```sh
kubectl -n tailnet-system create secret generic console-oidc --from-literal=clientSecret='<secret>'
```

## 2. Enable the console

```yaml
console:
  enabled: true
  url: https://console.tail.example.internal   # = the ingress name below
  oidc:
    issuer: https://id.example.com
    clientID: tsunaro-console
    clientSecretRef: {name: console-oidc}
    adminGroup: tailnet-operator
    userGroup: tailnet-intern                  # empty: every signed-in person is a user
```

Rendering fails while `url`, `issuer`, `clientID`, `clientSecretRef.name` or `adminGroup` is empty,
when `url` or `issuer` is not `https://`, or when `url` has a path. The chart adds a Deployment, a Service on port 8080, a
ServiceAccount and a ClusterRole with `get`, `list` and `watch` on `tailnets`, `tailnetingresses`,
`tailnetegresses`, `tailnetsites` and `tailnetgrants`, all named `<name>-console`. The console has no access to
Secrets or ConfigMaps; the client secret reaches it as an environment variable from the Secret.

The chart also turns on the operator's console API: port 8082 on every operator replica, the
Service `<name>-console-api` and a ClusterRole of the same name that lets the operator create
`TokenReviews`. The API speaks TLS; the operator writes its certificate into the Secret
`<name>-console-api-tls` and the CA the console trusts into the ConfigMap `<name>-console-api-ca`,
both in its own namespace, in the first minutes after the install. Until then the console's pages
lack the data from Headscale. See [Console API](reference.md#console-api).

With `networkPolicy.enabled`, set `console.networkPolicy.idpCIDRs` to the addresses of the identity
provider; rendering fails without them. See [Network policy](#network-policy).

## 3. Publish it on the tailnet

The console serves plain HTTP and expects TLS in front of it. Use a `TailnetIngress` in `mode: http`
([`deploy/examples/console-ingress.yaml`](https://app.radicle.xyz/nodes/seed.this-is-fine.io/rad:z46fGxuhyvDV57psA8s6Q6PdHJrsX/tree/deploy/examples/console-ingress.yaml)):

```yaml
apiVersion: tsunaro.io/v1alpha1
kind: TailnetIngress
metadata: {name: console, namespace: tailnet-system}
spec:
  tailnetRef: {name: corp}
  allowFrom: [group:tailnet-operator, group:tailnet-intern]
  tls:
    issuerRef: {name: tailnet-ca, kind: ClusterIssuer}
  exposes:
    - name: console
      mode: http
      port: 443
      backend: {service: tailnet-operator-console, port: 8080}
```

Set `console.url` to `https://` plus the `status.dnsName` of that ingress. `allowFrom` decides who
reaches the sign-in page; the groups decide what a signed-in person may see.

## Access management

```yaml
console:
  accessManagement:
    enabled: true
    fourEyes: false          # true: a second admin approves every new grant and extension
    retentionDays: 30        # 0: delete nothing; see "Observed changes and cleanup"
    requestLimits:           # for requests made as a user; 0 switches a limit off
      open: 15               # per person: requests that wait for a decision
      per15Minutes: 3        # per person: requests made within 15 minutes
      openTotal: 150         # over everybody: requests that wait for a decision
      per15MinutesTotal: 30  # over everybody: requests made within 15 minutes
    audit:
      size: 1Gi              # never rotated; one change is about 1 KiB
      storageClassName: ""   # empty: the cluster's default
      existingClaim: ""      # for example a restored volume
```

The chart then adds, in the release namespace:

- `create`, `update` and `patch` on `tailnetgrants`, `get`, `list`, `watch` and `create` on
  `tailnetaccessrequests`, and `update` and `patch` on their status to the ClusterRole
  `<name>-console`; `delete` on both kinds only with `retentionDays` above 0;
- the PersistentVolumeClaim `<name>-console-audit` (`ReadWriteOnce`), mounted at
  `/var/lib/tsunaro-console`, and `fsGroup: 65532` for the pod;
- the ConfigMap `<name>-console-audit`, rendered without data, and a Role with `get`, `update` and
  `patch` on exactly that ConfigMap;
- the console's metrics on port 8081 (`metrics`) of the Service `<name>-console`, and with
  `monitoring.serviceMonitor.enabled` a ServiceMonitor `<name>-console` (see [Metrics](reference.md#metrics));
- `CONSOLE_API_ACTIONS=true` for the operator and, for the changes it then carries out on an
  admin's behalf, `patch` on `tailnets` (the approve annotation and the record of spoke keys) and
  `delete` on `pods` in its namespace. The console itself gains no right for them, see
  [Release spoke fragments and restart gateways](spokes-gateways.md#rights). A spoke decides
  separately whether the hub may restart its gateways
  (`policy.fragmentReader.restartGateways`).

Access requests are objects of the cluster-scoped kind `TailnetAccessRequest` (`tnar`). Helm does
not upgrade CRDs: apply the new CRD before the upgrade that enables access management, see
[Upgrade](../how-to/upgrade-rollback.md).

The volume and the ConfigMap carry `helm.sh/resource-policy: keep`: `helm uninstall` leaves them.
The ConfigMap also carries `helm.toolkit.fluxcd.io/driftDetection: disabled`, so a Flux
HelmRelease does not reset the data the console writes. The console still has one replica; the
volume needs no `ReadWriteMany`.

## Network policy

With `networkPolicy.enabled`, the chart renders `<name>-console` for the selected provider:

- `kubernetes`: ingress on TCP/8080 from `console.networkPolicy.ingressPeers` (default: pods
  `app.kubernetes.io/name: tailnet-ingress` in the release namespace, the agent of the console's
  ingress); egress to `networkPolicy.dnsPeers`, `networkPolicy.kubeAPICIDRs` on `kubeAPIPorts`,
  the operator pods on TCP/8082, and `console.networkPolicy.idpCIDRs` on `idpPorts` (default 443).
  The operator's own NetworkPolicy admits the console on TCP/8082. With access management, the
  console also admits `networkPolicy.metricsPeers` on TCP/8081.
- `cilium`: ingress on TCP/8080 from `ingressPeers`, translated to `fromEndpoints` (an `ipBlock`
  peer fails the rendering), and from the node (`host`) for the kubelet's probes; egress to
  `kube-apiserver`, DNS, the operator pods on TCP/8082 and `toCIDR` for the identity provider. The
  operator's CiliumNetworkPolicy then gets an ingress section too: the console on TCP/8082, and
  everybody on metrics (8080) and health (8081). With access management the console admits
  everybody on its metrics (TCP/8081). `networkPolicy.metricsPeers` is not applied there.

When the console's `TailnetIngress` lives in another namespace, add a `namespaceSelector` to
`ingressPeers`.
