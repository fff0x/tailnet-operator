{
  # One reviewed nixpkgs snapshot, so that the generators (helm-docs) and the host tools of
  # task e2e-full are the same for every contributor. Its go_1_26 must be at least the Go release
  # of go.mod: move this pin when go.mod moves, then run task chart and task e2e-full.
  pkgs ? import (builtins.fetchTarball {
    url = "https://github.com/NixOS/nixpkgs/archive/a349d4b3ce421fa2a68b233bf13609665ebf0884.tar.gz";
    sha256 = "1xmp76sdbga06xqd9vallq5d8jscg8hsrqnfiyk6qpl2jz47a8qa";
  }) { },
}:

let
  # hack/e2e-kind.sh and hack/e2e-kind-projection.sh require exactly this release: kind.yaml pins
  # its verified default node image. Build the pinned sources with the current nixpkgs recipe. Move
  # the version, both hashes and the scripts' version check together.
  kind = pkgs.kind.overrideAttrs (old: {
    version = "0.33.0";
    src = old.src.override { hash = "sha256-exqO/KERw/SOv3dywcrm/DSHY37dfTOhQezg6Nroew0="; };
    vendorHash = "sha256-tRpylYpEGF6XqtBl7ESYlXKEEAt+Jws4x4VlUVW8SNI=";
  });

  # hack/e2e-kind-projection.sh requires Helm 4, and the CI test image (Dockerfile, stage TEST) pins
  # this release. Take the same official archive instead of the nixpkgs build. Move the version and
  # both checksums together with the Dockerfile.
  helm =
    let
      release =
        {
          x86_64-linux = {
            arch = "amd64";
            sha256 = "d1c0278d46beab79582d7e50f5b3dc206944ba8e577cde618513fd07daa53983";
          };
          aarch64-linux = {
            arch = "arm64";
            sha256 = "df31cb61680ef728f82c770e5280dd565617bee6b039d37e85c677288be4bbb0";
          };
        }
        .${pkgs.stdenv.hostPlatform.system};
    in
    pkgs.runCommand "helm-4.3.2"
      {
        src = pkgs.fetchurl {
          url = "https://get.helm.sh/helm-v4.3.2-linux-${release.arch}.tar.gz";
          inherit (release) sha256;
        };
      }
      ''
        mkdir -p $out/bin
        tar -xzf $src -C $out/bin --strip-components=1 linux-${release.arch}/helm
      '';
in
pkgs.mkShell {
  name = "tailnet-operator";

  packages = with pkgs; [
    # Go toolchain: the release line of go.mod and the CI image (Dockerfile); move them together.
    go_1_26
    gopls
    gotools # goimports

    # Kubernetes + local testing
    kubectl
    kustomize
    kind # pinned above; task e2e-kind / e2e-full
    go-task
    helm # pinned above; the chart tasks and the kind runners
    helm-docs
    kubeconform
    jq # Portable dashboard JSON validation (also available in the CI broker)
    curl
    sqlite # Offline route fixtures for the real Headscale integration tests
    govulncheck # a run of hack/ci-test.sh on the host; task ci-local has the scanner the CI image pins
    iproute2 # hack/enforce-nft-test.sh: TestForwardedConnections needs the ip command (task e2e-full)
  ];

  # tsnet phones home to log.tailscale.com by default; keep the dev shell quiet too.
  TS_NO_LOGS_NO_SUPPORT = "1";

  shellHook = ''
    echo "tailnet-operator dev shell — $(go version 2>/dev/null | cut -d' ' -f3)"
  '';
}
