# Releasing

A release has two parts. A contributor prepares the release commit and proves it on a
workstation. A maintainer, who is a delegate of the Radicle repository, lands the commit, tags it
and publishes the release record. Nothing in this file deploys a release.

## What runs where

| Check | `task ci-local` | `task e2e-full` | `main` build | Tag build |
| --- | --- | --- | --- | --- |
| CI gate (`hack/ci-test.sh`) | yes | yes, through `task ci-local` | yes | yes |
| Packet filter tests of the flow enforcer | `TestApply` only | both | none | none |
| Tier-2 kind suites | no | yes | no | no |
| Image audit (`hack/audit-image.sh`) | no | no | warns about HIGH and CRITICAL | rejects HIGH and CRITICAL |

Only `task e2e-full` runs the kind suites and both packet filter tests. Only the CI broker builds,
signs and audits the image.

## Contributor: prepare the release

You need Linux on amd64 or arm64, Nix with the `nix-command` feature, rootless Podman and a
systemd user session that can delegate cgroups.

1. Make sure that `CHANGELOG.md` has every entry of the release under `## [Unreleased]`.
2. If the upgrade needs a step or has an effect that an operator sees, add a section to
   `docs/reference/compatibility.md`. Use the heading form `## <Topic> (vX.Y.Z)`.
3. Prepare the version:

   ```sh
   nix develop -f ./shell.nix -c task release-prepare -- X.Y.Z
   ```

   The task sets `version` and `appVersion` in the chart and dates the changelog section. It then
   regenerates `deploy/operator.yaml`, the chart `README.md` and `docs/reference/values.md`.
   `hack/docs-version.sh` sets the version in the install commands, image references and the
   release record of `README.md` and `docs/`. It refuses a version that is not greater than the current one, an existing tag, an empty
   `## [Unreleased]` section and uncommitted changes in other files. It does not commit.
4. Review the diff. Commit it with your sign-off:

   ```sh
   git commit --signoff -m "chore(release): prepare vX.Y.Z"
   ```

5. Run the complete gate on that commit, with no uncommitted change:

   ```sh
   nix develop -f ./shell.nix -c systemd-run --user --scope -p Delegate=yes -- task e2e-full
   ```

   Budget about 60 minutes. The run must end with exit code 0.
6. Propose the commit as a Radicle patch. Write in the patch that `task e2e-full` passed on it.

## Maintainer: tag and publish

1. Land the release commit on `main` as a fast-forward and push `main`. The release commit must be
   the canonical `main`.
2. Wait until the `main` build of that commit has ended with success. Do not push the tag while
   the build runs: the build would find the tag and publish the release itself.
3. Save the complete log of that build to a file outside the checkout. Then run:

   ```sh
   git fetch rad
   task release-tag-check -- X.Y.Z /absolute/path/to/main-build.log
   ```

   The check must end with exit code 0. It requires that `HEAD` is `rad/main`, that chart,
   changelog and docs name the version and that the tag does not exist. It also requires that the log names
   the commit and has the line `image audit: accepted` and no `image audit: warning` line.
4. Create an annotated tag and push it. The tag message becomes the title of the release.

   ```sh
   git tag -a vX.Y.Z -m "vX.Y.Z: <what changed, in one line>"
   git push rad tag vX.Y.Z
   ```

5. Wait until the tag build has ended with success. It publishes the image `:vX.Y.Z` and the chart
   `X.Y.Z`, signs both and attests an SBOM for each platform and the provenance. Its log must show
   `image audit: accepted`.
6. Publish the Radicle release record for the tag. The record carries the public key
   `deploy/cosign.pub`, the image digest and the chart digest.
7. The site imports a release from its release record and prepares a review bundle. The site
   repository describes that part in `deploy/RELEASE-AUTOMATION.md`.

## Rules

- **Never delete or move a tag.** If the tag build rejects the image, the version is withdrawn.
  The correction ships as the next patch version (v0.23.0 and v0.28.0 were withdrawn).
- **Correct audit findings on `main` first.** A `main` build only warns about a HIGH or CRITICAL
  finding. The tag build of the same commit rejects it. `task release-tag-check` exists for this
  difference.
- **Do not verify signatures by hand as a release step.** After publication,
  `hack/audit-image.sh` verifies the signature, the SBOM of each platform and the provenance on
  the CI broker. The site import verifies the same digests against the release key again. A
  failure in one of them stops the release.
- **Move the nixpkgs pin of `shell.nix` with the Go release of `go.mod`.** The Go of the pin must
  be at least the release that `go.mod` names. After a move, run `task chart` and
  `task e2e-full`.
