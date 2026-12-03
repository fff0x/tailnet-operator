#!/usr/bin/env bash
# Portable CI checks; the broker supplies Helm and kubeconform, not Go or Task.
set -euo pipefail
cd "$(dirname "$0")/.."
chart=charts/tailnet-operator
bash hack/dashboard-lint.sh
helm lint --strict "$chart"
for version in 1.31.0 1.36.0; do
  helm template tailnet-operator "$chart" --namespace tailnet-system --kube-version "$version" |
    kubeconform -kubernetes-version "$version" -strict -ignore-missing-schemas -summary
  helm template tailnet-operator "$chart" --namespace chart-test --kube-version "$version" -f "$chart/ci/full-values.yaml" |
    kubeconform -kubernetes-version "$version" -strict -ignore-missing-schemas -summary
  helm template tailnet-operator "$chart" --namespace chart-test --kube-version "$version" \
    --set monitoring.serviceMonitor.enabled=true --set monitoring.podMonitor.enabled=true \
    --set monitoring.rules.enabled=true --set monitoring.dashboard.enabled=true |
    kubeconform -kubernetes-version "$version" -strict -ignore-missing-schemas -summary
done
# The admission policy without a writer would refuse every grant: the chart must not render it.
if out=$(helm template tailnet-operator "$chart" --namespace chart-test --set admissionPolicy.enabled=true 2>&1); then
  echo 'admissionPolicy.enabled=true without a writer rendered' >&2
  exit 1
elif [[ "$out" != *'admissionPolicy.enabled=true needs a writer'* ]]; then
  echo "unexpected failure for admissionPolicy without a writer: $out" >&2
  exit 1
fi
helm template tailnet-operator "$chart" --namespace chart-test --kube-version 1.31.0 --set admissionPolicy.enabled=true \
  --set 'admissionPolicy.serviceAccounts[0].namespace=flux-system' --set 'admissionPolicy.serviceAccounts[0].name=kustomize-controller' \
  --show-only templates/admission-policy.yaml |
  kubeconform -kubernetes-version 1.31.0 -strict -summary
# Missing Prometheus/Grafana schemas are deliberately skipped; contract tests inspect these templates.
# This gate does not prove CRD admission, live scraping or Grafana import.
for source in deploy/crds/*.yaml; do
  cmp "$source" "$chart/crds/${source##*/}"
done
# Ensure neither copy contains a stale or additional CRD.
test "$(find deploy/crds -name '*.yaml' | wc -l)" = "$(find "$chart/crds" -name '*.yaml' | wc -l)"
bash hack/deploy-gen.sh --check
