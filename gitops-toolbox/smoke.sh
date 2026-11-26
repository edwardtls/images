#!/usr/bin/env bash
set -euo pipefail
test "$(id -u)" -ne 0
oc version --client
kubectl version --client
argocd version --client
argocd-prod version --client
helm version --short
kustomize version
kubeseal --version
vault version
git --version
ssh -V
jq --version
yq --version
shellcheck --version
kubeconform -v
skopeo --version
sops --version
age --version
age-keygen --version

work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
helm create "$work/chart" >/dev/null
helm template smoke "$work/chart" | yq -e 'select(.kind == "Deployment") | .metadata.name' >/dev/null
printf 'configMapGenerator:\n- name: smoke\n  literals: [ready=true]\n' > "$work/kustomization.yaml"
kustomize build "$work" | yq -e '.data.ready == "true"' >/dev/null
