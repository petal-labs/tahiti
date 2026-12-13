#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly CHART="${ROOT_DIR}/deploy/helm/tahiti"

fail() {
  printf 'Helm chart contract failed: %s\n' "$1" >&2
  exit 1
}

assert_file() {
  [[ -f "${ROOT_DIR}/$1" ]] || fail "missing $1"
}

assert_contains() {
  grep -Fq -- "$2" "${ROOT_DIR}/$1" || fail "$1 does not contain $2"
}

for file in \
  deploy/helm/tahiti/Chart.yaml \
  deploy/helm/tahiti/values.yaml \
  deploy/helm/tahiti/README.md \
  deploy/helm/tahiti/files/admission.yaml \
  deploy/helm/tahiti/templates/_helpers.tpl \
  deploy/helm/tahiti/templates/namespaces.yaml \
  deploy/helm/tahiti/templates/admission.yaml \
  deploy/helm/tahiti/templates/rbac.yaml \
  deploy/helm/tahiti/templates/networkpolicy.yaml \
  deploy/helm/tahiti/templates/storage.yaml \
  deploy/helm/tahiti/templates/configmap.yaml \
  deploy/helm/tahiti/templates/service.yaml \
  deploy/helm/tahiti/templates/deployment.yaml \
  deploy/helm/tahiti/templates/NOTES.txt \
  scripts/dev-up.sh \
  docs/quickstart.md; do
  assert_file "${file}"
done

# Admission policies bundled in the chart stay byte-identical to deploy/service/admission.yaml.
cmp -s "${ROOT_DIR}/deploy/service/admission.yaml" "${CHART}/files/admission.yaml" ||
  fail 'deploy/helm/tahiti/files/admission.yaml differs from deploy/service/admission.yaml'

# Digest-pinning and Kata-only guards are enforced in templates.
assert_contains deploy/helm/tahiti/templates/_helpers.tpl 'define "tahiti.requireDigest"'
assert_contains deploy/helm/tahiti/templates/_helpers.tpl '@sha256:[0-9a-f]{64}$'
assert_contains deploy/helm/tahiti/templates/_helpers.tpl 'define "tahiti.requireKata"'
assert_contains deploy/helm/tahiti/templates/deployment.yaml 'include "tahiti.requireDigest" .Values.image.reference'
assert_contains deploy/helm/tahiti/templates/configmap.yaml 'include "tahiti.requireDigest"'

# Deployment hardening invariants match deploy/service/tahiti.yaml.
for setting in 'replicas: 1' 'type: Recreate' 'runAsNonRoot: true' 'readOnlyRootFilesystem: true' \
  'allowPrivilegeEscalation: false' 'drop: ["ALL"]' 'type: RuntimeDefault' \
  'key: tahiti.dev/network-baseline' 'operator: DoesNotExist' \
  '"/usr/local/bin/tahiti"'; do
  assert_contains deploy/helm/tahiti/templates/deployment.yaml "${setting}"
done

# No Azure-specific annotations or cloud bindings exist in the chart.
if grep -R -Eiq 'azure\.workload\.identity|azure\.com|keyvault|blob\.core\.windows' "${CHART}"; then
  fail 'Helm chart contains cloud-specific Azure bindings'
fi

# Canonical TLS secret key names (server.crt, server.key, client-ca.crt) match
# across Helm values, chart README, configmap, raw installer example, and docs (#219).
assert_contains deploy/helm/tahiti/values.yaml 'server.crt, server.key, client-ca.crt'
assert_contains deploy/helm/tahiti/README.md '--from-file=server.crt=server.crt'
assert_contains deploy/helm/tahiti/README.md '--from-file=server.key=server.key'
assert_contains deploy/helm/tahiti/README.md '--from-file=client-ca.crt=client-ca.crt'
assert_contains deploy/helm/tahiti/templates/configmap.yaml '"/etc/tahiti-tls/server.crt"'
assert_contains deploy/helm/tahiti/templates/configmap.yaml '"/etc/tahiti-tls/server.key"'
assert_contains deploy/helm/tahiti/templates/configmap.yaml '"/etc/tahiti-tls/client-ca.crt"'
assert_contains deploy/service/config.example.json '"/etc/tahiti-tls/server.crt"'
assert_contains deploy/service/config.example.json '"/etc/tahiti-tls/server.key"'
assert_contains deploy/service/config.example.json '"/etc/tahiti-tls/client-ca.crt"'
assert_contains deploy/service/install-service.sh 'has("server.crt") and has("server.key")'
assert_contains docs/deployment.md '`server.crt`, `server.key`, `client-ca.crt`'
assert_contains docs/operations.md '`server.crt`, `server.key`'

# When helm is available (e.g. GitHub Actions ubuntu-24.04), validate rendering
# and verify tag images and non-Kata runtimes are rejected.
if command -v helm >/dev/null 2>&1; then
  work="$(mktemp -d)"
  trap 'rm -rf "${work}"' EXIT

  cat >"${work}/valid.yaml" <<'YAML'
image:
  reference: ghcr.io/petal-labs/tahiti@sha256:0000000000000000000000000000000000000000000000000000000000000000
config:
  allowedImages:
    - ghcr.io/petal-labs/tahiti-guest@sha256:1111111111111111111111111111111111111111111111111111111111111111
  identities:
    - principal: spiffe://cluster.local/ns/agents/sa/runner
      tenant: acme
      workspace: prod
      run: run-1
YAML

  helm lint "${CHART}" -f "${work}/valid.yaml" >/dev/null ||
    fail 'helm lint failed on valid values'
  rendered="$(helm template tahiti "${CHART}" -f "${work}/valid.yaml")" ||
    fail 'helm template failed on valid values'
  grep -Fq 'ValidatingAdmissionPolicy' <<<"${rendered}" ||
    fail 'rendered chart does not include ADR-060 ValidatingAdmissionPolicy'
  grep -Fq 'pod-security.kubernetes.io/enforce: restricted' <<<"${rendered}" ||
    fail 'rendered chart does not enforce restricted PSS on tahiti-system'
  for expected in \
    'mountPath: /etc/tahiti-tls' \
    'secretName: tahiti-tls' \
    '"certificate_chain": "/etc/tahiti-tls/server.crt"' \
    '"private_key": "/etc/tahiti-tls/server.key"' \
    '"client_ca": "/etc/tahiti-tls/client-ca.crt"'; do
    grep -Fq -- "${expected}" <<<"${rendered}" ||
      fail "rendered chart is missing expected TLS mount/config entry: ${expected}"
  done

  if helm template tahiti "${CHART}" -f "${work}/valid.yaml" \
    --set 'image.reference=ghcr.io/petal-labs/tahiti:latest' >/dev/null 2>&1; then
    fail 'Helm chart accepted a tag image reference'
  fi
  if helm template tahiti "${CHART}" -f "${work}/valid.yaml" \
    --set 'runtimeClassName=runc' >/dev/null 2>&1; then
    fail 'Helm chart accepted a non-Kata runtimeClassName'
  fi
fi

printf 'Helm chart contract passed\n'
