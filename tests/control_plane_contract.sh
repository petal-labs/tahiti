#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly SRC=crates/tahiti/src

fail() {
  printf 'control-plane contract failed: %s\n' "$1" >&2
  exit 1
}

assert_contains() {
  grep -Fq -- "$2" "${ROOT_DIR}/$1" || fail "$1 does not contain $2"
}

for file in "${SRC}/main.rs" "${SRC}/config.rs" "${SRC}/identity.rs" "${SRC}/http.rs" \
  "${SRC}/service.rs" "${SRC}/startup.rs" crates/tahiti/tests/service.rs \
  crates/tahiti/tests/startup.rs crates/tahiti/tests/guest_data_plane.rs \
  docs/adr/047-control-plane-service.md; do
  [[ -f "${ROOT_DIR}/${file}" ]] || fail "missing ${file}"
done

# Every caller authenticates with a client certificate over TLS 1.3 only.
assert_contains "${SRC}/server.rs" 'with_client_cert_verifier'
assert_contains "${SRC}/server.rs" 'rustls::version::TLS13'
if grep -Eq 'allow_unauthenticated|with_no_client_auth|danger' "${ROOT_DIR}/${SRC}/server.rs"; then
  fail 'the listener can accept a caller without a verified certificate'
fi
# Identity comes from the certificate's SPIFFE URI, never from a header.
assert_contains "${SRC}/identity.rs" 'spiffe://'
assert_contains "${SRC}/http.rs" 'UntrustedIdentity'
if grep -Eq 'AuthMiddleware|RequestMetadata' "${ROOT_DIR}/${SRC}"/*.rs; then
  fail 'the service accepts bearer or header identity'
fi
# The configuration is closed, and no field selects a weaker runtime.
sections="$(grep -c '^struct [A-Za-z]*Document ' "${ROOT_DIR}/${SRC}/config.rs")"
closed="$(grep -B1 '^struct [A-Za-z]*Document ' "${ROOT_DIR}/${SRC}/config.rs" | grep -c 'deny_unknown_fields')"
[[ "${sections}" -gt 0 && "${sections}" -eq "${closed}" ]] ||
  fail 'a configuration section accepts unknown fields'
if grep -Eiq 'gvisor|runsc|runc|local_development' "${ROOT_DIR}/${SRC}/config.rs" "${ROOT_DIR}/${SRC}/main.rs"; then
  fail 'the service configuration can select a non-Kata runtime'
fi
# Every operation is audited before effect; startup proves the runtime.
[[ "$(grep -c 'self.record(' "${ROOT_DIR}/${SRC}/service.rs")" -ge 9 ]] ||
  fail 'an operation is not audited before effect'
assert_contains "${SRC}/startup.rs" '.preflight()'
assert_contains crates/tahiti-driver-k8s/src/driver.rs 'pub async fn preflight'
# On Kubernetes the driver itself delivers each lease's guest bundle and
# finds its guest (ADR-058); nothing stands in for it.
assert_contains "${SRC}/main.rs" 'prepare(config, Arc::clone(&driver) as _, driver, volumes, anchor)'
if grep -q 'NoGuestHelper' "${ROOT_DIR}/${SRC}/main.rs"; then
  fail 'the deployed service runs without guest helpers'
fi
assert_contains "${SRC}/guest.rs" 'impl GuestDelivery for KubernetesSandboxDriver'

# The required negative tests exist.
for test in only_a_trusted_bound_workload_certificate_reaches_the_service \
  a_workload_can_neither_see_nor_use_another_tenants_lease \
  malformed_requests_are_refused_with_stable_redacted_envelopes \
  an_audit_outage_refuses_every_operation_before_any_effect \
  an_expired_lease_is_stale_and_reconciliation_reaps_its_sandbox; do
  assert_contains crates/tahiti/tests/service.rs "fn ${test}"
done
assert_contains crates/tahiti/tests/startup.rs 'fn the_service_starts_only_once_every_security_dependency_is_proven'

# The deployment: one hardened, digest-pinned replica, off sandbox nodes,
# with exactly the driver's API entitlements.
readonly MANIFEST=deploy/service/tahiti.yaml
for setting in 'replicas: 1' 'type: Recreate' 'runAsNonRoot: true' 'readOnlyRootFilesystem: true' \
  'allowPrivilegeEscalation: false' 'drop: ["ALL"]' 'type: RuntimeDefault' \
  'key: tahiti.dev/network-baseline' 'operator: DoesNotExist' 'image: TAHITI_IMAGE_DIGEST_REFERENCE'; do
  assert_contains "${MANIFEST}" "${setting}"
done
assert_contains deploy/service/namespace.yaml 'pod-security.kubernetes.io/enforce: restricted'
if grep -Eq 'tolerations:|hostNetwork: true|hostPID: true|privileged: true|hostPath:' "${ROOT_DIR}/${MANIFEST}"; then
  fail 'the service can run on a sandbox node or with host access'
fi
rbac_rules="$(grep -E '^\s+(resources|verbs|resourceNames):' "${ROOT_DIR}/${MANIFEST}")"
if grep -Eq '"\*"|nodes|exec|watch|escalate|bind|impersonate|"get", "list"|"list", "get"' <<<"${rbac_rules}"; then
  fail 'the service account has more than the driver and workspace volumes need'
fi
# Every RBAC rule, as resource and verbs, is exactly what the driver and the
# workspace volumes call (ADR-047, ADR-056, ADR-057, ADR-058): nothing more.
# Secrets are written, replaced, and deleted, never read.
granted_rules="$(awk '
  /^ +- apiGroups:/ { resources = "" }
  /^ +resources: \[/ { resources = $0; sub(/^ +resources: /, "", resources) }
  /^ +verbs: / && resources != "" { verbs = $0; sub(/^ +verbs: /, "", verbs); print resources " " verbs; resources = "" }
' "${ROOT_DIR}/${MANIFEST}" | sort)"
expected_rules="$(sort <<'RULES'
["jobs"] ["create", "delete"]
["networkpolicies"] ["create", "get"]
["persistentvolumeclaims"] ["get", "create", "update"]
["persistentvolumes"] ["get"]
["pods"] ["list"]
["runtimeclasses"] ["get"]
["sandboxes"] ["create", "get", "delete"]
["secrets"] ["create", "patch", "delete"]
["storageclasses"] ["get"]
RULES
)"
[[ "${granted_rules}" == "${expected_rules}" ]] ||
  fail "the service account's rules are not exactly the expected ones: ${granted_rules}"
assert_contains "${MANIFEST}" 'resourceNames: ["kata-qemu"]'
assert_contains "${MANIFEST}" 'azure.workload.identity/client-id: TAHITI_WORKLOAD_IDENTITY_CLIENT_ID'
assert_contains deploy/service/install-service.sh 'TAHITI_WORKLOAD_IDENTITY_CLIENT_ID'
assert_contains deploy/service/config.example.json '"workspace_volumes"'
# File writes and directory creation are audited with keyed path
# references (#77): the service mounts the deployment reference key.
assert_contains deploy/service/config.example.json '"files": "/var/lib/tahiti/files.jsonl"'
assert_contains deploy/service/config.example.json '"reference_key": "/etc/tahiti-reference-key/reference.key"'
assert_contains "${MANIFEST}" 'secretName: tahiti-reference-key'
assert_contains "${MANIFEST}" 'mountPath: /etc/tahiti-reference-key'
assert_contains deploy/service/install-service.sh 'Secret tahiti-reference-key needs reference.key'
# The installer's render leaves no placeholder in either manifest, and its
# placeholder check does not mistake the manifest's TAHITI_ variables for one.
placeholders="$(sed -n "s/^readonly PLACEHOLDERS='\(.*\)'$/\1/p" "${ROOT_DIR}/deploy/service/install-service.sh")"
[[ -n "${placeholders}" ]] || fail 'install-service.sh names no placeholder pattern'
for placeholder in TAHITI_STATE_NODE TAHITI_IMAGE_DIGEST_REFERENCE TAHITI_WORKLOAD_IDENTITY_CLIENT_ID; do
  grep -Eq "${placeholders}" <<<"${placeholder}" || fail "the placeholder pattern misses ${placeholder}"
done
rendered="$(sed -e 's|TAHITI_STATE_NODE|system-node|' "${ROOT_DIR}/deploy/service/state-volume.yaml"
  sed -e 's|TAHITI_IMAGE_DIGEST_REFERENCE|registry.test/tahiti@sha256:0|' \
    -e 's|TAHITI_WORKLOAD_IDENTITY_CLIENT_ID|00000000-0000-0000-0000-000000000000|' "${ROOT_DIR}/${MANIFEST}")"
if grep -Eq "${placeholders}" <<<"${rendered}"; then
  fail 'a rendered manifest still holds a placeholder'
fi
# shellcheck disable=SC2016 # the pattern is the script's own text
assert_contains deploy/service/install-service.sh '@sha256:[0-9a-f]{64}$ ]]'
assert_contains scripts/verify-default-install.sh 'pass control_plane_rbac'
assert_contains crates/tahiti-client/tests/live_service.rs 'fn every_operation_against_the_deployed_service'
assert_contains protocol/go/client/live_test.go 'func TestEveryOperationAgainstTheDeployedService'

# A cluster built from the guide served both clients through the service.
readonly EVIDENCE=runtime/evidence/azure-2026-11-20-control-plane-service.json
command -v jq >/dev/null || fail 'jq is not on PATH'
jq -e '.passed == true and ([.steps[] | select(.outcome != "passed")] | length == 0)' \
  "${ROOT_DIR}/${EVIDENCE}" >/dev/null || fail 'the deployed service validation did not pass'
for step in install_service default_install default_install_negative rust_client go_client reconciliation \
  kata_qualification red_team recovery; do
  jq -e --arg step "${step}" '[.steps[].step] | index($step) != null' "${ROOT_DIR}/${EVIDENCE}" >/dev/null ||
    fail "the deployed service validation did not run ${step}"
done
jq -e '.default_install.checks | index("control_plane_rbac") != null' "${ROOT_DIR}/${EVIDENCE}" >/dev/null ||
  fail 'the deployed service RBAC was not checked'
if grep -Fq '| B1 |' "${ROOT_DIR}/docs/release-blockers.md"; then
  fail 'B1 is still open in the register'
fi

assert_contains docs/recovery.md 'reconcile.interval_ms'
assert_contains docs/configuration.md '## Service'
assert_contains docs/release-checklist.md 'adr/047-control-plane-service.md'
assert_contains .github/workflows/ci.yml 'cargo test -p tahiti --all-targets'
assert_contains README.md './tests/control_plane_contract.sh'

printf 'control-plane contract passed\n'
