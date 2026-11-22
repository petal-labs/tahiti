#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly ADR=docs/adr/058-guest-helper-delivery.md
readonly GUEST=crates/tahiti-driver-k8s/src/guest.rs
readonly MANIFEST=crates/tahiti-driver-k8s/src/manifest.rs
readonly SERVICE=crates/tahiti/src/service.rs

fail() {
  printf 'guest delivery contract failed: %s\n' "$1" >&2
  exit 1
}

command -v jq >/dev/null || fail 'jq is not on PATH'

assert_contains() {
  grep -Fq -- "$2" "${ROOT_DIR}/$1" || fail "$1 does not contain $2"
}

for file in "${ADR}" "${GUEST}" crates/tahiti/src/guest.rs crates/tahiti/tests/guest_delivery.rs \
  deploy/images/guest/Containerfile; do
  [[ -f "${ROOT_DIR}/${file}" ]] || fail "missing ${file}"
done

# A leased sandbox runs exactly the guest helper on its port, with its own
# lease's bundle mounted read-only, and is never reported if any of it
# changes.
assert_contains "${GUEST}" 'pub const GUEST_PORT: u16 = 7443;'
assert_contains "${GUEST}" 'pub const GUEST_BINARY: &str = "/usr/local/bin/tahiti-guest";'
assert_contains "${GUEST}" 'const BUNDLE_MODE: u16 = 0o400;'
assert_contains "${GUEST}" '"readOnly": true'
assert_contains "${MANIFEST}" '&& runs_only_its_guest(container, labels[LEASE_LABEL].as_str())'
assert_contains "${MANIFEST}" 'if is_bundle_volume(bundle, lease)'
# The guest ingress policy admits only the service's pods to the guest port,
# and a weakened one is never repaired.
assert_contains "${GUEST}" '"policyTypes": ["Ingress"],'
assert_contains "${GUEST}" 'policy["spec"] == expected["spec"]'
assert_contains crates/tahiti-driver-k8s/src/driver.rs 'self.verify_guest_ingress().await?;'
# The service writes the bundle before the sandbox exists, refuses the
# create without it, and withdraws it inside the retried cleanup.
assert_contains "${SERVICE}" 'if self.prepare_guest(authorization, target).await.is_err() {'
assert_contains "${SERVICE}" '.withdraw(target)'
assert_contains crates/tahiti/src/guest.rs 'impl GuestDelivery for KubernetesSandboxDriver'
# The helper accepts only a bundle no one else can read or write.
assert_contains crates/tahiti-guest-channel/src/bundle.rs 'owner == 0 && group == guest_group && permissions & !0o440 == 0'
assert_contains crates/tahiti-guest-channel/src/tests.rs \
  'fn a_bundle_is_readable_only_by_the_guest_and_writable_by_no_one_else'
for test in a_leased_sandbox_runs_its_guest_helper_with_only_its_own_bundle \
  a_sandbox_whose_guest_was_changed_is_never_reported_or_reached \
  the_guest_is_reached_only_at_its_ready_sandbox_address \
  sandboxes_are_created_only_while_guest_ingress_admits_nothing_more \
  a_bundle_is_written_rotated_and_withdrawn_only_for_its_lease; do
  assert_contains crates/tahiti-driver-k8s/src/tests.rs "fn ${test}"
done
for test in no_sandbox_is_created_until_its_guest_bundle_is_delivered \
  a_pending_sandbox_has_no_guest_until_it_is_ready renewal_rotates_the_guests_credentials \
  an_ended_leases_bundle_is_withdrawn_once_its_sandbox_is_reaped; do
  assert_contains crates/tahiti/tests/guest_delivery.rs "fn ${test}"
done

# The account writes Secrets but never reads them, and the install verifier
# proves it and allows nothing else in the sandbox namespace.
assert_contains deploy/service/tahiti.yaml 'verbs: ["create", "patch", "delete"]'
# shellcheck disable=SC2016 # the checks are the script's literal text
for check in '"patch secrets -n ${NAMESPACE}"' '"list secrets -n ${NAMESPACE}"' \
  'tahiti-guest-ingress' '^tahiti-guest-[0-9a-f]{32}$'; do
  assert_contains scripts/verify-default-install.sh "${check}"
done
# The node baseline admits only the manager ranges, to only the guest port.
assert_contains deploy/node/render-sandbox-deny.sh '--manager)'
assert_contains tests/network_baseline_fixture.sh "manager exception: only the manager range reaches only the guest port"
assert_contains docs/install.md '--manager <system-node-pod-cidr>'

# The base guest image, the conformance image, and the workspace probe image
# are pinned and run the helper as its own user.
for image in deploy/images/guest/Containerfile deploy/images/guest-conformance/Containerfile \
  deploy/images/workspace-probe/Containerfile; do
  [[ -f "${ROOT_DIR}/${image}" ]] || fail "missing ${image}"
  if grep -E '^FROM' "${ROOT_DIR}/${image}" | grep -vq '@sha256:[0-9a-f]\{64\}'; then
    fail "${image} has a base that is not digest-pinned"
  fi
  assert_contains "${image}" 'COPY --from=build /src/target/release/tahiti-guest /usr/local/bin/tahiti-guest'
  assert_contains "${image}" 'USER 65532:65532'
done
assert_contains deploy/images/guest-conformance/Containerfile \
  'COPY --from=build /src/target/release/tahiti-egress-probe /usr/local/bin/tahiti-egress-probe'

# The guest passed Phase 2 conformance live in Kata, and every live client
# test drove the data plane through it.
evidence=runtime/evidence/azure-2026-11-22-guest-conformance.json
[[ -f "${ROOT_DIR}/${evidence}" ]] || fail "missing ${evidence}"
jq -e '.passed == true and ([.live_tests[] | select(.passed != true)] | length == 0)' \
  "${ROOT_DIR}/${evidence}" >/dev/null || fail 'a live guest conformance test did not pass'
jq -e '.live_tests[0].results.egress.attempts > 0
    and .live_tests[0].results.egress.attempts == .live_tests[0].results.egress.denied' \
  "${ROOT_DIR}/${evidence}" >/dev/null || fail 'an in-guest egress attempt was not denied'
for test in live_guest.rs::the_guest_helper_passes_phase_two_conformance_in_kata \
  live_service.rs::every_operation_against_the_deployed_service \
  live_test.go::TestEveryOperationAgainstTheDeployedService \
  live_workspace.rs::a_workspace_survives_replacement_on_another_kata_node; do
  jq -e --arg test "${test}" '[.live_tests[].test | endswith($test)] | any' \
    "${ROOT_DIR}/${evidence}" >/dev/null || fail "the live evidence did not run ${test}"
done
assert_contains crates/tahiti-client/tests/live_guest.rs 'async fn the_guest_helper_passes_phase_two_conformance_in_kata()'
for step in '"isolation"' '"cancellation"' '"fork_storm"' '"path_escapes"' '"egress"' '"credentials"' \
  '"ingress"' '"rotation"' '"withdrawal"'; do
  assert_contains crates/tahiti-client/tests/live_guest.rs "${step}"
done
assert_contains "${ADR}" "${evidence}"
assert_contains docs/phase2-exit-gate.md "${evidence}"
assert_contains docs/install.md 'cargo test -p tahiti-client --test live_guest -- --ignored'

assert_contains "${ADR}" 'Status: Accepted'
for adr in 012-guest-channel 017-sandbox-network-isolation-baseline 018-node-network-baseline \
  047-control-plane-service; do
  assert_contains "docs/adr/${adr}.md" 'ADR-058'
done
assert_contains docs/release-checklist.md 'adr/058-guest-helper-delivery.md'
assert_contains docs/release-blockers.md '[#177](https://github.com/petal-labs/tahiti/issues/177)'
assert_contains .github/workflows/ci.yml './tests/guest_delivery_contract.sh'
assert_contains README.md './tests/guest_delivery_contract.sh'

printf 'guest delivery contract passed\n'
