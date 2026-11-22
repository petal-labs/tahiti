#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly ADR=docs/adr/057-sandbox-workspace-mounts.md

fail() {
  printf 'workspace mount contract failed: %s\n' "$1" >&2
  exit 1
}

assert_contains() {
  grep -Fq -- "$2" "${ROOT_DIR}/$1" || fail "$1 does not contain $2"
}

for file in crates/tahiti/src/volumes.rs crates/tahiti/tests/workspace_mounts.rs \
  crates/tahiti-recovery/src/workspace_mount.rs "${ADR}"; do
  [[ -f "${ROOT_DIR}/${file}" ]] || fail "missing ${file}"
done

# A driver that cannot mount a workspace refuses one, never falling back to
# an ephemeral workspace.
assert_contains crates/tahiti-driver/src/leased.rs 'Box::pin(async { Err(DriverError::invalid_request()) })'
# The sandbox mounts exactly its claim, kept owned between mounts, and no
# other volume.
assert_contains crates/tahiti-driver-k8s/src/manifest.rs '"fsGroupChangePolicy": "OnRootMismatch",'
assert_contains crates/tahiti-driver-k8s/src/manifest.rs 'labels[WORKSPACE_CLAIM_LABEL].as_str(),'
# The service attaches before creating, and releases only after reaping,
# inside the manager's retried cleanup.
assert_contains crates/tahiti/src/service.rs '.create_leased_with_workspace('
assert_contains crates/tahiti/src/service.rs 'VolumeMountError::Conflict => {'
assert_contains crates/tahiti/src/service.rs 'self.driver.reap(target, observation, cancellation).await?;'
assert_contains crates/tahiti/src/service.rs 'if observation.is_none() {'
# The control plane's release is audited, and touches only its own compute.
assert_contains crates/tahiti-workspace/src/manager.rs 'if holder.as_deref() != Some(compute_id) {'
assert_contains crates/tahiti-workspace/src/manager.rs 'pub fn release('
# Production requires persistent volumes, in the sandbox namespace.
assert_contains crates/tahiti/src/main.rs 'None if driver.runtime_profile().is_production() => return Err(Failure::Volumes),'
assert_contains crates/tahiti/src/main.rs 'if disks.namespace() != namespace {'
assert_contains crates/tahiti/src/startup.rs 'if config.workspace_volumes().is_some() != volumes.is_some() {'
for test in a_sandbox_mounts_its_workspace_volume_held_by_its_lease \
  a_second_sandbox_in_one_workspace_is_a_lease_conflict \
  reconciliation_releases_the_volume_only_after_reaping_its_sandbox \
  a_failed_release_is_retried_until_it_lands volume_uncertainty_starts_no_sandbox; do
  assert_contains crates/tahiti/tests/workspace_mounts.rs "fn ${test}"
done
assert_contains crates/tahiti-driver-k8s/src/tests.rs 'fn a_sandbox_with_extra_swapped_or_missing_volumes_is_never_reported'
if grep -Eq '(print|println|eprint|eprintln|dbg)!' "${ROOT_DIR}/crates/tahiti/src/volumes.rs"; then
  fail 'the workspace volumes write to the logs'
fi

assert_contains security/recovery.json '"id": "FAULT-STORAGE-003", "category": "workspace-mount-outage", "enabled": true'
# shellcheck disable=SC2016 # the backticks are literal Markdown
assert_contains docs/recovery.md '| `FAULT-STORAGE-003` |'
# shellcheck disable=SC2016 # the backticks are literal Markdown
assert_contains docs/configuration.md '| `workspace_volumes` |'
assert_contains deploy/service/config.example.json '"workspace_volumes"'
assert_contains "${ADR}" 'Status: Accepted'
for adr in 028-encrypted-workspace-volumes 047-control-plane-service 056-azure-disk-workspace-volumes; do
  assert_contains "docs/adr/${adr}.md" 'ADR-057'
done
assert_contains .github/workflows/ci.yml './tests/workspace_mount_contract.sh'
assert_contains crates/tahiti/src/service.rs '.release_claim(authorization, key, &spec.sandbox_id);'

# A live run on AKS with Kata passed and was torn down.
readonly EVIDENCE=runtime/evidence/azure-2026-11-21-workspace-mounts.json
assert_contains "${EVIDENCE}" '"passed": true'
assert_contains "${EVIDENCE}" '"digests_identical_across_sandboxes": true'
assert_contains "${EVIDENCE}" '"resource_group_deleted": true'
assert_contains "${ADR}" "${EVIDENCE}"
assert_contains crates/tahiti-client/tests/live_workspace.rs 'fn a_workspace_survives_replacement_on_another_kata_node'
assert_contains deploy/images/workspace-probe/Containerfile 'debian:bookworm-slim@sha256:'
assert_contains deploy/images/workspace-probe/Containerfile 'COPY --from=build /src/target/release/tahiti-guest /usr/local/bin/tahiti-guest'

# The mount was the last production adapter gap, so B2 is closed.
if grep -Fq '| B2 |' "${ROOT_DIR}/docs/release-blockers.md"; then
  fail 'B2 is still open in the register'
fi
assert_contains docs/release-blockers.md 'Production adapters (B2): #143.'
if grep -Eq '\| B2(, |[[:space:]]\|)' "${ROOT_DIR}/docs/release-checklist.md"; then
  fail 'the release checklist still lists B2 as an open gap'
fi

printf 'workspace mount contract passed\n'
