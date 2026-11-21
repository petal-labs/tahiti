#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly SRC=crates/tahiti-azure-disk/src
readonly TESTS=crates/tahiti-azure-disk/tests
readonly ADR=docs/adr/056-azure-disk-workspace-volumes.md

fail() {
  printf 'azure disk backend contract failed: %s\n' "$1" >&2
  exit 1
}

assert_contains() {
  grep -Fq -- "$2" "${ROOT_DIR}/$1" || fail "$1 does not contain $2"
}

for file in "${SRC}/backend.rs" "${SRC}/record.rs" "${SRC}/reader.rs" "${SRC}/config.rs" \
  "${TESTS}/azure_disk_backend.rs" "${TESTS}/reader_script.rs" "${ADR}"; do
  [[ -f "${ROOT_DIR}/${file}" ]] || fail "missing ${file}"
done

# The backend that had only a memory implementation is real.
assert_contains "${SRC}/backend.rs" 'impl WorkspaceVolumeBackend for AzureDiskVolumeBackend'
# One pod per disk, a protected record, and encryption checked live.
assert_contains "${SRC}/record.rs" 'pub(crate) const ACCESS_MODE: &str = "ReadWriteOncePod";'
assert_contains "${SRC}/record.rs" 'encrypted == "true" && authentic && single_pod && encrypted_disks'
assert_contains "${SRC}/record.rs" 'const DISK_ENCRYPTION_SET: &str = "diskEncryptionSetID";'
assert_contains "${SRC}/config.rs" 'pub const AZURE_DISK_DRIVER: &str = "disk.csi.azure.com";'
# Holders change only at the version read, and a restore attaches only the
# disk it read.
assert_contains "${SRC}/backend.rs" 'Err(error) if error == conflict() => Ok(false),'
assert_contains "${SRC}/backend.rs" 'attaches(&claim) != Some(attaches_before)'
# The reader is read-only, reads only through DAC_READ_SEARCH, and is pinned.
assert_contains "${SRC}/reader.rs" '"capabilities": {"drop": ["ALL"], "add": ["DAC_READ_SEARCH"]},'
assert_contains "${SRC}/reader.rs" '"persistentVolumeClaim": {"claimName": claim, "readOnly": true},'
assert_contains "${SRC}/reader.rs" '"automountServiceAccountToken": false,'
assert_contains "${SRC}/reader.rs" 'set -euo pipefail'
assert_contains "${SRC}/config.rs" 'pub const DEFAULT_READER_IMAGE: &str = "docker.io/library/busybox@sha256:'
assert_contains "${TESTS}/azure_disk_backend.rs" 'fn abandoned_relabelled_and_tampered_volumes_fail_closed_without_data_access'
assert_contains "${TESTS}/azure_disk_backend.rs" 'fn a_disk_attached_while_it_was_read_never_restores'
assert_contains "${TESTS}/reader_script.rs" 'fn the_reader_matches_the_reference_encoding'
if grep -Eq '(print|println|eprint|eprintln|dbg)!|(^|[^A-Za-z0-9_])(tracing|log)::' \
  "${ROOT_DIR}/${SRC}"/{backend,config,error,lib,reader,record}.rs; then
  fail 'the Azure Disk backend writes to the logs'
fi

assert_contains security/recovery.json '"id": "FAULT-STORAGE-002", "category": "azure-disk-outage", "enabled": true'
# shellcheck disable=SC2016 # the backticks are literal Markdown
assert_contains docs/recovery.md '| `FAULT-STORAGE-002` |'
assert_contains docs/configuration.md 'DiskCatalog::from_json'
assert_contains "${ADR}" 'Status: Accepted'
assert_contains docs/adr/028-encrypted-workspace-volumes.md 'ADR-056'
assert_contains docs/adr/050-key-vault-key-providers.md 'ADR-056'
assert_contains .github/workflows/ci.yml './tests/azure_disk_backend_contract.sh'

# A live run on AKS passed and was torn down.
readonly EVIDENCE=runtime/evidence/azure-2026-11-21-disk-volumes.json
assert_contains "${EVIDENCE}" '"passed": true'
assert_contains "${EVIDENCE}" '"checksum_matches_written_tree": true'
assert_contains "${EVIDENCE}" '"record_verifies_encrypted": true'
assert_contains "${EVIDENCE}" '"resource_group_deleted": true'
assert_contains "${ADR}" "${EVIDENCE}"
assert_contains "${TESTS}/live_aks.rs" 'fn a_workspace_disk_round_trips_on_aks'

printf 'azure disk backend contract passed\n'
