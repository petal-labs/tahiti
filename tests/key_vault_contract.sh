#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly SRC=crates/tahiti-azure/src/keyvault.rs
readonly TESTS=crates/tahiti-azure/tests/key_vault.rs
readonly ADR=docs/adr/050-key-vault-key-providers.md

fail() {
  printf 'key vault contract failed: %s\n' "$1" >&2
  exit 1
}

assert_contains() {
  grep -Fq -- "$2" "${ROOT_DIR}/$1" || fail "$1 does not contain $2"
}

for file in "${SRC}" "${TESTS}" "${ADR}"; do
  [[ -f "${ROOT_DIR}/${file}" ]] || fail "missing ${file}"
done

# Both providers that had only memory catalogs have the Key Vault one.
assert_contains "${SRC}" 'impl WorkspaceKeyProvider for KeyVaultKeyProvider'
assert_contains "${SRC}" 'impl BrowserProfileKeyProvider for KeyVaultKeyProvider'
# Every resolve verifies the key; the reference pins its version.
assert_contains "${SRC}" '.run(async move { client.verify_key(&verified, now).await })'
assert_contains "${SRC}" 'attributes.enabled'
assert_contains "${SRC}" '"wrapKey", "unwrapKey"'
assert_contains "${SRC}" 'key.name, key.version'
# The catalog is closed, and a profile never shares a volume key.
assert_contains "${SRC}" '#[serde(deny_unknown_fields)]'
assert_contains "${TESTS}" 'fn the_catalog_is_closed_bounded_and_keeps_profiles_off_volume_keys'
assert_contains "${TESTS}" 'fn the_volume_manager_attaches_through_key_vault_and_refuses_a_rotated_key'
# Destruction is reported only when certain, even without deleted-key rights.
assert_contains "${SRC}" 'StatusCode::NOT_FOUND => Ok(KeyDestruction::Purged)'
assert_contains "${TESTS}" 'KeyVaultFault::DeletedKeysForbidden'
# Tahiti never changes keys: its only POST is a signature.
if grep -Eq 'Method::(PUT|PATCH|DELETE)' "${ROOT_DIR}/${SRC}"; then
  fail 'the key provider can change Key Vault state'
fi
[[ "$(grep -c 'Method::POST' "${ROOT_DIR}/${SRC}")" -eq 2 ]] && grep -Fq '/sign"' "${ROOT_DIR}/${SRC}" ||
  fail 'Key Vault is called with a POST other than sign'
if grep -Eq '(print|println|eprint|eprintln|dbg)!|(^|[^A-Za-z0-9_])(tracing|log)::' "${ROOT_DIR}/${SRC}"; then
  fail 'the key provider writes to the logs'
fi

assert_contains security/recovery.json '"id": "FAULT-KEY-002", "category": "key-vault-outage", "enabled": true'
# shellcheck disable=SC2016 # the backticks are literal Markdown
assert_contains docs/recovery.md '| `FAULT-KEY-002` |'
assert_contains docs/configuration.md '## Key Vault keys'
assert_contains "${ADR}" 'Status: Accepted'
assert_contains .github/workflows/ci.yml './tests/key_vault_contract.sh'

# A live run against a real vault passed and was purged.
readonly EVIDENCE=runtime/evidence/azure-2026-11-20-key-vault.json
assert_contains "${EVIDENCE}" '"passed": true'
assert_contains "${EVIDENCE}" '"result": "Purged"'
assert_contains "${EVIDENCE}" '"vault_purged": true'
assert_contains "${ADR}" "${EVIDENCE}"

printf 'key vault contract passed\n'
