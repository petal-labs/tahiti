#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly SRC=crates/tahiti-github/src
readonly TESTS=crates/tahiti-github/tests/github.rs
readonly ADR=docs/adr/052-github-app-connector.md

fail() {
  printf 'github connector contract failed: %s\n' "$1" >&2
  exit 1
}

assert_contains() {
  grep -Fq -- "$2" "${ROOT_DIR}/$1" || fail "$1 does not contain $2"
}

for file in "${SRC}/resolver.rs" "${SRC}/connector.rs" "${SRC}/catalog.rs" "${TESTS}" "${ADR}"; do
  [[ -f "${ROOT_DIR}/${file}" ]] || fail "missing ${file}"
done

# The resolver and connector that had only test doubles are real.
assert_contains "${SRC}/resolver.rs" 'impl OAuthTokenResolver for GitHubAppTokenResolver'
assert_contains "${SRC}/connector.rs" 'impl BrokerConnector for GitHubConnector'
# The App key signs in Key Vault, and tokens are narrowed and capped.
assert_contains "${SRC}/resolver.rs" '.sign_rs256(&app.key, &digest)'
assert_contains "${SRC}/resolver.rs" 'fn narrowed('
assert_contains "${SRC}/resolver.rs" 'MAX_OAUTH_TOKEN_LIFETIME_MS'
if grep -Eq 'BEGIN (RSA )?PRIVATE KEY|private_key' "${ROOT_DIR}/${SRC}"/*.rs; then
  fail 'the GitHub adapters handle private key material'
fi
# The connector receives the approved input, and classifies each outcome by
# whether the issue may exist.
assert_contains crates/tahiti-broker/src/connector.rs 'pub fn body(&self) -> &[u8]'
assert_contains "${SRC}/connector.rs" 'Err(error) if error.kind() == AzureErrorKind::Unavailable => return Outcome::Unavailable'
assert_contains "${SRC}/connector.rs" 'Err(_sent) => return Outcome::Unknown'
assert_contains "${TESTS}" 'fn an_issue_failure_is_classified_by_whether_the_issue_may_exist'
assert_contains "${TESTS}" 'fn an_action_authorized_for_another_destination_is_never_sent'
assert_contains "${TESTS}" 'fn input_the_connector_cannot_honour_exactly_is_refused_before_sending'
assert_contains crates/tahiti-broker/tests/approval_grants.rs 'fn the_connector_receives_exactly_the_approved_input'
if grep -Eq '(print|println|eprint|eprintln|dbg)!|(^|[^A-Za-z0-9_])(tracing|log)::' "${ROOT_DIR}/${SRC}"/*.rs; then
  fail 'the GitHub adapters write to the logs'
fi

assert_contains security/recovery.json '"id": "FAULT-GITHUB-001", "category": "github-outage", "enabled": true'
# shellcheck disable=SC2016 # the backticks are literal Markdown
assert_contains docs/recovery.md '| `FAULT-GITHUB-001` |'
assert_contains docs/configuration.md '## GitHub'
assert_contains "${ADR}" 'Status: Accepted'
assert_contains .github/workflows/ci.yml './tests/github_connector_contract.sh'

# A live run created exactly the approved issue and was torn down.
readonly EVIDENCE=runtime/evidence/github-2026-11-20-app-connector.json
assert_contains "${EVIDENCE}" '"passed": true'
assert_contains "${EVIDENCE}" '"body_matches_the_approved_input": true'
assert_contains "${EVIDENCE}" '"vault_purged": true'
assert_contains "${ADR}" "${EVIDENCE}"

printf 'github connector contract passed\n'
