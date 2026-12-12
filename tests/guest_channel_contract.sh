#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

fail() {
  printf 'guest channel contract failed: %s\n' "$1" >&2
  exit 1
}

for file in \
  crates/tahiti-guest-channel/Cargo.toml \
  crates/tahiti-guest-channel/src/bundle.rs \
  crates/tahiti-guest-channel/src/issuer.rs \
  crates/tahiti-guest-channel/src/server.rs \
  crates/tahiti-guest-channel/src/client.rs \
  crates/tahiti-guest-channel/src/exec.rs \
  crates/tahiti-guest-channel/src/shim.rs \
  crates/tahiti-guest-channel/src/audit.rs \
  crates/tahiti-guest-channel/src/files.rs \
  crates/tahiti-guest-channel/tests/guest_files.rs \
  crates/tahiti-guest-channel/tests/guest_exec.rs \
  crates/tahiti-guest-channel/src/startup.rs \
  crates/tahiti-guest-channel/src/main.rs \
  crates/tahiti-guest-channel/src/tests.rs \
  crates/tahiti-guest-channel/tests/guest_channel.rs \
  docs/architecture.md \
  docs/security.md; do
  [[ -f "${ROOT_DIR}/${file}" ]] || fail "missing ${file}"
done

grep -Fq '#[serde(deny_unknown_fields)]' \
  "${ROOT_DIR}/crates/tahiti-guest-channel/src/bundle.rs" ||
  fail 'guest bundle schema is not closed'
grep -Fq '#[serde(deny_unknown_fields)]' \
  "${ROOT_DIR}/crates/tahiti-guest-channel/src/wire.rs" ||
  fail 'guest wire schema is not closed'
grep -Fq 'tahiti_tls::server_config_builder_with_details' \
  "${ROOT_DIR}/crates/tahiti-guest-channel/src/server.rs" ||
  fail 'server.rs does not build its TLS 1.3 config through tahiti-tls'
grep -Fq 'tahiti_tls::client_config_builder_with_details' \
  "${ROOT_DIR}/crates/tahiti-guest-channel/src/client.rs" ||
  fail 'client.rs does not build its TLS 1.3 config through tahiti-tls'
grep -Fq '&[&rustls::version::TLS13]' \
  "${ROOT_DIR}/crates/tahiti-tls/src/lib.rs" ||
  fail 'tahiti-tls does not restrict the channel to TLS 1.3'
grep -Fq 'WebPkiClientVerifier' "${ROOT_DIR}/crates/tahiti-guest-channel/src/server.rs" ||
  fail 'guest does not require client certificates'
grep -Fq 'pub const MAX_CREDENTIAL_LIFETIME_MS: u64 = 900_000;' \
  "${ROOT_DIR}/crates/tahiti-guest-channel/src/issuer.rs" ||
  fail 'credential lifetime bound is missing'
grep -Fq 'name: Authenticated guest channel' "${ROOT_DIR}/.github/workflows/ci.yml" ||
  fail 'guest channel CI job is missing'
grep -Fq 'cargo test -p tahiti-guest-channel --all-targets' \
  "${ROOT_DIR}/.github/workflows/ci.yml" || fail 'guest channel tests are missing from CI'

if grep -R -Eq '"ring"|tls12' \
  "${ROOT_DIR}/crates/tahiti-guest-channel/Cargo.toml"; then
  fail 'guest channel enables deprecated ring backend or TLS 1.2'
fi
grep -Fq 'aws-lc-rs' "${ROOT_DIR}/crates/tahiti-guest-channel/Cargo.toml" ||
  fail 'guest channel does not use reviewed aws-lc-rs backend'
if grep -R -Eq 'println!|dbg!|tracing::|log::' "${ROOT_DIR}/crates/tahiti-guest-channel/src"; then
  fail 'guest channel boundary emits potentially sensitive logs or traces'
fi
if grep -Eq '^[[:space:]]+[a-z_]*(ca_private_key|signing_key|token|endpoint)[a-z_]*: ' \
  "${ROOT_DIR}/crates/tahiti-guest-channel/src/bundle.rs"; then
  fail 'guest bundle can represent control-plane credential material'
fi

EXEC_SOURCE="${ROOT_DIR}/crates/tahiti-guest-channel/src/exec.rs"
grep -Fq '.env_clear()' "${EXEC_SOURCE}" || fail 'exec does not clear the child environment'
grep -Fq '.stdin(Stdio::piped())' "${EXEC_SOURCE}" ||
  fail 'exec does not hold a shim control pipe'
if grep -Fq 'kill_on_drop(true)' "${EXEC_SOURCE}"; then
  fail 'exec SIGKILLs the shim on drop, which skips process-tree containment'
fi
SHIM_SOURCE="${ROOT_DIR}/crates/tahiti-guest-channel/src/shim.rs"
grep -Fq 'set_child_subreaper' "${SHIM_SOURCE}" || fail 'shim is not a child subreaper'
grep -Fq 'Resource::Nproc' "${SHIM_SOURCE}" || fail 'shim does not bound processes'
grep -Fq 'Resource::Fsize' "${SHIM_SOURCE}" || fail 'shim does not bound file size'
grep -Fq 'std::process::abort()' "${SHIM_SOURCE}" ||
  fail 'shim can report an ordinary result after failed containment'
grep -Fq 'pub const MAX_OUTPUT_BYTES: usize = 1_048_576;' "${EXEC_SOURCE}" ||
  fail 'exec output budget is missing'
grep -Fq 'canonical.starts_with(workspace)' "${EXEC_SOURCE}" ||
  fail 'exec cwd is not confined to the canonical workspace'
if grep -R -Eq '"(/bin/|/usr/bin/)?(ba|da|z)?sh"|"-c"' "${ROOT_DIR}/crates/tahiti-guest-channel/src"; then
  fail 'guest channel invokes a shell'
fi
if grep -Eq 'pub (env|environment|shell):' "${ROOT_DIR}/crates/tahiti-protocol/src/model.rs"; then
  fail 'exec request schema accepts environment or shell input'
fi

FILES_SOURCE="${ROOT_DIR}/crates/tahiti-guest-channel/src/files.rs"
[[ "$(grep -c 'union(OFlags::NOFOLLOW)' "${FILES_SOURCE}")" -ge 2 ]] ||
  fail 'workspace file access can follow symlinks'
grep -Fq 'st_nlink != 1' "${FILES_SOURCE}" || fail 'hard-linked files are not refused'
grep -Fq 'same_regular_file(&inspected, &opened)' "${FILES_SOURCE}" ||
  fail 'opened files are not re-checked against the inspected entry'
if grep -Eq 'canonicalize|std::fs::(read|File::open|read_dir)' "${FILES_SOURCE}"; then
  fail 'workspace file access resolves path strings instead of directory handles'
fi

grep -Fq 'union(OFlags::EXCL)' "${FILES_SOURCE}" ||
  fail 'write temporary files are not created exclusively'
grep -Fq 'rustix::fs::renameat(' "${FILES_SOURCE}" || fail 'replacing writes are not atomic'
grep -Fq 'rustix::fs::linkat(' "${FILES_SOURCE}" ||
  fail 'creating writes can replace an existing name'
grep -Fq 'rustix::fs::fsync(&self.directory)' "${FILES_SOURCE}" ||
  fail 'committed writes do not fsync their directory'
grep -Fq 'impl Drop for PendingWrite' "${FILES_SOURCE}" ||
  fail 'abandoned writes do not remove their temporary file'
grep -Fq 'TAHITI_REQUIRE_QUOTA_TEST: "1"' "${ROOT_DIR}/.github/workflows/ci.yml" ||
  fail 'CI does not require the disk-quota probe'

printf 'guest channel contract passed\n'
