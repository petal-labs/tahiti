#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly ADR=docs/adr/059-guest-egress-delivery.md
readonly FORWARDER=crates/tahiti-guest-channel/src/forwarder.rs
readonly ISSUER=crates/tahiti-guest-channel/src/issuer.rs
readonly SERVICE=crates/tahiti/src/service.rs
readonly GUEST=crates/tahiti-driver-k8s/src/guest.rs

fail() {
  printf 'guest egress contract failed: %s\n' "$1" >&2
  exit 1
}

assert_contains() {
  grep -Fq -- "$2" "${ROOT_DIR}/$1" || fail "$1 does not contain $2"
}

for file in "${ADR}" "${FORWARDER}" crates/tahiti/src/egress.rs crates/tahiti/tests/guest_egress.rs \
  crates/tahiti-egress/tests/guest_forwarder.rs; do
  [[ -f "${ROOT_DIR}/${file}" ]] || fail "missing ${file}"
done

# The forwarder serves only loopback, forwards only a bounded CONNECT, and
# sends the proxy nothing but the destination.
assert_contains "${FORWARDER}" 'pub const FORWARDER_PORT: u16 = 3128;'
assert_contains "${FORWARDER}" 'pub const MAX_FORWARDED_HEAD_BYTES: usize = 8_192;'
assert_contains "${FORWARDER}" 'if !local.ip().is_loopback() {'
assert_contains "${FORWARDER}" 'let head = format!("CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\n\r\n");'
assert_contains "${FORWARDER}" '(now < active.not_after_unix_seconds).then_some(active)'
assert_contains crates/tahiti-guest-channel/src/main.rs 'TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, FORWARDER_PORT)))'
# Commands learn the forwarder and the authority only while egress is granted.
assert_contains crates/tahiti-guest-channel/src/exec.rs 'if egress && let Some(trust) = &config.egress_trust {'
for variable in HTTPS_PROXY https_proxy SSL_CERT_FILE CURL_CA_BUNDLE REQUESTS_CA_BUNDLE NODE_EXTRA_CA_CERTS; do
  assert_contains crates/tahiti-guest-channel/src/exec.rs "(\"${variable}\","
done

# A lease keeps one interception authority, never another lease's.
assert_contains "${ISSUER}" 'Some(previous) if previous.name == name => Arc::clone(&previous.interception),'
assert_contains "${ISSUER}" 'Some(_) => return Err(GuestChannelError::forbidden()),'

# The service grants egress only to identities with rules, registers the
# grant before delivering the bundle, and revokes it when the lease ends.
assert_contains "${SERVICE}" 'if egress && !self.egress_allowed(authorization) {'
assert_contains "${SERVICE}" 'self.egress.get().is_some() && self.identities.allows_egress(authorization)'
assert_contains "${SERVICE}" '.register(grant.clone())'
assert_contains "${SERVICE}" 'attachment.grants.revoke(grant.name());'
assert_contains "${SERVICE}" 'attachment.grants.revoke(&name);'
assert_contains "${SERVICE}" '.lease_spec(authorization, target)'
assert_contains crates/tahiti/src/config.rs 'allowed.for_run(&document.tenant, &document.workspace, &document.run)'
assert_contains crates/tahiti/src/config.rs 'pub const MAX_EGRESS_RULES_PER_IDENTITY: usize = 32;'
assert_contains crates/tahiti/src/startup.rs 'let advertised = settings.advertised().ok_or(StartupError::Configuration)?;'

# The driver mounts the authority beside the bundle, and lets sandboxes
# reach only the proxy port, through one exactly verified policy.
assert_contains "${GUEST}" 'const INTERCEPTION_AUTHORITY_KEY: &str = "interception-ca.pem";'
assert_contains "${GUEST}" 'pub(crate) const GUEST_EGRESS_POLICY_NAME: &str = "tahiti-guest-egress";'
assert_contains "${GUEST}" 'policy["spec"] == expected["spec"]'
assert_contains crates/tahiti-driver-k8s/src/driver.rs 'self.ensure_guest_egress().await?;'
assert_contains crates/tahiti-driver-k8s/src/driver.rs 'self.verify_guest_egress().await?;'

for test in a_tool_reaches_an_allowed_destination_through_the_forwarder \
  a_destination_the_policy_denies_gets_the_proxys_refusal \
  without_egress_the_forwarder_refuses_and_reaches_nothing \
  only_bounded_connect_requests_are_forwarded \
  a_rotated_bundle_keeps_the_forwarder_working_past_the_first_expiry \
  a_released_lease_is_refused_through_the_forwarder \
  a_proxy_outage_fails_each_request_and_the_forwarder_recovers \
  the_forwarder_serves_only_loopback only_the_destination_crosses_to_the_proxy; do
  assert_contains crates/tahiti-egress/tests/guest_forwarder.rs "fn ${test}"
done
for test in a_granted_sandboxs_grant_is_registered_before_its_bundle_is_delivered \
  a_sandbox_that_does_not_ask_gets_no_egress \
  an_identity_without_egress_rules_is_refused_and_keeps_nothing \
  without_a_proxy_no_sandbox_gets_egress \
  a_failed_registration_delivers_nothing_and_creates_nothing \
  a_failed_first_delivery_revokes_the_grant_it_registered \
  renewal_rotates_the_grant_and_keeps_the_interception_authority release_revokes_the_grant \
  an_expired_leases_grant_is_revoked_by_reconciliation after_a_restart_a_renewal_still_grants_egress \
  the_real_proxy_admits_the_delivered_identity_only_while_its_lease_lives; do
  assert_contains crates/tahiti/tests/guest_egress.rs "fn ${test}"
done
assert_contains crates/tahiti-guest-channel/tests/guest_egress_credentials.rs \
  'fn a_leases_interception_authority_and_proxy_survive_its_renewals'
assert_contains crates/tahiti-guest-channel/tests/guest_exec.rs \
  'fn commands_of_a_guest_granted_egress_find_the_forwarder_and_its_authority'
assert_contains crates/tahiti-driver-k8s/src/tests.rs \
  'fn sandboxes_are_created_only_while_guest_egress_reaches_only_the_proxy'
assert_contains crates/tahiti/tests/startup.rs 'fn the_egress_proxy_starts_only_with_its_address_roots_and_audit'
# The live run in Kata uses an ordinary tool, reaches only the allowed
# destination, and is refused around the forwarder and after release.
assert_contains crates/tahiti-client/tests/live_egress.rs \
  'fn a_kata_guest_reaches_only_its_allowed_destination_through_the_proxy'
for step in refused allowed denied bypass rotation ungranted after_release; do
  grep -Eq "report\(\"${step}\"|^ +\"${step}\",$" "${ROOT_DIR}/crates/tahiti-client/tests/live_egress.rs" ||
    fail "live_egress.rs does not report ${step}"
done
assert_contains deploy/images/guest-conformance/Containerfile 'apt-get install -y --no-install-recommends curl'
evidence=runtime/evidence/azure-2026-11-23-guest-egress.json
[[ -f "${ROOT_DIR}/${evidence}" ]] || fail "missing ${evidence}"
jq -e '.passed == true and ([.live_tests[] | select(.passed != true)] | length == 0)
    and (.live_tests[0].test | endswith("live_egress.rs::a_kata_guest_reaches_only_its_allowed_destination_through_the_proxy"))
    and (.live_tests[0].results.allowed | test("CONNECT 200, HTTP 200"))
    and (.live_tests[0].results.denied | test("CONNECT 403"))
    and (.live_tests[0].results.after_release | test("200 Connection Established.*403 Forbidden"))
    and (.live_tests[0].results.refused | test("403 forbidden"))
    and (.live_tests[1].test | endswith("live_guest.rs::the_guest_helper_passes_phase_two_conformance_in_kata"))
    and .live_tests[1].results.egress.attempts > 0
    and .live_tests[1].results.egress.attempts == .live_tests[1].results.egress.denied
    and (.teardown | .aks_deleted and .resource_group_deleted and .node_resource_group_deleted)' \
  "${ROOT_DIR}/${evidence}" >/dev/null || fail 'the live guest egress evidence does not show every check passing'
for doc in docs/adr/059-guest-egress-delivery.md docs/release-blockers.md docs/release-checklist.md \
  docs/phase3-exit-gate.md docs/security/threat-model.md docs/install.md; do
  assert_contains "${doc}" "${evidence}"
done
if grep -Fq '| B3 |' "${ROOT_DIR}/docs/release-blockers.md"; then
  fail 'B3 is still an open blocker'
fi

# The install runs the proxy in the service pod, reachable only from Tahiti
# sandboxes, and the verifier allows nothing more.
assert_contains deploy/service/tahiti.yaml 'containerPort: 8444'
assert_contains deploy/service/tahiti.yaml 'fieldPath: status.podIP'
assert_contains deploy/service/tahiti.yaml 'kubernetes.io/metadata.name: tahiti-sandboxes'
jq -e '.egress.listen == "0.0.0.0:8444" and all(.identities[]; has("egress") | not)' \
  "${ROOT_DIR}/deploy/service/config.example.json" >/dev/null ||
  fail 'the example configuration must run the proxy and grant no identity egress'
assert_contains scripts/verify-default-install.sh '.metadata.name == "tahiti-guest-egress"'
assert_contains scripts/verify-default-install.sh '["bundle.json", "interception-ca.pem"]'
assert_contains scripts/verify-default-install.sh 'the tahiti service is reachable on another port or from other pods'
assert_contains deploy/node/render-sandbox-deny.sh "[[ \"\${address##*/}\" =~ ^0+\$ ]] && fail 'invalid --proxy'"
assert_contains tests/network_baseline_fixture.sh "--proxy 10.250.0.0/30:3128"
assert_contains docs/install.md '--proxy <system-node-pod-cidr>:8444'

assert_contains "${ADR}" 'Status: Accepted'
for adr in 018-node-network-baseline 019-egress-proxy-identity 021-egress-redirects-and-protocols \
  047-control-plane-service 058-guest-helper-delivery; do
  assert_contains "docs/adr/${adr}.md" 'ADR-059'
done
assert_contains docs/release-checklist.md 'adr/059-guest-egress-delivery.md'
assert_contains docs/release-blockers.md '[#177](https://github.com/petal-labs/tahiti/issues/177)'
assert_contains .github/workflows/ci.yml './tests/guest_egress_contract.sh'
assert_contains README.md './tests/guest_egress_contract.sh'

printf 'guest egress contract passed\n'
