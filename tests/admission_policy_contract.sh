#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR
readonly ADR=docs/adr/060-sandbox-namespace-admission.md
readonly POLICY=deploy/service/admission.yaml
readonly VERIFY=scripts/verify-default-install.sh

fail() {
  printf 'admission policy contract failed: %s\n' "$1" >&2
  exit 1
}

assert_contains() {
  grep -Fq -- "$2" "${ROOT_DIR}/$1" || fail "$1 does not contain $2"
}

assert_count() {
  [[ "$(grep -Fc -- "$3" "${ROOT_DIR}/$2")" -eq "$1" ]] || fail "$2 does not contain $3 exactly $1 times"
}

for file in "${ADR}" "${POLICY}" deploy/service/sandbox-namespace.yaml tests/admission/go.mod \
  tests/admission/go.sum tests/admission/policy.go tests/admission/policy_test.go; do
  [[ -f "${ROOT_DIR}/${file}" ]] || fail "missing ${file}"
done
for fixture in sandbox-ephemeral sandbox-claim job-checksum networkpolicy-isolation \
  networkpolicy-guest-ingress networkpolicy-guest-egress; do
  [[ -f "${ROOT_DIR}/tests/admission/fixtures/${fixture}.json" ]] || fail "missing fixture ${fixture}"
done

# Three policies, each bound to deny, failing closed, for the service's
# account in the sandbox namespace only.
for kind in ValidatingAdmissionPolicy ValidatingAdmissionPolicyBinding; do
  [[ "$(grep -Fxc "kind: ${kind}" "${ROOT_DIR}/${POLICY}")" -eq 3 ]] || fail "${POLICY} does not hold exactly 3 ${kind}s"
done
assert_count 3 "${POLICY}" 'failurePolicy: Fail'
assert_count 3 "${POLICY}" 'validationActions: ["Deny"]'
assert_count 3 "${POLICY}" "expression: \"request.userInfo.username == 'system:serviceaccount:tahiti-system:tahiti'\""
assert_count 6 "${POLICY}" 'kubernetes.io/metadata.name: tahiti-sandboxes'
for name in tahiti-sandboxes tahiti-checksum-jobs tahiti-network-policies; do
  assert_count 2 "${POLICY}" "  name: ${name}"
  assert_contains "${VERIFY}" "${name}"
done
# Kata and the kubelet read pod annotations as configuration, so neither a
# Sandbox, a checksum Job, nor their pods may carry any.
assert_count 2 "${POLICY}" '!has(object.metadata.annotations)'
assert_contains "${POLICY}" "dyn(object.spec.podTemplate.?metadata.orValue({})).all(field, field == 'labels')"
assert_contains "${POLICY}" "dyn(object.spec.template.?metadata.orValue({})).all(field, field == 'labels')"
assert_contains tests/admission/policy_test.go '"a Kata annotation on the pod"'
if grep -Eq 'paramKind|auditAnnotations|messageExpression' "${ROOT_DIR}/${POLICY}"; then
  fail 'the policies take no parameters and need nothing tests/admission does not compile'
fi

# The policy and the templates agree: the reader's image, capability, and
# script, and the fixtures the Rust tests render and the Go tests evaluate.
image="$(sed -n 's/^pub const DEFAULT_READER_IMAGE: &str = "\(.*\)";$/\1/p' \
  "${ROOT_DIR}/crates/tahiti-azure-disk/src/config.rs")"
[[ -n "${image}" ]] || fail 'DEFAULT_READER_IMAGE not found'
assert_contains "${POLICY}" "variables.container.?image.orValue('') == '${image}'"
assert_contains crates/tahiti-azure-disk/src/reader.rs '"capabilities": {"drop": ["ALL"], "add": ["DAC_OVERRIDE"]},'
assert_contains "${POLICY}" "'add': ['DAC_OVERRIDE']"
if grep -rFq 'DAC_READ_SEARCH' "${ROOT_DIR}/crates" "${ROOT_DIR}/deploy"; then
  fail 'DAC_READ_SEARCH remains in a template or policy'
fi
assert_contains "${POLICY}" "variables.container.?command.orValue([]) == ['/bin/sh', '-c', r\"\"\"set -euo pipefail"
assert_contains crates/tahiti-driver-k8s/src/tests.rs 'fn the_admission_fixtures_are_the_drivers_own_manifests'
assert_contains crates/tahiti-azure-disk/src/reader.rs 'fn the_admission_fixture_is_the_backends_own_checksum_job'
for test in TestTheServicesOwnManifestsAreAdmitted TestDefaultsTheAPIServerAddsAreAdmitted \
  TestTheCallersImageIsTheOnlyFreeSandboxField TestOtherIdentitiesAreNotMatched \
  TestEveryHardenedSandboxFieldIsEnforced TestEveryChecksumJobFieldIsEnforced \
  TestOnlyTheThreeExactNetworkPoliciesAreAdmitted TestTheBindingsDenyInTheSandboxNamespaceOnly; do
  assert_contains tests/admission/policy_test.go "func ${test}(t *testing.T)"
done
# The test compiles each policy as the API server's plugin does.
assert_contains tests/admission/policy.go 'environment.MustBaseEnvSet(environment.DefaultCompatibilityVersion())'
assert_contains tests/admission/policy.go 'celconfig.RuntimeCELCostBudget'
for test in without_a_dac_capability_the_reader_fails the_reader_can_change_nothing_on_its_volume; do
  assert_contains crates/tahiti-azure-disk/tests/reader_script.rs "fn ${test}()"
done

# The namespace enforces baseline; the installer requires it and applies the
# policies before the service; the verifier requires both, and no longer
# forbids a runc class.
assert_contains deploy/service/sandbox-namespace.yaml 'pod-security.kubernetes.io/enforce: baseline'
assert_contains deploy/service/install-service.sh '.metadata.labels["pod-security.kubernetes.io/enforce"] == "baseline"'
# shellcheck disable=SC2016 # the pattern is the script's own text
assert_contains deploy/service/install-service.sh 'kubectl apply -f "${ROOT_DIR}/deploy/service/admission.yaml"'
# shellcheck disable=SC2016 # the pattern is the script's own text
[[ "$(grep -n 'deploy/service/admission.yaml' "${ROOT_DIR}/deploy/service/install-service.sh" | head -1 | cut -d: -f1)" -lt \
  "$(grep -n 'kubectl apply -f "${work}/tahiti.yaml"' "${ROOT_DIR}/deploy/service/install-service.sh" | cut -d: -f1)" ]] ||
  fail 'the installer applies the service before its admission policies'
assert_contains "${VERIFY}" 'pass sandbox_admission'
assert_contains "${VERIFY}" '(.status.typeChecking.expressionWarnings // []) == []'
assert_contains "${VERIFY}" '.metadata.labels["pod-security.kubernetes.io/enforce"] == "baseline"'
# shellcheck disable=SC2016 # the pattern is the script's own text
assert_contains "${VERIFY}" 'kubectl -n "${NAMESPACE}" create --dry-run=server --as "${ACCOUNT}" -o name -f - 2>&1'
assert_contains "${VERIFY}" "refused tahiti-sandboxes sandbox-claim '.spec.podTemplate.spec.runtimeClassName = \"runc\"'"
assert_contains "${VERIFY}" "refused tahiti-sandboxes sandbox-claim '.spec.podTemplate.spec.containers[0].securityContext.privileged = true'"
assert_contains "${VERIFY}" "refused tahiti-checksum-jobs job-checksum '.spec.template.spec.containers[0].image"
assert_contains "${VERIFY}" '.spec.template.spec.volumes = [{name: "workspace", secret: {secretName: "tahiti-tls"}}]'
assert_contains "${VERIFY}" "refused tahiti-network-policies networkpolicy-isolation"
assert_contains "${VERIFY}" '*"violates PodSecurity"*'
if grep -Fq 'a RuntimeClass selects runc' "${ROOT_DIR}/${VERIFY}"; then
  fail 'the verifier still forbids a runc class instead of requiring its refusal'
fi

evidence=runtime/evidence/azure-2026-11-23-sandbox-admission.json
[[ -f "${ROOT_DIR}/${evidence}" ]] || fail "missing ${evidence}"
jq -e '.passed == true
    and ([.live_tests[] | select(.passed != true)] | length == 0)
    and .default_install.passed == true
    and (.default_install.verifier | test("unmodified"))
    and (.default_install.checks | index("sandbox_admission") != null)
    and (.default_install.fails_without_the_policy | length >= 4)
    and .admission.refused_mutants.admitted == 0
    and .admission.refused_mutants.total
      == .admission.refused_mutants.refused_by_their_policy + .admission.refused_mutants.refused_earlier_by_field_validation
    and (.live_tests | map(.test) | any(endswith("live_aks.rs::a_workspace_disk_round_trips_on_aks")))
    and (.teardown | .aks_deleted and .resource_group_deleted and .node_resource_group_deleted)' \
  "${ROOT_DIR}/${evidence}" >/dev/null || fail 'the live admission evidence does not show every check passing'
for doc in "${ADR}" docs/security/threat-model.md docs/release-checklist.md docs/release-blockers.md; do
  assert_contains "${doc}" "${evidence}"
done
assert_contains "${ADR}" 'Status: Accepted'
for doc in docs/install.md docs/compatibility.md docs/adr/056-azure-disk-workspace-volumes.md \
  docs/adr/057-sandbox-workspace-mounts.md docs/security/threat-model.md docs/release-blockers.md \
  docs/release-checklist.md; do
  assert_contains "${doc}" 'ADR-060'
done
assert_contains docs/install.md 'kubectl apply -f deploy/service/sandbox-namespace.yaml'
assert_contains .github/workflows/ci.yml './tests/admission_policy_contract.sh'
assert_contains .github/workflows/ci.yml 'working-directory: tests/admission'
assert_contains README.md './tests/admission_policy_contract.sh'
assert_contains README.md '(cd tests/admission && go vet ./... && go test ./...)'

printf 'admission policy contract passed\n'
