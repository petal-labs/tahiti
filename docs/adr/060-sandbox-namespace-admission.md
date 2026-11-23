# ADR-060: Admission of the service's objects in the sandbox namespace

- Status: Accepted
- Date: 2026-11-23

## Context

The `tahiti` service account creates three kinds of object in the sandbox
namespace that decide what runs there and what it reaches:
- **Sandboxes**, whose pod templates the Agent Sandbox controller runs
  (ADR-047, ADR-057, ADR-058);
- **checksum Jobs**, which mount a detached workspace claim read-only
  (ADR-056);
- **NetworkPolicies**: the isolation baseline and the two guest paths
  (ADR-017, ADR-058, ADR-059).

The driver and the volume backend render each from a fixed template, and
the driver re-verifies Sandboxes on every read. Until now nothing in the
cluster enforced those templates (#174). A compromised control-plane
identity could have run any pod there through a Sandbox or a Job, or widened
the network through an added policy, since policies are additive. The
namespace also enforced no Pod Security level, because the reader's
`DAC_READ_SEARCH` is outside both `baseline` and `restricted`.

AKS also ships a `runc` RuntimeClass that it reconciles back, so the install
check's "no `runc` class" rule failed on every AKS cluster. Each live run
skipped that one check.

## Decision

### Validating admission policies, for the service's account only

`deploy/service/admission.yaml` holds three `ValidatingAdmissionPolicy`
objects and their bindings, built into the API server with no extra
controller:
- `tahiti-sandboxes` (`agents.x-k8s.io/v1beta1` Sandboxes);
- `tahiti-checksum-jobs` (`batch/v1` Jobs);
- `tahiti-network-policies` (`networking.k8s.io/v1` NetworkPolicies).

Each matches only requests from
`system:serviceaccount:tahiti-system:tahiti` in `tahiti-sandboxes`, on
create and update. Each fails closed: an evaluation error denies, and each
binding's only action is `Deny`. Other identities are not matched: the Kata
qualification and an operator keep their own access, and cluster
administrators stay trusted (threat model).

### Exactly the rendered templates

The policies admit, field by field, only what the driver and the backend
render:
- **Sandboxes:**
  - leased, and labelled so the isolation policy selects the pod;
  - `kata-qemu`, the network-baseline node selector, and the one sandbox
    toleration;
  - no service-account token, service links, host namespaces, node name, or
    affinity;
  - the guest user (65532), non-root, under `RuntimeDefault` seccomp;
  - one container that runs the guest helper on the guest port only. It is
    unprivileged, read-only, drops every capability, and has the driver's
    resources;
  - exactly three volumes: the workspace (an `emptyDir`, or the one claim
    the sandbox is labelled with), `tmp`, and one bundle Secret with exactly
    its two keys, mode 0400, mounted read-only.

  - no annotations on the Sandbox or its pod, and no pod-template metadata
    but labels. Kata reads `io.katacontainers.config.*` pod annotations as
    hypervisor and agent configuration, and the kubelet reads others, such
    as AppArmor's, as security settings.

  The image is the only free field.
- **Checksum Jobs:**
  - named and labelled as the backend names them;
  - one attempt, one pod, a deadline of at most 30 minutes, and expiry
    after 300 s;
  - the pinned reader image and exactly `READER_SCRIPT`;
  - root, adding only `DAC_OVERRIDE`, unprivileged, with a read-only root;
  - one workspace claim mounted read-only, with no token, host namespace,
    node name, toleration, or runtime class;
  - no annotations on the Job or its pod.
- **NetworkPolicies:** only `tahiti-sandbox-isolation`,
  `tahiti-guest-ingress`, and `tahiti-guest-egress`, each with exactly its
  rendered spec and label. The egress policy admits the shipped proxy port,
  8444. A deployment that moves the proxy must change the policy too, or
  its sandboxes are refused.

Every spec, pod, and container is checked against an allowlist of fields.
The allowlist includes those the API server or a schema default adds: the
Sandbox CRD's `shutdownPolicy: Retain`, and the Job's defaulted pod fields,
selector, and controller labels. A Job without labels takes its pod
template's, so the policy requires the component label on both. A field nobody anticipated, such as
`hostAliases`, `shareProcessNamespace`, `volumeClaimTemplates`, an init
container, or environment variables, is refused without being named.

### Baseline Pod Security, and a reader with `DAC_OVERRIDE`

`deploy/service/sandbox-namespace.yaml` makes the sandbox namespace enforce
the `baseline` Pod Security Standard. The reader now adds `DAC_OVERRIDE`
instead of `DAC_READ_SEARCH`. `baseline` admits it, and it reads every file
just the same.

`DAC_OVERRIDE` also overrides write permission. The reader still changes
nothing: its claim and its root filesystem are both mounted read-only, and
it runs `READER_SCRIPT` only, which the policy pins.

Two alternatives were considered:
- **`restricted` with a pod-level policy exempting the reader.** Pod
  Security's exemptions are cluster-wide API server configuration, which
  managed clusters do not expose. This would re-implement Pod Security in
  CEL.
- **A reader without capabilities, as the guest's user.** It could not read
  the root-owned `lost+found`, or any file a tool made unreadable, so every
  checksum would fail.

Sandboxes already meet `restricted`, and their policy pins them further.

### The runtime check becomes an admission check

`scripts/verify-default-install.sh` no longer fails a cluster for offering
`runc`. It now requires:
- the three policies and bindings, exactly as in `admission.yaml`, which
  the API server has type-checked without a warning;
- the namespace's `baseline` label;
- server-side dry runs as the service's account. The six fixtures are
  admitted. A `runc` Sandbox, a privileged Sandbox, a Sandbox mounting a host
  path, a Job with another image, a Job mounting a Secret, and an allow-all
  network policy are each refused by the named policy;
- Pod Security's refusal of a privileged pod.

`install-service.sh` refuses a sandbox namespace that does not enforce
`baseline`, and applies the policies before the service's account exists.

### The policy and the templates cannot drift

`tests/admission/fixtures` holds the driver's two Sandboxes and three
policies, and the backend's checksum Job. Rust tests render them and fail
when a fixture differs. `tests/admission` evaluates `admission.yaml` against
them with `k8s.io/apiserver`'s own policy compiler, the same code the API
server runs. The fixtures must be admitted, also with the API server's
defaults, and a mutation of each pinned field must be refused.

## Evidence

- **Policy (`tests/admission`, Go, against `k8s.io/apiserver` v0.36.2):**
  - the service's six manifests are admitted, on create and update, and
    with the defaults the API server adds;
  - another identity is not matched;
  - 99 single-field mutations are each refused: 52 of the Sandbox, 34 of
    the Job, and 13 of the network policies;
  - deleting any one of the 27 validations, or the match condition, fails
    the suite.
- **Fixtures:** `the_admission_fixtures_are_the_drivers_own_manifests`
  (`tahiti-driver-k8s`) and
  `the_admission_fixture_is_the_backends_own_checksum_job`
  (`tahiti-azure-disk`).
- **Reader (`crates/tahiti-azure-disk/tests/reader_script.rs`, Docker, the
  pinned image):**
  - with `DAC_OVERRIDE`, the digest still equals the reference encoding;
  - with no DAC capability, the reader fails on a private file;
  - with `DAC_OVERRIDE`, it can still write, create, chmod, and delete
    nothing on its read-only volume.
- **Live on AKS with Kata (`runtime/evidence/azure-2026-11-23-sandbox-admission.json`):**
  - on a cluster with AKS's `runc` class and nine other classes,
    `verify-default-install.sh`, unmodified, passed all eight checks. It
    failed with each binding removed, with a policy removed, and with a
    policy the API server type-checks with a warning;
  - all 93 mutants of the time were refused as the service's account: 92
    by their policy, and the privileged Job by field validation, as invalid
    beside `allowPrivilegeEscalation: false`;
  - `live_egress.rs` and `live_guest.rs` passed, with every Sandbox and
    network policy created through the policies;
  - `live_aks.rs`, run as the service's own account under `baseline`,
    passed. Its admitted checksum Job read the disk as root with only
    `DAC_OVERRIDE`, and reported exactly the written tree's digest.
- **Annotations, added after the AKS run (on kube-apiserver v1.36.0):**
  - a security review found the first policy left annotations unchecked,
    so the two annotation validations came after the live run;
  - on a local kube-apiserver v1.36.0 with the Sandbox CRD, the service's
    six manifests, the API server's Job defaults included, are still
    admitted;
  - all 99 mutants are refused: 97 by their policy, the privileged Job by
    field validation, and a pod-template name by the CRD's schema.
- **Contract:** `tests/admission_policy_contract.sh`.

## Consequences

- From its account, a compromised control plane can create in the sandbox
  namespace only a sandbox Tahiti itself would create, with an image of its
  choice, the checksum reader, or the three policies. It cannot add a
  container, a host path, privilege, a token, another runtime, or another
  network path.
- **Residual risk: tenancy is not checked at admission.** A policy can pin a
  pod's shape, but it cannot look up other objects. A compromised account
  could still create a hardened sandbox that names another lease's bundle
  Secret or another workspace's claim. Only the service's own authorization
  binds those names to a tenant (ADR-003, ADR-057, ADR-058).
- Changing a template now also changes `admission.yaml`. The fixture tests
  fail first, then the policy tests.
- Expressions compare typed objects only through `dyn()`. The API server
  passes unstructured objects to admission today, but type-checks against
  the schema, so the install check requires that check to be clean.
- The checksum reader's capability changes from `DAC_READ_SEARCH` to
  `DAC_OVERRIDE` (ADR-056).
- AKS clusters pass the install check unmodified: the admission check
  replaces the `runc` rule (`docs/compatibility.md`).
