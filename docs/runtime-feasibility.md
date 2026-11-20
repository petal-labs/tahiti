# Runtime feasibility matrix

Use dedicated Linux test nodes with KVM, containerd, Metrics Server, Kata 4.3.1,
and, for the comparative matrix, gVisor `release-20261109.0`. Build the cluster
with [`install.md`](install.md). The Agent Sandbox installer requires the
`kata-qemu` RuntimeClass; this matrix also needs `gvisor` when it lists it:

```sh
./scripts/install-agent-sandbox.sh <exact-kube-context>
cargo run --quiet -p tahiti-driver-k8s-spike --bin runtime-conformance -- runtime/conformance.json
```

The second command emits one redacted JSON report. It preflights the complete
RuntimeClass list before creating anything, so an unsupported class cannot fall
back to runc. For every class it provisions digest-pinned hello and headless
browser containers, verifies the resulting Pod security boundary, measures five
cold starts and density three, samples memory, and times direct exec/filesystem
operations. Resources are deleted after the run, including failure paths.

The Pod contract disables service-account token mounting, host namespaces,
privilege escalation, ambient capabilities, host paths, secret/projected
volumes, and environment injection. Standard streams from `kubectl exec` are not
included in the report. The test node must not contain production credentials.

## Recorded evidence

The live 2026-11-16 Azure run passed for both RuntimeClasses. Exact environment,
measurements, and operational findings are stored in
`runtime/evidence/azure-2026-11-16.json`. Metrics Server did not always publish a
sample immediately when a Pod became Ready, so the driver retries that bounded
measurement within `timeout_seconds`. The pinned browser image owns a socat
listener on 9222 forwarding to Chrome on 9223; the manifest intentionally
preserves the image's entrypoint and arguments.
