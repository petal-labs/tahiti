# Phase 0 exit gate

Phase 0 is complete only when the `Phase 0 exit gate` CI job passes. Phase 1
work must not begin while that job is absent, skipped, or failing.

The committed evidence manifest at `phase0/evidence.json` maps TH-00.1 through
TH-00.5 to their closed issues, merged pull requests, successful CI runs, and
repository evidence. The verifier checks the manifest without network access so
the result is reproducible from a clean checkout.

The gate fails closed when:

- a required evidence file or accepted decision is missing;
- a required CI conclusion is not `success`;
- a required threat probe is disabled;
- the runtime evidence does not pass for both `kata-qemu` and `gvisor`; or
- the production runtime is not `kata-qemu`, an automatic fallback is allowed,
  or local development is not marked as credential-free with no production
  endpoints.

Run the complete local gate with:

```sh
./tests/phase0_gate_contract.sh
cargo test -p tahiti-phase0-gate --all-targets
cargo run --quiet -p tahiti-phase0-gate --bin phase0-gate -- phase0/evidence.json .
```

The command writes only a bounded JSON result with stable error codes. It does
not echo input, file contents, credentials, or environment data.
