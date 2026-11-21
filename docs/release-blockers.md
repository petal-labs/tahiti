# Release blockers

This register lists every known gap between the current repository and a 1.0
release. The Phase 8 gate (#57) cannot pass while a `B` blocker is open,
unless it has explicit, owned acceptance. Each `R` residual risk needs the
same explicit acceptance, with an owner, at that gate.

Every entry has a tracking issue. A new finding adds a row and an issue in
the same change.

## Open blockers

| ID | Blocker | Impact | Tracking | Owner | Status |
| --- | --- | --- | --- | --- | --- |
| B2 | Encrypted workspace volumes are not mounted into sandboxes | Every production adapter now exists, with live evidence: durable state stores and the PetalFlow binding store (ADR-048), append-only audit sinks (ADR-049), Key Vault workspace and browser profile keys (ADR-050), the artifact store, scanner, and quarantine (ADR-051), the OAuth token resolver and GitHub connector (ADR-052), the Cortex transport (ADR-053), the OTLP exporter (ADR-054), the OCI attestation source (ADR-055), and the Azure Disk volume backend (ADR-056). The Kubernetes driver still mounts an `emptyDir` at `/workspace`, so a sandbox does not yet use its encrypted, persistent workspace volume, and its files do not survive compute replacement. | [#143](https://github.com/petal-labs/tahiti/issues/143), [#169](https://github.com/petal-labs/tahiti/issues/169) | Project maintainer | Open |
| B3 | Guest helper not delivered into a Kata sandbox | Phase 2 exec and file conformance, and live egress through the guest forwarder, are proven only outside Kata. | [#79](https://github.com/petal-labs/tahiti/issues/79) | Project maintainer | Open |
| B4 | Release artifacts not admissible or published | Release images carry no signed attestations for admission, and the Go client module is unpublished. | [#144](https://github.com/petal-labs/tahiti/issues/144) | Project maintainer | Open |
| B5 | Fail-closed states have no operator command | Exhausted cleanup, volume deletion and key destruction, and abandoned-volume recovery need a manual, reviewed state edit. | [#145](https://github.com/petal-labs/tahiti/issues/145) | Project maintainer | Open |
| B6 | Atomic write follow-ups | Temporary files orphaned by a helper crash, and the other ADR-016 limitations. | [#77](https://github.com/petal-labs/tahiti/issues/77) | Project maintainer | Open |
| B7 | Browser profile volume not measured on Kata | The browser-beta performance evidence for the encrypted profile volume is missing (ADR-032 DG-03). | [#108](https://github.com/petal-labs/tahiti/issues/108) | Project maintainer | Open |
| B8 | Sandbox IDs are shared across tenants | The manager keys sandboxes by the client-chosen ID alone, so a claim on an ID another tenant holds is refused with `lease_conflict`. That reveals the other tenant's ID, and lets one tenant block it. | [#150](https://github.com/petal-labs/tahiti/issues/150) | Project maintainer | Open |
| R1 | Single-manager state | Lease state has one owning process, no leader election, and no rollback protection. A restored older snapshot is accepted. | [#146](https://github.com/petal-labs/tahiti/issues/146) | Project maintainer | Needs acceptance at #57 |

## Closed for Phase 8

These items closed with published evidence:

- Supply-chain admission: #51.
- Kata production profile: #52.
- Cross-tenant red team: #53.
- Failure and disaster recovery: #54.
- Capacity and performance: #55.
- The control-plane service (B1): #142. The `tahiti` service serves protocol
  1.7 on a cluster built from `install.md`, and both clients pass against it
  (`runtime/evidence/azure-2026-11-20-control-plane-service.json`).

The release documentation and fresh-cluster validation (#56) close with this
register.
