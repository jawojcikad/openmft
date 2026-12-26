# OpenMFT Architecture

## Design Principles

1. **Zero-Bloat Systems Engineering**: Built in 100% Rust with no JVM, no .NET runtime, and no Node.js server. Targets `< 25 MB` idle RSS so a single \$5/month VM or minimal edge container can replace a \$40,000/yr, 4 GB RAM legacy MFT appliance.
2. **Protocol/Execution Separation**:
   - **Perimeter Protocol Adapters (`openmft-sftp`, `openmft-as2`)** authenticate trading partners, enforce chroot/crypto policies, persist immutable payloads, emit cryptographic receipts (AS2 MDNs), and publish typed `MftEvent` messages.
   - **Workflow Engine (`openmft-workflow`)** consumes events, folder watches, and business-calendar cron triggers, executing strictly typed declarative steps with retry + dead-letter queue.
3. **Cryptographic Non-Repudiation**:
   - **AS2 (RFC 4130)**: Canonical CRLF MIME entity -> detached RFC 5652 CMS `SignedData` (`multipart/signed`) -> optional RFC 5652 CMS `EnvelopedData` (`AES-256-CBC` + RSA key transport) -> synchronous signed `multipart/report` MDN containing `Received-Content-MIC: <base64(SHA-256)>, sha-256`.
   - **Audit Ledger (`openmft-core`)**: Every transfer, auth decision, MDN receipt, and workflow execution is appended sequentially to SQLite (WAL + `synchronous = FULL`) with length-prefixed SHA-256 hash chaining:
     `entry_hash[n] = SHA-256(len_prefix_fields(row[n]) || entry_hash[n-1])`.
4. **Zero-Friction Legacy Offboarding (`openmft-migrate` + Shadow Mode)**:
   - Parsers convert GoAnywhere `<project>` XML and MOVEit `miccfg.xml` into GitOps-friendly `openmft.yaml` with `shadow_mode: true` enabled by default.
   - `openmft shadow-diff` runs migrated workflows non-destructively over real inputs and proves 1:1 SHA-256 output parity against legacy baseline outputs before cutover.

## Planned Phase 2 Extensions

- **OFTP2 (RFC 5024)** for European automotive & industrial supply chains (Odette).
- **AS4 / Peppol eDelivery** profile for EU B2B e-invoicing / ViDA compliance.
- **PostgreSQL HA backend** (multi-node active/active lock & shared hash-chained audit ledger) alongside embedded SQLite.
- **Continuous OSS-Fuzz / `cargo-fuzz` harnesses** on MIME, CMS, OpenPGP, SFTP, and EDIFACT/X12 parsers.
