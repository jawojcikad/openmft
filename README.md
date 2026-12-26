# OpenMFT

**A security-first, memory-safe, single-binary Managed File Transfer (SFTP v3, RFC 4130 AS2, EDI) and Workflow Automation Gateway written in 100% Rust.**

> **Single static binary (~23 MB) · Low memory footprint (~13 MB RSS) · Pure Rust · Zero JVM/.NET/Node.js runtime · Apache-2.0**

---

## Technical Overview

OpenMFT consolidates perimeter B2B file transfer protocols, cryptographic processing, structural EDI validation, workflow orchestration, and tamper-evident auditing into a single hardened binary:

* **SFTP v3 Server & Client (`openmft-sftp`):** Pure-Rust `russh` + `russh-sftp` implementation supporting SSH public-key (Ed25519/RSA) and Argon2id password authentication, virtual chroot jails with canonical ancestor-symlink containment, O(1)-memory streaming SHA-256 hashing offloaded to blocking workers, anti-staircase sparse-file protection, and fail-closed outbound SSH host-key SHA-256 fingerprint pinning.
* **RFC 4130 AS2 Gateway & Client (`openmft-as2`):** Synchronous HTTP/HTTPS AS2 supporting S/MIME `multipart/signed`, CMS `application/pkcs7-mime` (`EnvelopedData`), and Sign-then-Encrypt envelopes; SHA-256 MIC non-repudiation; synchronous signed MDNs; fail-closed signature and encryption policy enforcement; dual-layer replay protection (`Message-ID` + canonical cryptographic envelope digests); atomic collision-free inbox writes; native `rustls` TLS 1.3 (`aws-lc-rs`); and strict per-partner root CA pinning (disabling built-in WebPKI roots when pinned).
* **Pure-Rust Cryptography (`openmft-crypto`):**
  * **RFC 5652 CMS:** Detached `SignedData` (RSA-SHA256/384/512) and `EnvelopedData` (AES-128/192/256-CBC + RSA key transport) with `RecipientIdentifier` (`IssuerAndSerialNumber` / `SubjectKeyIdentifier`) matching and RFC 3218 Bleichenbacher/Vaudenay oracle mitigations.
  * **OpenPGP (RFC 4880/9580):** Pure-Rust `rPGP` encryption, decryption, signing, and verification with `KeyFlags` enforcement, latest self-signature/binding-signature expiration checks, strong-digest enforcement (SHA-256/384/512/SHA-3), bounded nested decompression, and 256 MiB output caps.
  * **X.509 & TLS 1.3:** RFC 5280 2-tier PKI generation (Root CA + `ca: false` end-entity TLS leaf with SAN/EKU) and native `rustls` TLS 1.3 termination backed by `aws-lc-rs`.
* **Deterministic EDI Validator (`openmft-edi`):** Structural and control-number validation for **UN/EDIFACT** (`UNA`/`UNB`/`UNH`/`UNT`/`UNZ`) and **ANSI X12** (`ISA`/`GS`/`ST`/`SE`/`GE`/`IEA`), catching segment-count mismatches, missing header/trailer control references, duplicate interchanges, unclosed envelopes, and smuggled trailing segments.
* **Durable Workflow Engine (`openmft-workflow`):** Event-driven (`SftpUpload`, `As2Receive`), `FolderWatch` (`notify`/`inotify`), and business-calendar-aware `Schedule` (5/6/7-field cron) triggers backed by a SQLite-persisted job queue, bounded concurrency worker pool, exponential-backoff retries, dead-lettering, and **Shadow Diff Mode** for byte-for-byte SHA-256 output parity testing before cutover.
* **Tamper-Evident Audit Ledger (`openmft-core`):** Domain-separated SHA-256 hash-chained SQLite WAL ledger (`PRAGMA synchronous = FULL`) covering every transfer, authentication decision, MDN receipt, and workflow run, with mathematical chain verification (`openmft audit verify`) and JSON compliance bundle export (ISO/IEC 27001:2022, EU NIS2, SOC 2 Type II).
* **Embedded Web Ops Console (`openmft-ui`):** Zero-Node, binary-embedded operational console for inspecting live transfers, verifying the audit chain, exporting compliance bundles, converting XML configurations, and validating EDI payloads, protected by constant-time Bearer token auth, per-IP auth lockout, strict CSP/HSTS/CSRF headers, and request timeouts.

---

## Defense-in-Depth Perimeter Architecture

| Layer | Technical Control |
| :--- | :--- |
| **Memory & Process Safety** | 100% safe Rust core & protocol parsers; `panic = "abort"` release profile; zero embedded scripting engines; parameterized SQLite queries. |
| **Concurrency & DoS Protection** | Global and per-IP concurrent connection caps (IPv4 exact, IPv4-mapped IPv6 unwrapped, native IPv6 `/64`); HTTP/1.1 header timeouts; HTTP/2 keepalive & max-stream/lifetime limits; request body size & read timeouts; memory-bounded token-bucket rate limiting across all routes. |
| **CPU & I/O Isolation** | `tokio::task::spawn_blocking` offloading for Argon2id, CMS/RSA, OpenPGP, Gzip, SFTP SHA-256 hashing, and SQLite audit/chain operations. |
| **Decompression & File Caps** | Hard 256 MiB caps on Gzip, OpenPGP, SFTP client downloads, and single-open workflow input reads (eliminating TOCTOU OOM); anti-staircase sparse-file hole rejection on SFTP uploads. |
| **Secret File Hygiene** | Atomic temp-file write + `0o600` POSIX permissions for generated private keys and audit databases; secret redaction in UI API responses. |
| **Continuous Fuzzing** | Five `cargo-fuzz` (LibFuzzer) targets in `fuzz/` covering EDI, AS2 MIME, CMS ASN.1/DER, OpenPGP, and XML configuration parsers. |

---

## Quick Start

```bash
# Build the single static release binary (Rust 1.89+)
cargo build --release --bin openmft

# 1. Scaffold a demo node (X.509 AS2 certs, OpenPGP keys, Argon2id user, GitOps YAML config)
./target/release/openmft init --dir ./demo

# 2. Launch SFTP (:2222), AS2 (:8080), Workflow Engine, and Embedded Web Ops Console (:8443)
./target/release/openmft serve --config ./demo/openmft.yaml
```

Open **`http://127.0.0.1:8443`** to inspect transfers, verify the cryptographic audit chain, test XML-to-YAML migration, or inspect EDI payloads.

---

## Configuration Migration & Shadow Parity Verification

OpenMFT uses declarative GitOps YAML (`openmft.yaml`) with strict startup validation (`openmft validate`) and includes an XML-to-YAML configuration transpiler (`openmft migrate`) plus automated parity testing (`openmft shadow-diff`):

```bash
# 1. Validate configuration before deployment
openmft validate --config ./demo/openmft.yaml

# 2. Run workflows in isolated Shadow Mode and prove 1:1 SHA-256 byte-for-byte output parity
openmft shadow-diff \
  --config ./openmft.yaml \
  --workflow eu_retail_edifact_invoice_dispatch \
  --input-dir ./sample_inputs \
  --baseline-dir ./expected_outputs

# 3. Verify the hash-chained audit ledger & export a compliance evidence bundle
openmft audit verify --db ./demo/data/openmft_audit.db
openmft audit export --db ./demo/data/openmft_audit.db --out ./compliance_evidence.json
```

---

## Container Deployment (Distroless Non-Root)

The included multi-stage [Dockerfile](Dockerfile) compiles the release binary and copies it into `gcr.io/distroless/cc-debian12:nonroot` (UID `65532`) with `/var/lib/openmft` owned by `nonroot`:

```bash
docker build -t openmft:latest .
docker run -d --name openmft \
  -p 2222:2222 -p 8080:8080 -p 8443:8443 \
  -v $(pwd)/demo:/var/lib/openmft \
  openmft:latest serve --config /var/lib/openmft/openmft.yaml
```

---

## Workspace Architecture

```text
crates/
├── openmft-core      # GitOps YAML config + validation, Argon2id, business calendars, per-IP rate/connection limiters, SHA-256 hash-chained SQLite ledger & durable workflow queue
├── openmft-crypto    # Pure-Rust OpenPGP (rPGP), 2-tier X.509 PKI, RFC 5652 CMS SignedData/EnvelopedData, native rustls TLS 1.3
├── openmft-edi       # Deterministic UN/EDIFACT & ANSI X12 structural validator
├── openmft-sftp      # Pure-Rust chrooted SFTP v3 server & client (host-key pinning, streaming SHA-256, OpenSSH interop)
├── openmft-as2       # RFC 4130 AS2 HTTP/HTTPS gateway & client (S/MIME, CMS, SHA-256 MIC, signed MDNs, dual-layer replay protection)
├── openmft-workflow  # Async pipeline engine (durable SQLite queue, SFTP/AS2/FolderWatch/Cron+Calendar, retry/DLQ, Shadow Diff Mode)
├── openmft-migrate   # XML-to-YAML configuration & workflow transpilers
├── openmft-ui        # Embedded Web Ops Console & Compliance Export API
└── openmft-cli       # Unified `openmft` CLI binary
fuzz/                 # 5 LibFuzzer (cargo-fuzz) targets for all untrusted parsers
```

See [ARCHITECTURE.md](ARCHITECTURE.md) and [SECURITY.md](SECURITY.md) for the full technical architecture, threat model, and pre-production deployment checklist.

---

## Verification & Interoperability Suite

```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The automated CI suite verifies:
* Bidirectional OpenPGP encryption, decryption, and signature verification against real **GNU `gpg`**
* RFC 5652 CMS signing and encryption interoperability against real **`openssl cms`**
* Public-key SFTP transfer interoperability against real **OpenSSH `/usr/bin/sftp`**
* Native **TLS 1.3 HTTPS** AS2 and Web Ops Console with strict CA verification, HSTS, CSRF, and `429` rate limiting
* SFTP chroot symlink-escape rejection, fail-closed SSH host-key verification, AS2 cryptographic envelope replay rejection (including Base64 re-encoding), Linux `inotify` `FolderWatch` on atomic non-overwriting commits, SQLite audit chain tamper detection (including `NULL` vs `""`), and deterministic parser fuzz-smoke testing

---

## Technical Roadmap

- [x] Pure-Rust SFTP v3 server & client with virtual chroot & OpenSSH interop
- [x] RFC 4130 AS2 gateway & client (signed + encrypted + signed MDN + dual-layer replay protection)
- [x] Pure-Rust OpenPGP & X.509/CMS crypto verified against GnuPG & OpenSSL
- [x] Native `rustls` TLS 1.3 termination (`aws-lc-rs`), per-IP connection caps & rate limiting
- [x] Durable SQLite workflow queue, XML-to-YAML configuration migration & Shadow Diff Mode
- [x] Tamper-evident SHA-256 audit ledger & embedded Web Ops Console
- [ ] **OFTP2 (RFC 5024)** protocol support
- [ ] **AS4 / Peppol eDelivery** profile support
- [ ] **PostgreSQL HA backend** for multi-node active/active deployments
- [ ] Independent third-party penetration test report

---

## License

Licensed under the [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0).
