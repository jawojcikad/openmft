# OpenMFT

### Stop paying \$40,000/year to run a 2 GB, CVE-ridden Java appliance on your perimeter.

**OpenMFT** is a security-first, memory-safe, single-binary **Managed File Transfer (SFTP + RFC 4130 AS2 + EDI) & Workflow Automation Gateway** written in 100% Rust — built as a modern drop-in off-ramp from legacy Private Equity MFT cash cows (**Progress MOVEit**, **Fortra GoAnywhere**, **Cleo**, **Axway**).

> **23 MB static binary. 12.6 MB live RAM. Zero JVM. Zero .NET. Zero Node.js. Apache-2.0.**

---

## Why OpenMFT Exists

Mid-market companies in manufacturing, retail, logistics, finance, and healthcare pay **\$15,000–\$100,000+/year** for decades-old MFT servers whose underlying job is deterministic, well-specified engineering:
* Receive/send files over **SFTP** and **AS2 (RFC 4130)**
* Validate **UN/EDIFACT** and **ANSI X12** payloads
* Encrypt/sign with **OpenPGP** and **S/MIME CMS**
* Route files on schedules, business calendars, and folder events
* Keep an auditor-proof log for **ISO 27001, NIS2, DORA, SOC 2, HIPAA, and PCI-DSS**

Instead of modernizing, PE-owned legacy vendors have hiked renewal prices 30–300% while exposing thousands of organizations to catastrophic perimeter zero-days (MOVEit, GoAnywhere, Cleo).

**OpenMFT replaces the entire stack with a single hardened Rust binary — and gives you a zero-risk migration path.**

---

## Side-by-Side Comparison

| Capability | Legacy MFT *(MOVEit / GoAnywhere / Cleo)* | **OpenMFT** |
| :--- | :--- | :--- |
| **Annual License Cost** | \$15,000 – \$100,000+ / year | **\$0 (Apache-2.0 Open Source)** |
| **Memory Footprint** | 1,500 – 4,000 MB RAM (JVM / .NET + DB) | **12.6 MB live RSS** (SFTP + AS2 + Workflows + Web UI) |
| **Binary / Deployment** | Multi-GB installer / heavy VM | **23 MB single binary** or Distroless non-root container |
| **Perimeter Security** | History of SQLi, deserialization, & RCE CVEs | Memory-safe Rust, parameterized SQL, strict chroot jails, no embedded scripting RCE |
| **Cryptography & TLS** | Legacy C/Java crypto stacks | Pure-Rust OpenPGP (`rPGP`), RFC 5652 CMS (AES-128/192/256-CBC + RSA-SHA256/384/512), native post-quantum-ready `rustls` TLS 1.3 (`aws-lc-rs`) |
| **Audit Trail** | Mutable DB tables / text logs | **Cryptographically SHA-256 hash-chained SQLite WAL ledger** — detects any altered or deleted row |
| **Switching Friction** | Months of manual rule rewriting | **Built-in GoAnywhere XML & MOVEit `miccfg.xml` transpiler + 1:1 Shadow Diff Mode** |
| **Ops Console** | Separate heavy web app server | Zero-dependency Web Ops UI embedded directly inside the binary |

---

## Key Features

### 1. Drop-In Migration + Zero-Risk Shadow Mode
The biggest barrier to leaving MOVEit or GoAnywhere isn't features — it's fear of breaking Monday morning's retail EDI invoices.
* **1:1 XML-to-YAML Converter:** Run `openmft migrate --from goanywhere` or `--from moveit` to turn legacy project/task XML into clean, GitOps-friendly `openmft.yaml` (automatically defaulting every migrated workflow to `shadow_mode: true`).
* **Shadow Diff Verification (`openmft shadow-diff`):** Mirror real production inputs through OpenMFT without touching live ERP folders or external partners, and prove **100% SHA-256 byte-for-byte parity** against your legacy MFT's baseline outputs before flipping DNS.

### 2. Battle-Tested Protocol Interoperability
Tested continuously in CI against real external production tools (**OpenSSH `/usr/bin/sftp`**, **GNU `gpg`**, and **`openssl cms`**):
* **SFTP v3 Server & Client (`openmft-sftp`):** Pure-Rust `russh` + `russh-sftp`, Argon2id password auth + SSH Ed25519/RSA public-key auth (`auth_publickey_offered` verified with real OpenSSH `sftp`), strict virtual chroot jails with ancestor-symlink escape protection, O(1)-memory streaming SHA-256 hashing, sparse-file bomb protection, and optional outbound SSH host-key SHA-256 fingerprint pinning.
* **RFC 4130 AS2 Gateway & Client (`openmft-as2`):** Signed (`multipart/signed`), encrypted (`application/pkcs7-mime`), and signed-then-encrypted transfers; SHA-256 MIC non-repudiation; synchronous signed MDNs; persistent replay protection (`409 Conflict` applied strictly post-authentication to prevent replay-table poisoning); atomic collision-free inbox writes; native TLS 1.3 (`rustls`) + outbound private-CA pinning.
* **Deterministic EDI Validator (`openmft-edi`):** Structural & control-number validation for **UN/EDIFACT** (`UNA`/`UNB`/`UNH`/`UNT`/`UNZ`) and **ANSI X12** (`ISA`/`GS`/`ST`/`SE`/`GE`/`IEA`), catching segment-count mismatches, missing trailer counts, and smuggled trailing interchanges.

### 3. Defense-in-Depth Perimeter Architecture
* **CPU Isolation (`spawn_blocking`):** Argon2id auth, RSA/CMS crypto, OpenPGP, Gzip, and full-ledger chain sweeps run off Tokio I/O workers.
* **Per-IP Rate Limiting:** Memory-bounded token-bucket rate limiters protect SFTP auth, inbound AS2 POSTs (`429 Too Many Requests` + `Retry-After`), and Web Ops UI authentication.
* **Decompression Bomb Protection:** Hard 256 MiB caps on Gzip and OpenPGP decompression.
* **Web Ops Console Hardening:** Embedded UI with HTML entity escaping (zero stored XSS), strict `CSP` / `X-Frame-Options: DENY` / `nosniff`, and constant-time Bearer token auth.
* **Continuous Fuzzing (`fuzz/`):** Five `cargo-fuzz` LibFuzzer targets covering EDI, AS2 MIME, CMS ASN.1/DER, OpenPGP, and XML migration parsers.

### 4. Auditor-Ready Compliance Out of the Box
* Every transfer, auth decision, MDN receipt, and workflow run is chained inside SQLite (`entry_hash = SHA-256(canonical_fields || prev_hash)`).
* Verify mathematical integrity anytime (`openmft audit verify`) or export a one-click JSON evidence bundle mapped to **ISO/IEC 27001:2022, EU NIS2, and SOC 2 Type II** (`openmft audit export` or via the Web Ops Console).

---

## 60-Second Quick Start

```bash
# Build the single static binary (Rust 1.89+)
cargo build --release --bin openmft

# 1. Scaffold a complete demo node (X.509 AS2 certs, OpenPGP keys, Argon2id user, YAML config)
./target/release/openmft init --dir ./demo

# 2. Launch SFTP (:2222), AS2 (:8080), Workflow Engine, and Embedded Web Ops Console (:8443)
./target/release/openmft serve --config ./demo/openmft.yaml
```

Open **`http://127.0.0.1:8443`** to inspect live transfers, verify the cryptographic audit chain, convert GoAnywhere/MOVEit XML in the browser, or validate EDI files.

---

## Migrate From GoAnywhere or MOVEit in 3 Commands

```bash
# 1. Transpile legacy XML into GitOps YAML (starts safely in shadow_mode: true)
openmft migrate --from goanywhere --input examples/fixtures/goanywhere_invoice_project.xml --output migrated.yaml
openmft migrate --from moveit     --input examples/fixtures/moveit_miccfg.xml              --output migrated.yaml

# 2. Prove 1:1 SHA-256 output parity against your legacy appliance before cutover
openmft shadow-diff \
  --config migrated.yaml \
  --workflow eu_retail_edifact_invoice_dispatch \
  --input-dir ./sample_inputs \
  --baseline-dir ./legacy_outputs

# 3. Verify the hash-chained audit ledger & export your auditor pack
openmft audit verify --db ./demo/data/openmft_audit.db
openmft audit export --db ./demo/data/openmft_audit.db --out ./compliance_evidence.json
```

---

## Docker (Distroless Non-Root)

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
├── openmft-core      # GitOps YAML config + validation, Argon2id, calendars, per-IP rate limiter, SHA-256 hash-chained SQLite ledger
├── openmft-crypto    # Pure-Rust OpenPGP (rPGP), 2-tier X.509 PKI, RFC 5652 CMS SignedData/EnvelopedData, native rustls TLS 1.3
├── openmft-edi       # Deterministic UN/EDIFACT & ANSI X12 structural validator
├── openmft-sftp      # Pure-Rust chrooted SFTP v3 server & client (host-key pinning, streaming SHA-256, OpenSSH interop)
├── openmft-as2       # RFC 4130 AS2 HTTP/HTTPS gateway & client (S/MIME, CMS, SHA-256 MIC, signed MDNs, replay protection)
├── openmft-workflow  # Async pipeline engine (SFTP/AS2/FolderWatch/Cron+Calendar, retry/DLQ, 1:1 Shadow Diff Mode)
├── openmft-migrate   # GoAnywhere MFT XML & MOVEit Automation miccfg.xml transpilers
├── openmft-ui        # Embedded zero-Node Web Ops Console & Compliance Export API
└── openmft-cli       # Unified `openmft` binary
fuzz/                 # 5 LibFuzzer (cargo-fuzz) targets for all untrusted parsers
```

See [ARCHITECTURE.md](ARCHITECTURE.md) and [SECURITY.md](SECURITY.md) for the full threat model and pre-production checklist.

---

## Verification & Interoperability Suite

```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The automated test suite verifies:
* Bidirectional OpenPGP interop with real **GNU `gpg`**
* RFC 5652 CMS signature & encryption interop with real **`openssl cms`**
* Public-key SFTP interop with real **OpenSSH `/usr/bin/sftp`**
* Native **TLS 1.3 HTTPS** AS2 & Web Ops Console with strict CA verification and `429` rate limiting
* SFTP chroot symlink-escape rejection, SSH MITM host-key rejection, AS2 pre-auth replay-poisoning protection, SQLite tamper detection, and 300-mutation parser fuzz-smoke testing

---

## Roadmap

- [x] Pure-Rust SFTP v3 server & client with virtual chroot & OpenSSH interop
- [x] RFC 4130 AS2 gateway & client (signed + encrypted + signed MDN + replay protection)
- [x] Pure-Rust OpenPGP & X.509/CMS crypto verified against GnuPG & OpenSSL
- [x] Native `rustls` TLS 1.3 termination (`aws-lc-rs`) & per-IP rate limiting
- [x] GoAnywhere XML & MOVEit `miccfg.xml` migrators + Shadow Diff Mode
- [x] Tamper-evident SHA-256 audit ledger & embedded Web Ops Console
- [ ] **OFTP2 (RFC 5024)** for European automotive & manufacturing supply chains
- [ ] **AS4 / Peppol eDelivery** profile for EU B2B e-invoicing
- [ ] **PostgreSQL HA backend** for multi-node active/active deployments
- [ ] Independent third-party penetration test report published in this repository

---

## For MSPs, ERP Integrators & Enterprise Teams

OpenMFT's core is **100% Apache-2.0 open source** — no crippled security basics, no "SSO tax", no per-sensor or per-partner licensing traps. Local MSPs and ERP/EDI integrators can deploy OpenMFT for clients and keep 100% of their implementation and managed-service margin instead of handing \$40k/yr to a legacy vendor.

## License

Licensed under the [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0).
