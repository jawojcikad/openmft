# OpenMFT

**Security-first, memory-safe Managed File Transfer (SFTP + RFC 4130 AS2 + EDI) & workflow automation gateway — written in 100% Rust.**

Built as a modern, zero-bloat drop-in replacement for legacy Private Equity MFT appliances (**Progress MOVEit**, **Fortra GoAnywhere**, **Cleo**, **Axway**) that charge \$15,000–\$100,000+/year while running heavy, vulnerability-prone JVM/.NET stacks on the public internet.

---

## Why Rust + Zero-Bloat Single Binary?

With AI-assisted engineering removing the traditional development-speed penalty of systems languages — and RAM/cloud compute prices climbing — running a 2 GB JVM appliance just to move SFTP/AS2 files is obsolete:

| Dimension | Legacy MFT (MOVEit / GoAnywhere / Cleo) | OpenMFT |
| :--- | :--- | :--- |
| **Runtime & Memory** | JVM / .NET + external DB (1–4 GB RAM) | Single static Rust binary (**< 25 MB RSS**) |
| **Memory Safety** | Legacy C/Java/.NET + XML/SQLi attack history | Memory-safe Rust, parameterized SQL, strict chroot |
| **Protocols** | SFTP, AS2, OpenPGP, EDI | Pure-Rust SFTP v3 (`russh`), RFC 4130 AS2 (CMS S/MIME + signed MDN), OpenPGP (`rPGP`), EDIFACT/X12 |
| **Audit Trail** | Mutable DB/text logs | **SHA-256 hash-chained SQLite WAL ledger** with cryptographic tamper detection |
| **Migration Path** | Months of manual rebuilding | Built-in **GoAnywhere XML & MOVEit `miccfg.xml` converter + Shadow Diff Mode** |
| **Ops UI** | Heavy separate web app server | Zero-Node, zero-dependency Web Ops Console embedded directly in the binary |

---

## Workspace Architecture

```text
crates/
├── openmft-core      # Declarative YAML/GitOps config, Argon2id auth, business calendars, SHA-256 hash-chained audit ledger
├── openmft-crypto    # Pure-Rust OpenPGP (Ed25519/Curve25519/AES-256), X.509 RSA-2048, RFC 5652 CMS SignedData & EnvelopedData
├── openmft-edi       # Deterministic UN/EDIFACT (UNA/UNB/UNH/UNT/UNZ) & ANSI X12 (ISA/GS/ST/SE/GE/IEA) structural validator
├── openmft-sftp      # Pure-Rust chrooted SFTP v3 server & client (path-traversal-proof virtual root + SSH key/Argon2id auth)
├── openmft-as2       # RFC 4130 AS2 HTTP(S) gateway & client (signed + encrypted S/MIME, SHA-256 MIC, signed synchronous MDNs)
├── openmft-workflow  # Async workflow engine (SFTP/AS2/FolderWatch/Cron+Calendar triggers, retry/DLQ, 1:1 Shadow Diff Mode)
├── openmft-migrate   # 1:1 XML-to-YAML transpiler for GoAnywhere MFT projects & MOVEit Automation miccfg.xml
├── openmft-ui        # Embedded Web Ops Console & Compliance Export API (rust-embed, zero Node.js runtime)
└── openmft-cli       # Unified `openmft` binary
```

---

## Quick Start

```bash
# Build release binary
cargo build --release --bin openmft

# 1. Scaffold a complete demo environment (keys, X.509 AS2 certs, PGP keys, Argon2id user, config)
./target/release/openmft init --dir ./demo

# 2. Start SFTP (2222), AS2 (8080), Workflow Engine, and Embedded Web Ops Console (8443)
./target/release/openmft serve --config ./demo/openmft.yaml
```

Open `http://127.0.0.1:8443` in your browser for the embedded Ops Console.

---

## Killer Migration Workflow (Migrate -> Shadow Diff -> Cutover)

### 1. Convert Legacy GoAnywhere or MOVEit Configs to YAML
```bash
openmft migrate --from goanywhere --input examples/fixtures/goanywhere_invoice_project.xml --output migrated.yaml
openmft migrate --from moveit     --input examples/fixtures/moveit_miccfg.xml              --output migrated.yaml
```
All migrated workflows automatically default to `shadow_mode: true` so you can verify safely before touching production.

### 2. Verify 1:1 Output Parity via Shadow Diff Mode
Compare OpenMFT workflow outputs byte-for-byte (SHA-256) against a folder of outputs produced by your legacy MOVEit/GoAnywhere server:
```bash
openmft shadow-diff \
  --config migrated.yaml \
  --workflow eu_retail_edifact_invoice_dispatch \
  --input-dir ./sample_inputs \
  --baseline-dir ./legacy_outputs
```

### 3. Verify Audit Ledger Integrity & Export Compliance Pack (ISO 27001 / NIS2 / SOC 2)
```bash
openmft audit verify --db ./demo/data/openmft_audit.db
openmft audit export --db ./demo/data/openmft_audit.db --out ./compliance_evidence.json
```

---

## Running the Full Test & Interoperability Suite

Tests include real end-to-end interoperability against GNU `gpg` and `openssl cms`, live SFTP chroot/traversal enforcement, live RFC 4130 AS2 signed+encrypted+signed-MDN exchange, Shadow Diff parity, and SQLite audit-chain tamper detection:

```bash
cargo test --workspace
```

---

## License

Apache-2.0
