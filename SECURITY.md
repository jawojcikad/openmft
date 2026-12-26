# Security Architecture & Threat Model

OpenMFT is designed specifically to eliminate the root causes behind the 2023–2025 MOVEit, GoAnywhere, and Cleo ransomware campaigns:

1. **Zero Memory-Corruption Surface**: All protocol parsers (SSH/SFTP, HTTP/AS2, MIME, ASN.1/DER/CMS, OpenPGP, XML, EDIFACT/X12) are implemented in memory-safe Rust.
2. **Zero SQL Injection**: All audit queries use strict parameterized `rusqlite` bindings; no dynamic SQL interpolation.
3. **Zero Legacy Scripting Engines**: Unlike MOVEit's VBScript/PowerShell or GoAnywhere's Java expressions, OpenMFT workflows are strictly typed declarative YAML pipelines — arbitrary code execution from uploaded filenames or partner headers is structurally eliminated.
4. **Virtual Chroot SFTP Isolation & Resource Limits**: Every SFTP partner is locked inside an isolated subdirectory with component-level normalization, symlink rejection, nearest-existing-ancestor canonical containment verification, per-session open handle caps (64), enforced `max_connections`, O(1)-memory streaming SHA-256 hashing on upload, and optional SSH host-key SHA-256 fingerprint pinning on outbound `SftpPush`.
5. **Password Hygiene & Web Ops Console Hardening**: Partner SFTP passwords are stored exclusively as Argon2id PHC hashes; Web Ops UI uses constant-time Bearer token comparison, strict HTML entity escaping on all dynamic fields (zero stored XSS), `Content-Security-Policy`, `X-Frame-Options: DENY`, and `X-Content-Type-Options: nosniff`.
6. **RFC 4130 AS2 & RFC 5652 CMS Hardening**:
   - Enforces X.509 certificate validity windows (rejecting expired or not-yet-valid certs), verifies `contentType` + `messageDigest` signed attributes, enforces SHA-256/384/512 (rejecting weak SHA-1/MD5 digests), and zeroizes decrypted AES-CBC content-encryption keys on drop.
   - Enforces persistent SQLite `(partner_id, Message-ID)` replay protection (`409 Conflict`), configurable max body limits, atomic collision-free inbox writes, and strict `message/disposition-notification` MDN verification.
7. **Non-Repudiation & Tamper-Evident Audit Ledger**:
   - Every audit row is appended inside `BEGIN IMMEDIATE` transactions with `busy_timeout = 5000` and cryptographically chained (`entry_hash = SHA-256(canonical_fields || prev_hash)`). Any modification or deletion of historical rows is immediately detected by `openmft audit verify`.
8. **DMZ / Control-Plane Separation & CPU Isolation**: Protocol handlers (`openmft-sftp`, `openmft-as2`) offload CPU-heavy Argon2id, RSA/CMS, OpenPGP, and full-chain audit verification onto `tokio::task::spawn_blocking` worker pools so cryptographic floods cannot starve async network I/O.
9. **Native `rustls` TLS 1.2/1.3 Termination & Outbound CA Pinning**: Both the AS2 gateway and Web Ops Console support native pure-Rust `tokio-rustls` HTTPS (with optional `min_tls13: true`), and outbound AS2 supports per-partner `as2_ca_cert_path` root CA pinning.
10. **Per-IP Token-Bucket Rate Limiting**: Memory-bounded per-IP rate limiters (with idle-IP eviction capped at 10,000 entries) protect SFTP authentication, inbound AS2 POSTs (`429 Too Many Requests` + `Retry-After`), and Web Ops UI Bearer authentication.
11. **Continuous Fuzzing (`fuzz/`)**: Five `cargo-fuzz` LibFuzzer targets (`fuzz_edi_parser`, `fuzz_as2_mime`, `fuzz_cms_parser`, `fuzz_pgp_parser`, `fuzz_migrate_xml`) plus an always-on 300-mutation deterministic fuzz-smoke suite in `cargo test`.

## Pre-Production Pentest Readiness Checklist

Before exposing an OpenMFT node directly to untrusted internet traffic:
- [ ] Enable `tls` (`min_tls13: true`) on both `as2` and `ui` (or terminate TLS at an audited edge proxy).
- [ ] Set a strong random `ui.api_token` and bind `ui.listen_addr` to a private management interface/VPN.
- [ ] Pin `host_key_fingerprint` on every outbound `sftp_push` step and `as2_ca_cert_path` on private-CA AS2 partners.
- [ ] Enable `as2.require_signature: true` and `as2.require_encryption: true`.
- [ ] Run `cargo +nightly fuzz run` across all 5 targets in `fuzz/` and schedule an independent third-party penetration test before production cutover.
