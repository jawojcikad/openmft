# Security Architecture & Threat Model

OpenMFT is designed to eliminate the memory-corruption, injection, replay, oracle, and crash-consistency failure modes common in managed file transfer gateways:

1. **Zero Memory-Corruption Surface**: All protocol parsers (SSH/SFTP, HTTP/AS2, MIME, ASN.1/DER/CMS, OpenPGP, XML, EDIFACT/X12) are implemented in memory-safe Rust.
2. **Zero SQL Injection**: All audit and queue queries use strict parameterized `rusqlite` bindings; no dynamic SQL interpolation.
3. **Zero Legacy Scripting Engines**: Workflows are strictly typed declarative YAML pipelines — arbitrary code execution from uploaded filenames, partner headers, or EDI fields is structurally eliminated.
4. **Virtual Chroot SFTP Isolation & Resource Limits**:
   - Every SFTP partner is locked inside an isolated subdirectory with component-level normalization, symlink rejection, and nearest-existing-ancestor canonical containment verification.
   - Enforces exclusive bidirectional path + inode write locks (`ActiveWriteGuard`) across `open`, `close`, `rename`, `remove`, and `rmdir`; fd-pinned O(1)-memory streaming SHA-256 hashing on close; sparse-file amplification capping; per-session (64) and global (512) open handle caps; pre-auth login grace timeout (30s); global Argon2id concurrency cap (8); SHA-1 `ssh-rsa` / `ssh-dss` public-key rejection; and mandatory fail-closed SSH host-key SHA-256 fingerprint pinning on outbound `SftpPush`.
5. **Password Hygiene & Web Ops Console Hardening**:
   - Partner SFTP passwords are stored exclusively as Argon2id PHC hashes (with `openmft keygen password-hash` reading secrets from `stdin` rather than `argv`), and generated config/key files are written atomically with `0o600` permissions.
   - Web Ops UI enforces constant-time Bearer token comparison, per-IP auth lockout before body parsing, CSRF `Sec-Fetch-Site` checks, secret redaction in API responses, strict HTML entity escaping on all dynamic fields (zero stored XSS), `Content-Security-Policy`, `X-Frame-Options: DENY`, and `X-Content-Type-Options: nosniff`.
6. **RFC 4130 AS2, RFC 5652 CMS & OpenPGP Hardening**:
   - Enforces X.509 certificate validity windows, `id-data` detached content type, exact-once `contentType` + `messageDigest` signed attributes, SHA-256/384/512 only (rejecting SHA-1/MD5), CMS `RecipientIdentifier` matching with RFC 3218 implicit-rejection defense, and zeroization of decrypted AES-256-CBC content-encryption keys on drop.
   - Defends against adaptive chosen-ciphertext / CBC padding & header oracles via strict RFC 5322/2045 validation of decrypted inner MIME headers, `strict_enclosure` preamble/epilogue rejection on encrypted `multipart/signed`, hub-global `enc:` CEK replay lookup before MIME parsing and RSA verification, uniform opaque `400 Bad Request` responses on encrypted failures/replays, and rejection of reflected MDN `multipart/report` payloads on the data receive endpoint.
   - Commits replay protection, hidden `.tmp` `sync_all` + `hard_link` inbox reveal, hash-chained audit logging, and leased `workflow_queue` insertion inside a single atomic `BEGIN IMMEDIATE` SQLite transaction before returning signed MDNs.
   - OpenPGP (`rPGP`) enforces primary/subkey self-signature, back-signature, key-flag, revocation, and expiration checks, MDC/SEIPDv1 integrity protection, and bounded recursive decompression (256 MiB / 4 layers).
7. **Non-Repudiation, Crash-Safe Queuing & Tamper-Evident Audit Ledger**:
   - Every audit row is appended inside `BEGIN IMMEDIATE` transactions (`PRAGMA synchronous = FULL`, `busy_timeout = 5000`) and domain-separated SHA-256 hash-chained; any tampering or deletion is immediately detected by `openmft audit verify`.
   - Workflow jobs use crash-safe SQLite leasing (`pending` -> `in_progress` -> `ack` or `dlq_failed`) with `fsync`-backed atomic DLQ and `CopyLocal` writes.
8. **DMZ / Control-Plane Separation & CPU Isolation**: Protocol handlers (`openmft-sftp`, `openmft-as2`) offload CPU-heavy Argon2id, RSA/CMS, OpenPGP, and SQLite ledger/commit work onto `tokio::task::spawn_blocking` worker pools, with global and per-IP concurrent body limits plus per-chunk idle timeouts so slowloris or cryptographic floods cannot starve async network I/O.
9. **Native `rustls` TLS 1.2/1.3 Termination & Outbound CA Pinning**: Both the AS2 gateway and Web Ops Console support native pure-Rust `tokio-rustls` HTTPS (with optional `min_tls13: true`), and outbound AS2 supports per-partner `as2_ca_cert_path` root CA pinning.
10. **Per-IP Token-Bucket Rate Limiting**: Memory-bounded per-IP rate limiters (with IPv4-mapped IPv6 normalization and `/64` IPv6 aggregation) protect SFTP authentication, inbound AS2 endpoints (`429 Too Many Requests` + `Retry-After`), and Web Ops UI Bearer authentication.
11. **Continuous Fuzzing (`fuzz/`)**: Five `cargo-fuzz` LibFuzzer targets (`fuzz_edi_parser`, `fuzz_as2_mime`, `fuzz_cms_parser`, `fuzz_pgp_parser`, `fuzz_migrate_xml`) plus an always-on deterministic fuzz-smoke suite in `cargo test`.

## Pre-Production Pentest Readiness Checklist

Before exposing an OpenMFT node directly to untrusted internet traffic:
- [ ] Enable `tls` (`min_tls13: true`) on both `as2` and `ui` (or terminate TLS at an audited edge proxy).
- [ ] Set a strong random `ui.api_token` and bind `ui.listen_addr` to a private management interface/VPN.
- [ ] Pin `host_key_fingerprint` on every outbound `sftp_push` step and `as2_ca_cert_path` on private-CA AS2 partners.
- [ ] Enable `as2.require_signature: true` and `as2.require_encryption: true`.
- [ ] Run `cargo +nightly fuzz run` across all 5 targets in `fuzz/` and schedule an independent third-party penetration test before production cutover.
