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
8. **DMZ / Control-Plane Separation**: Protocol handlers (`openmft-sftp`, `openmft-as2`) communicate with workflow execution solely via typed domain events and atomic files, enabling multi-process DMZ edge splits without architectural rewrites.
