# Security Architecture & Threat Model

OpenMFT is designed specifically to eliminate the root causes behind the 2023–2025 MOVEit, GoAnywhere, and Cleo ransomware campaigns:

1. **Zero Memory-Corruption Surface**: All protocol parsers (SSH/SFTP, HTTP/AS2, MIME, ASN.1/DER/CMS, OpenPGP, XML, EDIFACT/X12) are implemented in memory-safe Rust.
2. **Zero SQL Injection**: All audit queries use strict parameterized `rusqlite` bindings; no dynamic SQL interpolation.
3. **Zero Legacy Scripting Engines**: Unlike MOVEit's VBScript/PowerShell or GoAnywhere's Java expressions, OpenMFT workflows are strictly typed declarative YAML pipelines — arbitrary code execution from uploaded filenames or partner headers is structurally eliminated.
4. **Virtual Chroot SFTP Isolation**: Every SFTP partner is locked inside an isolated subdirectory with component-level normalization (`..` clamped to virtual root, null-byte rejection, canonical symlink containment verification).
5. **Password Hygiene**: Partner SFTP passwords are stored exclusively as Argon2id PHC hashes (never plaintext or reversible encryption); SSH Ed25519/RSA public-key auth is preferred.
6. **Non-Repudiation & Tamper-Evident Audit Ledger**:
   - Every AS2 message computes an RFC 4130 SHA-256 MIC and returns signed CMS MDNs.
   - Every audit row is cryptographically chained (`entry_hash = SHA-256(canonical_fields || prev_hash)`). Any modification or deletion of historical rows is immediately detected by `openmft audit verify`.
7. **DMZ / Control-Plane Separation**: Protocol handlers (`openmft-sftp`, `openmft-as2`) communicate with workflow execution solely via typed domain events and immutable files, enabling future multi-process DMZ edge splits without architectural rewrites.
