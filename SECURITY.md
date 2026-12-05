# Security Policy

**Maintainer & Copyright Holder:** AMISEF (`amisef.studio@gmail.com`)

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Cryptographic Design & Quantum Threat Model

Classical ECDSA/Ed25519 blockchain wallets are vulnerable to Shor's algorithm on a cryptographically relevant quantum computer—especially once a public key is exposed on-chain. `pq-wallet-core` mitigates this with:

- **Hybrid Deterministic Key Derivation:** 256-bit master entropy (or `Argon2id` passphrase + salt) expanded via `HKDF-SHA512` along hierarchical paths (`m/44'/9999'/account'/index'`) to deterministically derive both `Ed25519` and `ML-DSA-65` (FIPS 204) keypairs.
- **Hash-Based Quantum-Safe Addresses (`pq1...`):** Addresses commit to the `BLAKE3` hash of the hybrid public key + checksum, preventing raw public key exposure before first spend.
- **Dual-Signature Transactions:** Every transaction is canonically hashed with `BLAKE3` and signed with **both** `Ed25519` and `ML-DSA-65`. Verification requires both signatures to pass.
- **M-of-N PQC Multi-Sig:** Supports threshold quorum verification across distinct post-quantum signers.

## Reporting a Vulnerability

Please report security issues privately to **AMISEF** (`amisef.studio@gmail.com`).
