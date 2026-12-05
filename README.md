# pq-wallet-core

A practical **Post-Quantum Hybrid HD Wallet, Quantum-Safe Address Engine & Multi-Sig Transaction Signer** in Rust.

Built to protect cryptocurrency custody, signing infrastructure, and treasury multi-sigs against quantum key-recovery attacks (Shor's algorithm).

---

## Features

- **Hierarchical Deterministic (HD) Hybrid Keys:** Derives both `ML-DSA-65` (NIST FIPS 204) and `Ed25519` keypairs deterministically from a 32-byte master seed via `HKDF-SHA512`.
- **Quantum-Safe Address Format (`pq1...`):** Address derived from `BLAKE3(ed25519_pk || mldsa65_pk)` with embedded 4-byte checksum—keeping public keys hidden until spend.
- **Canonical Transaction Signing & Verification:** Domain-separated `BLAKE3` transaction digest signed by both `Ed25519` and `ML-DSA-65`.
- **M-of-N Post-Quantum Multi-Sig:** Verify threshold quorums across independent hybrid signers without duplicate-signer replay.

---

## Installation

```bash
git clone https://github.com/AMISEF/pq-wallet-core.git
cd pq-wallet-core
cargo build --release
```

## CLI Usage

```bash
# 1. Initialize a new HD master seed
pq-wallet-core init --out master.seed.json

# 2. Derive a quantum-safe account address & keypair
pq-wallet-core derive --seed master.seed.json --account 0 --index 0 --out acct0.key.json

# 3. Sign a transaction
pq-wallet-core sign-tx \
  --key acct0.key.json \
  --to pq1... \
  --amount 250000000 \
  --nonce 1 \
  --fee 1000 \
  --chain-id 1 \
  --out tx.signed.json

# 4. Verify a signed transaction
pq-wallet-core verify-tx --tx tx.signed.json

# 5. Verify an M-of-N multi-sig transaction bundle
pq-wallet-core multisig-verify --tx tx.multisig.json --threshold 2
```

---

## License & Copyright

MIT License — Copyright (c) 2026 **AMISEF**. See [LICENSE](LICENSE) and [SECURITY.md](SECURITY.md).
