use std::collections::HashSet;

use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{
    Signature as EdSig, Signer as EdSigner, SigningKey, Verifier as EdVerifier, VerifyingKey,
};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as DsaKeyGen, SerDes as DsaSerDes, Signer as DsaSigner, Verifier as DsaVerifier};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use zeroize::{Zeroize, ZeroizeOnDrop};

const TX_SIG_CTX: &[u8] = b"AMISEF-PQ-WALLET-TX-V1";
const ADDR_PREFIX: &str = "pq1";

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct MasterSeed {
    pub version: u16,
    pub seed_hex: String,
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct HybridAccountPublic {
    pub path: String,
    pub address: String,
    pub ed25519_pk_b64: String,
    pub mldsa65_pk_b64: String,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct HybridAccountSecret {
    pub ed25519_sk_b64: String,
    pub mldsa65_sk_b64: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WalletAccount {
    pub public: HybridAccountPublic,
    pub secret: HybridAccountSecret,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Transaction {
    pub chain_id: u64,
    pub nonce: u64,
    pub from: String,
    pub to: String,
    pub amount: u128,
    pub fee: u64,
    pub memo: String,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct HybridTxSignature {
    pub signer_address: String,
    pub ed25519_pk_b64: String,
    pub mldsa65_pk_b64: String,
    pub ed25519_sig_b64: String,
    pub mldsa65_sig_b64: String,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct SignedTransaction {
    pub tx: Transaction,
    pub tx_hash_hex: String,
    pub signature: HybridTxSignature,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct MultiSigTransaction {
    pub tx: Transaction,
    pub tx_hash_hex: String,
    pub authorized_signers: Vec<String>,
    pub signatures: Vec<HybridTxSignature>,
}

impl MasterSeed {
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let hex_str = hex::encode(seed);
        seed.zeroize();
        Self {
            version: 1,
            seed_hex: hex_str,
        }
    }

    pub fn derive_account(&self, account: u32, index: u32) -> Result<WalletAccount> {
        let mut master = hex::decode(&self.seed_hex)?;
        if master.len() != 32 {
            master.zeroize();
            return Err(anyhow!("master seed must be 32 bytes"));
        }

        let path = format!("m/44'/9999'/{account}'/{index}'");
        let hk = Hkdf::<Sha512>::new(Some(b"AMISEF-PQ-HD-WALLET-V1"), &master);
        master.zeroize();

        let mut okm = [0u8; 64];
        hk.expand(path.as_bytes(), &mut okm)
            .map_err(|_| anyhow!("HKDF-SHA512 expansion failed"))?;

        let mut ed_seed = [0u8; 32];
        let mut dsa_seed = [0u8; 32];
        ed_seed.copy_from_slice(&okm[0..32]);
        dsa_seed.copy_from_slice(&okm[32..64]);
        okm.zeroize();

        let ed_sk = SigningKey::from_bytes(&ed_seed);
        ed_seed.zeroize();
        let ed_pk = ed_sk.verifying_key();

        let (dsa_pk, dsa_sk) = ml_dsa_65::KG::keygen_from_seed(&dsa_seed);
        dsa_seed.zeroize();

        let ed_pk_bytes = ed_pk.to_bytes();
        let dsa_pk_bytes = dsa_pk.into_bytes();
        let address = derive_quantum_safe_address(&ed_pk_bytes, &dsa_pk_bytes);

        Ok(WalletAccount {
            public: HybridAccountPublic {
                path,
                address,
                ed25519_pk_b64: B64.encode(ed_pk_bytes),
                mldsa65_pk_b64: B64.encode(dsa_pk_bytes),
            },
            secret: HybridAccountSecret {
                ed25519_sk_b64: B64.encode(ed_sk.to_bytes()),
                mldsa65_sk_b64: B64.encode(dsa_sk.into_bytes()),
            },
        })
    }
}

pub fn derive_quantum_safe_address(ed_pk: &[u8; 32], mldsa_pk: &[u8]) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"AMISEF-PQ-ADDR-V1");
    h.update(ed_pk);
    h.update(mldsa_pk);
    let digest = h.finalize();
    let payload = &digest.as_bytes()[..20];

    let mut csum_h = blake3::Hasher::new();
    csum_h.update(b"AMISEF-PQ-ADDR-CHK-V1");
    csum_h.update(payload);
    let csum_hash = csum_h.finalize();
    let csum = &csum_hash.as_bytes()[..4];

    let mut full = Vec::with_capacity(24);
    full.extend_from_slice(payload);
    full.extend_from_slice(csum);
    format!("{ADDR_PREFIX}{}", hex::encode(full))
}

pub fn validate_address_checksum(address: &str) -> bool {
    let Some(hex_part) = address.strip_prefix(ADDR_PREFIX) else {
        return false;
    };
    let Ok(bytes) = hex::decode(hex_part) else {
        return false;
    };
    if bytes.len() != 24 {
        return false;
    }
    let (payload, csum) = bytes.split_at(20);
    let mut csum_h = blake3::Hasher::new();
    csum_h.update(b"AMISEF-PQ-ADDR-CHK-V1");
    csum_h.update(payload);
    let expected_hash = csum_h.finalize();
    let expected = &expected_hash.as_bytes()[..4];
    csum == expected
}

impl Transaction {
    pub fn canonical_digest(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"AMISEF-PQ-TX-V1");
        h.update(&self.chain_id.to_be_bytes());
        h.update(&self.nonce.to_be_bytes());
        h.update(&(self.from.len() as u32).to_be_bytes());
        h.update(self.from.as_bytes());
        h.update(&(self.to.len() as u32).to_be_bytes());
        h.update(self.to.as_bytes());
        h.update(&self.amount.to_be_bytes());
        h.update(&self.fee.to_be_bytes());
        h.update(&(self.memo.len() as u32).to_be_bytes());
        h.update(self.memo.as_bytes());
        *h.finalize().as_bytes()
    }
}

impl WalletAccount {
    pub fn sign_transaction(&self, tx: Transaction) -> Result<SignedTransaction> {
        if tx.from != self.public.address {
            return Err(anyhow!(
                "tx.from ({}) does not match signer address ({})",
                tx.from,
                self.public.address
            ));
        }
        let digest = tx.canonical_digest();
        let sig = self.sign_digest(&digest)?;
        Ok(SignedTransaction {
            tx,
            tx_hash_hex: hex::encode(digest),
            signature: sig,
        })
    }

    pub fn sign_digest(&self, digest: &[u8; 32]) -> Result<HybridTxSignature> {
        let mut ed_bytes: [u8; 32] = B64
            .decode(&self.secret.ed25519_sk_b64)?
            .try_into()
            .map_err(|_| anyhow!("invalid Ed25519 secret key length"))?;
        let ed_sk = SigningKey::from_bytes(&ed_bytes);
        ed_bytes.zeroize();
        let ed_sig = ed_sk.sign(digest);

        let mut dsa_bytes: [u8; ml_dsa_65::SK_LEN] = B64
            .decode(&self.secret.mldsa65_sk_b64)?
            .try_into()
            .map_err(|_| anyhow!("invalid ML-DSA-65 secret key length"))?;
        let dsa_sk = ml_dsa_65::PrivateKey::try_from_bytes(dsa_bytes)
            .map_err(|e| anyhow!("invalid ML-DSA-65 secret key: {e}"))?;
        dsa_bytes.zeroize();
        let dsa_sig = dsa_sk
            .try_sign(digest, TX_SIG_CTX)
            .map_err(|e| anyhow!("ML-DSA-65 signing failed: {e}"))?;

        Ok(HybridTxSignature {
            signer_address: self.public.address.clone(),
            ed25519_pk_b64: self.public.ed25519_pk_b64.clone(),
            mldsa65_pk_b64: self.public.mldsa65_pk_b64.clone(),
            ed25519_sig_b64: B64.encode(ed_sig.to_bytes()),
            mldsa65_sig_b64: B64.encode(dsa_sig),
        })
    }
}

pub fn verify_hybrid_sig(digest: &[u8; 32], sig: &HybridTxSignature) -> Result<()> {
    if !validate_address_checksum(&sig.signer_address) {
        return Err(anyhow!("invalid signer address checksum"));
    }

    let ed_pk_bytes: [u8; 32] = B64
        .decode(&sig.ed25519_pk_b64)?
        .try_into()
        .map_err(|_| anyhow!("invalid Ed25519 public key"))?;
    let dsa_pk_bytes: [u8; ml_dsa_65::PK_LEN] = B64
        .decode(&sig.mldsa65_pk_b64)?
        .try_into()
        .map_err(|_| anyhow!("invalid ML-DSA-65 public key"))?;

    let derived_addr = derive_quantum_safe_address(&ed_pk_bytes, &dsa_pk_bytes);
    if derived_addr != sig.signer_address {
        return Err(anyhow!("public keys do not match signer_address"));
    }

    let ed_pk = VerifyingKey::from_bytes(&ed_pk_bytes)?;
    let ed_sig_bytes: [u8; 64] = B64
        .decode(&sig.ed25519_sig_b64)?
        .try_into()
        .map_err(|_| anyhow!("invalid Ed25519 signature"))?;
    ed_pk
        .verify(digest, &EdSig::from_bytes(&ed_sig_bytes))
        .map_err(|_| anyhow!("Ed25519 signature verification failed"))?;

    let dsa_pk = ml_dsa_65::PublicKey::try_from_bytes(dsa_pk_bytes)
        .map_err(|e| anyhow!("invalid ML-DSA-65 public key: {e}"))?;
    let dsa_sig_bytes: [u8; ml_dsa_65::SIG_LEN] = B64
        .decode(&sig.mldsa65_sig_b64)?
        .try_into()
        .map_err(|_| anyhow!("invalid ML-DSA-65 signature"))?;
    if !dsa_pk.verify(digest, &dsa_sig_bytes, TX_SIG_CTX) {
        return Err(anyhow!("ML-DSA-65 signature verification failed"));
    }

    Ok(())
}

pub fn verify_signed_transaction(stx: &SignedTransaction) -> Result<()> {
    if !validate_address_checksum(&stx.tx.to) {
        return Err(anyhow!("invalid recipient address checksum"));
    }
    if stx.tx.from != stx.signature.signer_address {
        return Err(anyhow!("tx.from does not match signature.signer_address"));
    }
    let digest = stx.tx.canonical_digest();
    if hex::encode(digest) != stx.tx_hash_hex {
        return Err(anyhow!("tx_hash_hex mismatch"));
    }
    verify_hybrid_sig(&digest, &stx.signature)
}

pub fn verify_multisig_transaction(mtx: &MultiSigTransaction, threshold: usize) -> Result<()> {
    if threshold == 0 {
        return Err(anyhow!("threshold must be >= 1"));
    }
    let digest = mtx.tx.canonical_digest();
    if hex::encode(digest) != mtx.tx_hash_hex {
        return Err(anyhow!("tx_hash_hex mismatch"));
    }
    let allowed: HashSet<&str> = mtx.authorized_signers.iter().map(String::as_str).collect();
    let mut seen: HashSet<&str> = HashSet::new();

    for sig in &mtx.signatures {
        if !allowed.contains(sig.signer_address.as_str()) {
            return Err(anyhow!("unauthorized signer {}", sig.signer_address));
        }
        if !seen.insert(sig.signer_address.as_str()) {
            return Err(anyhow!("duplicate signature from {}", sig.signer_address));
        }
        verify_hybrid_sig(&digest, sig)?;
    }

    if seen.len() < threshold {
        return Err(anyhow!(
            "insufficient valid signatures: got {}, need {}",
            seen.len(),
            threshold
        ));
    }
    Ok(())
}
