use pq_wallet_core::wallet::{
    validate_address_checksum, verify_multisig_transaction, verify_signed_transaction, MasterSeed,
    MultiSigTransaction, Transaction,
};

#[test]
fn deterministic_hd_derivation_and_tx_signing() {
    let seed = MasterSeed::generate();
    let acct0_a = seed.derive_account(0, 0).unwrap();
    let acct0_b = seed.derive_account(0, 0).unwrap();
    let acct1 = seed.derive_account(0, 1).unwrap();

    assert_eq!(acct0_a.public.address, acct0_b.public.address);
    assert_ne!(acct0_a.public.address, acct1.public.address);
    assert!(validate_address_checksum(&acct0_a.public.address));
    assert!(validate_address_checksum(&acct1.public.address));

    let tx = Transaction {
        chain_id: 1,
        nonce: 42,
        from: acct0_a.public.address.clone(),
        to: acct1.public.address.clone(),
        amount: 500_000_000,
        fee: 2100,
        memo: "PQC treasury transfer".to_string(),
    };

    let mut stx = acct0_a.sign_transaction(tx).unwrap();
    verify_signed_transaction(&stx).unwrap();

    // Tamper amount -> must fail
    stx.tx.amount += 1;
    assert!(verify_signed_transaction(&stx).is_err());
}

#[test]
fn pqc_multisig_threshold_and_duplicate_rejection() {
    let seed = MasterSeed::generate();
    let s1 = seed.derive_account(1, 0).unwrap();
    let s2 = seed.derive_account(1, 1).unwrap();
    let s3 = seed.derive_account(1, 2).unwrap();

    let tx = Transaction {
        chain_id: 1,
        nonce: 7,
        from: s1.public.address.clone(),
        to: s3.public.address.clone(),
        amount: 9_000_000,
        fee: 500,
        memo: "2-of-3 PQC multisig".to_string(),
    };
    let digest = tx.canonical_digest();

    let mtx = MultiSigTransaction {
        tx: tx.clone(),
        tx_hash_hex: hex::encode(digest),
        authorized_signers: vec![
            s1.public.address.clone(),
            s2.public.address.clone(),
            s3.public.address.clone(),
        ],
        signatures: vec![
            s1.sign_digest(&digest).unwrap(),
            s2.sign_digest(&digest).unwrap(),
        ],
    };

    verify_multisig_transaction(&mtx, 2).unwrap();
    assert!(verify_multisig_transaction(&mtx, 3).is_err());

    // Duplicate signer replay must fail
    let dup_mtx = MultiSigTransaction {
        tx,
        tx_hash_hex: hex::encode(digest),
        authorized_signers: mtx.authorized_signers.clone(),
        signatures: vec![
            s1.sign_digest(&digest).unwrap(),
            s1.sign_digest(&digest).unwrap(),
        ],
    };
    assert!(verify_multisig_transaction(&dup_mtx, 2).is_err());
}
