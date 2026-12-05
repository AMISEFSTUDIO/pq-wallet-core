use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

use pq_wallet_core::wallet::{
    verify_multisig_transaction, verify_signed_transaction, MasterSeed, MultiSigTransaction,
    SignedTransaction, Transaction, WalletAccount,
};

#[derive(Parser)]
#[command(
    name = "pq-wallet-core",
    version,
    about = "Post-Quantum Hybrid HD Wallet & Multi-Sig Transaction Signer (ML-DSA-65 + Ed25519)",
    author = "AMISEF"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a new 256-bit HD master seed
    Init {
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Derive a hybrid ML-DSA-65 + Ed25519 account & quantum-safe pq1... address
    Derive {
        #[arg(short, long)]
        seed: PathBuf,
        #[arg(short, long, default_value_t = 0)]
        account: u32,
        #[arg(short, long, default_value_t = 0)]
        index: u32,
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Sign a cryptocurrency transaction with hybrid ML-DSA-65 + Ed25519
    SignTx {
        #[arg(short, long)]
        key: PathBuf,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: u128,
        #[arg(long)]
        nonce: u64,
        #[arg(long, default_value_t = 1000)]
        fee: u64,
        #[arg(long, default_value_t = 1)]
        chain_id: u64,
        #[arg(long, default_value = "")]
        memo: String,
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Verify a signed transaction
    VerifyTx {
        #[arg(short, long)]
        tx: PathBuf,
    },
    /// Verify an M-of-N post-quantum multi-sig transaction
    MultisigVerify {
        #[arg(short, long)]
        tx: PathBuf,
        #[arg(short, long)]
        threshold: usize,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Init { out } => {
            let seed = MasterSeed::generate();
            fs::write(&out, serde_json::to_string_pretty(&seed)?)
                .with_context(|| format!("failed to write {}", out.display()))?;
            println!("Initialized master seed at {}", out.display());
        }
        Commands::Derive {
            seed,
            account,
            index,
            out,
        } => {
            let master: MasterSeed = serde_json::from_str(&fs::read_to_string(&seed)?)?;
            let acct = master.derive_account(account, index)?;
            fs::write(&out, serde_json::to_string_pretty(&acct)?)?;
            println!("Derived {} -> {}", acct.public.path, acct.public.address);
        }
        Commands::SignTx {
            key,
            to,
            amount,
            nonce,
            fee,
            chain_id,
            memo,
            out,
        } => {
            let acct: WalletAccount = serde_json::from_str(&fs::read_to_string(&key)?)?;
            let tx = Transaction {
                chain_id,
                nonce,
                from: acct.public.address.clone(),
                to,
                amount,
                fee,
                memo,
            };
            let signed = acct.sign_transaction(tx)?;
            fs::write(&out, serde_json::to_string_pretty(&signed)?)?;
            println!("Signed tx {} -> {}", signed.tx_hash_hex, out.display());
        }
        Commands::VerifyTx { tx } => {
            let stx: SignedTransaction = serde_json::from_str(&fs::read_to_string(&tx)?)?;
            verify_signed_transaction(&stx)?;
            println!("VALID PQC transaction {} (from={})", stx.tx_hash_hex, stx.tx.from);
        }
        Commands::MultisigVerify { tx, threshold } => {
            let mtx: MultiSigTransaction = serde_json::from_str(&fs::read_to_string(&tx)?)?;
            verify_multisig_transaction(&mtx, threshold)?;
            println!(
                "VALID {}-of-{} PQC multi-sig transaction {}",
                threshold,
                mtx.authorized_signers.len(),
                mtx.tx_hash_hex
            );
        }
    }

    Ok(())
}
