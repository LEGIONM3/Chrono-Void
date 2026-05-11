// rust-enclave/src/bin/keygen_subprocess.rs
// ============================================================
// Chrono-Vault V3.0 — Standalone Keygen Subprocess Binary
//
// Invoked by the enclave server as a subprocess to isolate
// key generation in a separate process address space.
// Outputs a JSON object to stdout on success, exits non-zero
// on any failure.
//
// Stdout format:
// {
//   "public_key_hex": "<hex string, 3136 chars = 1568 bytes>",
//   "key_id": "<hex string, 32 chars = 16 bytes>",
//   "vdf_proof_hex": "<hex string, 64 chars = 32 bytes>",
//   "created_at": "<ISO 8601 UTC>"
// }
// ============================================================

use chrono::Utc;
use oqs::kem::{self, Kem};
use sha2::{Digest, Sha256};
use std::process;
use zeroize::Zeroize;

// Pull in VDF module from the library root
// When compiled as a separate binary, we need to re-declare the module
mod vdf_ticker {
    include!("../vdf_ticker.rs");
}

fn main() {
    // Initialize minimal stderr logging for subprocess
    eprintln!("[keygen_subprocess] Starting ML-KEM-1024 key generation...");

    // 1. Parse optional seed argument (hex-encoded 32 bytes)
    //    Usage: keygen_subprocess [seed_hex]
    let vdf_seed: [u8; 32] = if let Some(arg) = std::env::args().nth(1) {
        match hex::decode(&arg) {
            Ok(bytes) if bytes.len() == 32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                arr
            }
            _ => {
                eprintln!("[keygen_subprocess] ERROR: seed must be 64 hex chars (32 bytes)");
                process::exit(1);
            }
        }
    } else {
        // Derive seed from current time
        let now_unix = Utc::now().timestamp() as u64;
        let nonce = {
            use rand::RngCore;
            let mut rng = rand::thread_rng();
            rng.next_u64()
        };
        vdf_ticker::derive_vdf_seed(now_unix, nonce)
    };

    // 2. Compute VDF proof
    eprintln!("[keygen_subprocess] Computing VDF proof (this takes ~5 seconds)...");
    let vdf_proof = vdf_ticker::compute_vdf_proof(&vdf_seed);
    eprintln!("[keygen_subprocess] VDF proof computed.");

    // 3. Generate ML-KEM-1024 keypair
    let kem = match Kem::new(kem::Algorithm::Kyber1024) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("[keygen_subprocess] ERROR: Failed to init Kyber1024: {}", e);
            process::exit(2);
        }
    };

    let (pk, mut sk) = match kem.keypair() {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("[keygen_subprocess] ERROR: keypair() failed: {}", e);
            process::exit(3);
        }
    };

    let pk_bytes = pk.into_vec();
    let mut sk_bytes = sk.into_vec();

    // 4. Derive key_id from public key fingerprint
    let fingerprint = Sha256::digest(&pk_bytes);
    let key_id = hex::encode(&fingerprint[..16]);

    // 5. Build and emit JSON output to stdout
    let output = serde_json::json!({
        "public_key_hex": hex::encode(&pk_bytes),
        "key_id": key_id,
        "vdf_proof_hex": hex::encode(vdf_proof),
        "created_at": Utc::now().to_rfc3339(),
    });

    println!("{}", output);

    // 6. Zero secret key memory before exit
    //    This is belt-and-suspenders — the OS will reclaim the memory
    //    on process exit anyway, but we zero explicitly for defense-in-depth
    sk_bytes.zeroize();

    eprintln!("[keygen_subprocess] Complete. Secret key zeroed.");
    process::exit(0);
}
