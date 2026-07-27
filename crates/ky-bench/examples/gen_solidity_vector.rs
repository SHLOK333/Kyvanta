//! Emits a test vector for the Solidity verifier.
//!
//!     cargo run -p ky-bench --release --example gen_solidity_vector
//!
//! Writes `contracts/test/vector.json`. The Solidity implementation is checked
//! against a signature produced by the Rust implementation, which is itself
//! checked against NIST's vectors -- so a Solidity bug cannot hide behind a
//! matching Rust bug.
//!
//! Deterministic signing is used so the vector is stable across runs and a
//! Solidity failure can be reproduced exactly.

use ky_slhdsa::params::SHA2_128S;
use ky_slhdsa::Slhdsa;
use rand::rngs::StdRng;
use rand::SeedableRng;
use sha3::{Digest, Keccak256};

fn main() {
    let params = SHA2_128S;
    let slh = Slhdsa::new(params);

    // Fixed seed: the vector must not change between runs.
    let mut rng = StdRng::seed_from_u64(0x4B59_4E54);
    let (sk, pk) = slh.keygen(&mut rng);

    // A 32-byte message, as an Ethereum transaction hash would be.
    let message: [u8; 32] = Keccak256::digest(b"kyvanta solidity verifier vector").into();

    let sig = slh.sign_internal(&message, &sk, None);
    assert!(
        slh.verify_internal(&message, &sig, &pk).is_valid(),
        "refusing to emit a vector that does not verify in Rust"
    );
    assert_eq!(sig.len(), params.sig_bytes());
    assert_eq!(pk.as_bytes().len(), params.pk_bytes());

    // A second vector with one bit flipped, so the Solidity test can prove it
    // rejects as well as accepts. A verifier that returns true unconditionally
    // would otherwise pass.
    let mut bad_sig = sig.clone();
    bad_sig[1000] ^= 0x01;
    assert!(!slh.verify_internal(&message, &bad_sig, &pk).is_valid());

    // Intermediate stages, so a Solidity mismatch can be localised to a stage
    // rather than only observed at the final comparison.
    let stages = ky_slhdsa::debug_stages(&slh, &message, &sig, &pk)
        .expect("signature verifies, so its stages are computable");

    // Hash-call profile for one verification, so the gas model can be checked
    // against the exact operation count rather than an estimate.
    slh.reset_counters();
    let _ = slh.verify_internal(&message, &sig, &pk);
    let counts = slh.counts();

    let json = format!(
        r#"{{
  "paramSet": "{}",
  "message": "0x{}",
  "publicKey": "0x{}",
  "signature": "0x{}",
  "tamperedSignature": "0x{}",
  "signatureBytes": {},
  "digest": "0x{}",
  "idxTree": {},
  "idxLeaf": {},
  "forsPk": "0x{}",
  "hashProfile": {{
    "f": {},
    "h": {},
    "t_l": {},
    "h_msg": {},
    "totalTweaks": {},
    "sha256Blocks": {}
  }}
}}
"#,
        params.name,
        hex::encode(message),
        hex::encode(pk.as_bytes()),
        hex::encode(&sig),
        hex::encode(&bad_sig),
        sig.len(),
        hex::encode(&stages.digest),
        stages.idx_tree,
        stages.idx_leaf,
        hex::encode(&stages.fors_pk),
        counts.f,
        counts.h,
        counts.t_l,
        counts.h_msg,
        counts.total_tweaks(),
        counts.sha256_blocks,
    );

    let path = std::path::Path::new("contracts/test/vector.json");
    std::fs::create_dir_all(path.parent().unwrap()).expect("cannot create contracts/test");
    std::fs::write(path, json).expect("cannot write vector");

    println!("wrote {}", path.display());
    println!("  parameter set : {}", params.name);
    println!("  signature     : {} bytes", sig.len());
    println!("  hash calls    : {} ({} SHA-256 blocks)", counts.total_tweaks(), counts.sha256_blocks);
    println!("    F     {}", counts.f);
    println!("    H     {}", counts.h);
    println!("    T_l   {}", counts.t_l);
    println!("    H_msg {}", counts.h_msg);
    println!("  idxTree       : {}", stages.idx_tree);
    println!("  idxLeaf       : {}", stages.idx_leaf);
    println!("  forsPk        : 0x{}", hex::encode(&stages.fors_pk));
}
