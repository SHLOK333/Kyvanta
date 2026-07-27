//! Runs the ECDSA-versus-SLH-DSA comparison and writes `results/metrics.json`.
//!
//! Usage:
//!     cargo run -p ky-bench --release -- [--quick] [--out results/metrics.json]
//!
//! `--quick` restricts SLH-DSA signing to the `f` parameter sets. Signing with
//! an `s` set costs on the order of a billion hash operations and dominates the
//! run; verification -- the number that actually matters for a blockchain -- is
//! always measured for all twelve.

use std::time::Duration;

use k256::ecdsa::signature::hazmat::PrehashVerifier;
use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use ky_bench::{
    measure_allocations, measure_time, AllocStats, HashProfile, HostInfo, Report, SchemeMetrics,
    Timing, TrackingAllocator,
};
use ky_slhdsa::{Slhdsa, ALL};
use rand::rngs::StdRng;
use rand::SeedableRng;
use sha3::{Digest, Keccak256};

#[global_allocator]
static ALLOC: TrackingAllocator = TrackingAllocator;

/// Per-measurement time budget. Long enough to stabilise, short enough that
/// twelve parameter sets finish in a coffee break.
const BUDGET: Duration = Duration::from_millis(1200);
const MAX_ITERS: usize = 2000;

/// A representative Ethereum transaction signing hash: 32 bytes out of
/// Keccak-256. Both schemes sign exactly this, so the comparison is fair.
fn tx_hash() -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(b"kyvanta benchmark transaction");
    h.finalize().into()
}

// ---------------------------------------------------------------------------
// ECDSA baseline
// ---------------------------------------------------------------------------

/// Measures secp256k1 ECDSA as Ethereum actually uses it.
///
/// Ethereum does not verify signatures; it *recovers* the signer's public key
/// from the signature via `ecrecover`, because the sender address is not
/// carried in the transaction. Recovery is the more expensive operation and is
/// the honest baseline to compare against, so both are reported.
fn bench_ecdsa() -> Vec<SchemeMetrics> {
    let mut rng = StdRng::seed_from_u64(0xC0FFEE);
    let sk = SigningKey::random(&mut rng);
    let vk = VerifyingKey::from(&sk);
    let hash = tx_hash();

    let (sig, recid): (Signature, RecoveryId) = sk
        .sign_prehash_recoverable(&hash)
        .expect("signing a 32-byte prehash cannot fail");

    // Sanity: never benchmark an operation without first proving it works.
    vk.verify_prehash(&hash, &sig).expect("ECDSA self-check failed");
    assert_eq!(
        VerifyingKey::recover_from_prehash(&hash, &sig, recid).expect("recovery failed"),
        vk,
        "ECDSA recovery self-check failed"
    );

    let verify = measure_time(|| {
        let _ = vk.verify_prehash(&hash, &sig);
    }, BUDGET, MAX_ITERS);

    let recover = measure_time(|| {
        let _ = VerifyingKey::recover_from_prehash(&hash, &sig, recid);
    }, BUDGET, MAX_ITERS);

    let sign = measure_time(|| {
        let _: (Signature, RecoveryId) = sk.sign_prehash_recoverable(&hash).unwrap();
    }, BUDGET, MAX_ITERS);

    let (_, verify_alloc) = measure_allocations(|| vk.verify_prehash(&hash, &sig).is_ok());
    let (_, recover_alloc) =
        measure_allocations(|| VerifyingKey::recover_from_prehash(&hash, &sig, recid).is_ok());

    vec![
        SchemeMetrics {
            name: "ECDSA-secp256k1 (verify)".into(),
            kind: "classical".into(),
            category: None,
            // 64 bytes r||s, plus the 1-byte recovery id Ethereum carries as v.
            signature_bytes: 65,
            public_key_bytes: 33,
            secret_key_bytes: 32,
            verify,
            sign: Some(sign),
            verify_allocations: verify_alloc,
            verify_hashes: None,
        },
        SchemeMetrics {
            name: "ECDSA-secp256k1 (ecrecover)".into(),
            kind: "classical".into(),
            category: None,
            signature_bytes: 65,
            public_key_bytes: 33,
            secret_key_bytes: 32,
            verify: recover,
            sign: None,
            verify_allocations: recover_alloc,
            verify_hashes: None,
        },
    ]
}

// ---------------------------------------------------------------------------
// SLH-DSA
// ---------------------------------------------------------------------------

fn bench_slhdsa(quick: bool) -> Vec<SchemeMetrics> {
    let hash = tx_hash();
    let mut out = Vec::new();

    for p in ALL {
        eprint!("  {:<22} keygen...", p.name);
        let s = Slhdsa::new(p);
        let mut rng = StdRng::seed_from_u64(0xBEEF);
        let (sk, pk) = s.keygen(&mut rng);

        eprint!(" sign...");
        let sig = s.sign_internal(&hash, &sk, None);
        assert!(
            s.verify_internal(&hash, &sig, &pk).is_valid(),
            "{}: self-check failed before benchmarking",
            p.name
        );
        assert_eq!(sig.len(), p.sig_bytes());

        // Hash counts for exactly one verification, with the counter isolated.
        s.reset_counters();
        let _ = s.verify_internal(&hash, &sig, &pk);
        let profile = HashProfile::from(s.counts());

        eprint!(" verify...");
        let verify = measure_time(|| {
            let _ = s.verify_internal(&hash, &sig, &pk);
        }, BUDGET, MAX_ITERS);

        let (_, verify_alloc) =
            measure_allocations(|| s.verify_internal(&hash, &sig, &pk).is_valid());

        // Signing an `s` parameter set is on the order of a second; one sample
        // is enough to establish the order of magnitude, and the fast sets get
        // proper treatment.
        let is_fast = p.name.ends_with('f');
        let sign_timing = if quick && !is_fast {
            None
        } else {
            eprint!(" sign-bench...");
            let iters = if is_fast { 50 } else { 3 };
            Some(measure_time(|| {
                let _ = s.sign_internal(&hash, &sk, None);
            }, BUDGET, iters))
        };
        eprintln!(" done");

        out.push(SchemeMetrics {
            name: p.name.to_string(),
            kind: "post-quantum".into(),
            category: Some(p.category),
            signature_bytes: p.sig_bytes(),
            public_key_bytes: p.pk_bytes(),
            secret_key_bytes: p.sk_bytes(),
            verify,
            sign: sign_timing,
            verify_allocations: verify_alloc,
            verify_hashes: Some(profile),
        });
    }
    out
}

// ---------------------------------------------------------------------------
// Presentation
// ---------------------------------------------------------------------------

fn human_bytes(n: usize) -> String {
    if n >= 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{n} B")
    }
}

fn human_ns(ns: f64) -> String {
    if ns >= 1e9 {
        format!("{:.2} s", ns / 1e9)
    } else if ns >= 1e6 {
        format!("{:.2} ms", ns / 1e6)
    } else if ns >= 1e3 {
        format!("{:.1} us", ns / 1e3)
    } else {
        format!("{ns:.0} ns")
    }
}

fn print_table(report: &Report) {
    println!();
    println!(
        "{:<30} {:>10} {:>12} {:>12} {:>14} {:>12}",
        "scheme", "sig size", "verify", "verify/s", "hash calls", "vs ecrecover"
    );
    println!("{}", "-".repeat(96));

    let baseline = report
        .schemes
        .iter()
        .find(|s| s.name.contains("ecrecover"))
        .map(|s| s.verify.median_ns)
        .unwrap_or(f64::NAN);

    for s in &report.schemes {
        let ratio = if baseline.is_finite() && baseline > 0.0 {
            format!("{:.0}x", s.verify.median_ns / baseline)
        } else {
            "-".into()
        };
        let hashes = s
            .verify_hashes
            .map(|h| h.total_tweaks.to_string())
            .unwrap_or_else(|| "-".into());
        println!(
            "{:<30} {:>10} {:>12} {:>12.0} {:>14} {:>12}",
            s.name,
            human_bytes(s.signature_bytes),
            human_ns(s.verify.median_ns),
            s.verify.per_second(),
            hashes,
            ratio
        );
    }

    println!();
    println!("Signature size relative to ECDSA's 65 bytes:");
    for s in &report.schemes {
        if s.kind == "post-quantum" {
            println!(
                "  {:<24} {:>9} ({:.0}x larger)",
                s.name,
                human_bytes(s.signature_bytes),
                s.signature_bytes as f64 / 65.0
            );
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let quick = args.iter().any(|a| a == "--quick");
    let out_path = args
        .windows(2)
        .find(|w| w[0] == "--out")
        .map(|w| w[1].clone())
        .unwrap_or_else(|| "results/metrics.json".to_string());

    if cfg!(debug_assertions) {
        eprintln!("WARNING: debug build. Timings will be ~30x pessimistic.");
        eprintln!("         Re-run with: cargo run -p ky-bench --release\n");
    }

    eprintln!("ECDSA baseline...");
    let mut schemes = bench_ecdsa();

    eprintln!("SLH-DSA parameter sets{}...", if quick { " (quick)" } else { "" });
    schemes.extend(bench_slhdsa(quick));

    let report = Report {
        generated_utc: format!("{:?}", std::time::SystemTime::now()),
        host: HostInfo::detect(),
        notes: vec![
            "Signature sizes and hash-operation counts are exact and machine-independent."
                .into(),
            "Latencies are indicative only; compare ratios within a run, not across machines."
                .into(),
            "ECDSA recovery (ecrecover) is the honest baseline: Ethereum recovers the sender \
             address rather than verifying against a known key."
                .into(),
            "CAVEAT: the ECDSA baseline is the pure-Rust k256 crate. Production Ethereum \
             clients use libsecp256k1, which is substantially faster. The ECDSA column is \
             therefore pessimistic, and the SLH-DSA/ECDSA latency ratios reported here \
             understate the real gap. Signature sizes and hash counts are unaffected."
                .into(),
            "CAVEAT: SHA-2 parameter sets benefit from SHA-NI hardware acceleration on this \
             host while the SHAKE sets do not, which explains most of the gap between the two \
             families. The ordering could differ on hardware with Keccak acceleration or \
             without SHA extensions."
                .into(),
            "Verification never invokes PRF, so its hash profile contains no key derivation."
                .into(),
        ],
        schemes,
    };

    print_table(&report);

    let path = std::path::Path::new(&out_path);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).expect("cannot create output directory");
    }
    std::fs::write(path, serde_json::to_string_pretty(&report).unwrap())
        .expect("cannot write metrics");
    println!("\nwrote {}", path.display());
}

// Keep unused-import warnings honest about types used only in signatures.
#[allow(dead_code)]
fn _type_anchors(_: AllocStats, _: Timing) {}
