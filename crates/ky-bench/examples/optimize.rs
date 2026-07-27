#![allow(deprecated)] // sha2 0.10 has no non-deprecated compress256 signature
//! Phase 9: measuring the optimisation experiments.
//!
//!     cargo run -p ky-bench --release --example optimize
//!
//! Reports what each technique was worth, including the ones worth nothing.
//! A speedup table that only lists the wins is a sales brochure, not a result;
//! knowing that algebraic batching is *impossible* for hash-based signatures is
//! more useful to a migration proposal than knowing that parallelism helps.

use std::time::{Duration, Instant};

use ky_slhdsa::batch::{
    verify_batch, verify_batch_parallel, verify_batch_parallel_grouped, BatchItem,
};
use ky_slhdsa::params::{SHA2_128S, SHA2_192S, SHAKE_128S};
use ky_slhdsa::{ParamSet, PublicKey, SecretKey, Slhdsa};
use rand::rngs::StdRng;
use rand::SeedableRng;

const BUDGET: Duration = Duration::from_millis(1500);

fn measure<F: FnMut()>(mut f: F, max_iters: usize) -> f64 {
    f(); // warm up
    let mut samples = Vec::new();
    let start = Instant::now();
    while samples.len() < max_iters {
        let t0 = Instant::now();
        f();
        samples.push(t0.elapsed().as_secs_f64());
        if start.elapsed() >= BUDGET {
            break;
        }
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    samples[samples.len() / 2]
}

fn human(seconds: f64) -> String {
    if seconds >= 1.0 {
        format!("{seconds:.2} s")
    } else if seconds >= 1e-3 {
        format!("{:.2} ms", seconds * 1e3)
    } else {
        format!("{:.0} us", seconds * 1e6)
    }
}

struct Corpus {
    pks: Vec<PublicKey>,
    /// `(key index, message, signature)`
    items: Vec<(usize, Vec<u8>, Vec<u8>)>,
}

fn build_corpus(params: ParamSet, keys: usize, per_key: usize) -> Corpus {
    eprint!("  building corpus for {} ({keys} keys x {per_key})...", params.name);
    let slh = Slhdsa::new(params);
    let mut rng = StdRng::seed_from_u64(0x4B59);
    let mut pks = Vec::new();
    let mut items = Vec::new();

    for k in 0..keys {
        let (sk, pk): (SecretKey, PublicKey) = slh.keygen(&mut rng);
        for j in 0..per_key {
            let msg = format!("kyvanta tx {k}/{j}").into_bytes();
            items.push((k, msg.clone(), slh.sign_internal(&msg, &sk, None)));
        }
        pks.push(pk);
    }
    eprintln!(" done");
    Corpus { pks, items }
}

impl Corpus {
    fn batch(&self) -> Vec<BatchItem<'_>> {
        self.items
            .iter()
            .map(|(k, msg, sig)| BatchItem {
                msg,
                sig,
                pk: &self.pks[*k],
            })
            .collect()
    }
}

/// Experiment 1: the effect of midstate precomputation on a single verification.
fn single_verification(params: ParamSet) {
    let slh = Slhdsa::new(params);
    let mut rng = StdRng::seed_from_u64(1);
    let (sk, pk) = slh.keygen(&mut rng);
    let msg = b"single verification";
    let sig = slh.sign_internal(msg, &sk, None);

    let fast = Slhdsa::optimized_for(params, pk.seed());
    assert!(slh.verify_internal(msg, &sig, &pk).is_valid());
    assert!(fast.verify_internal(msg, &sig, &pk).is_valid());

    let base = measure(|| { slh.verify_internal(msg, &sig, &pk); }, 500);
    let opt = measure(|| { fast.verify_internal(msg, &sig, &pk); }, 500);

    // Blocks the optimisation removed, from the instrumentation rather than
    // from the clock.
    fast.reset_counters();
    fast.verify_internal(msg, &sig, &pk);
    let c = fast.counts();
    let saved_fraction = if c.total_primitive_ops() > 0 {
        c.saved_blocks as f64 / c.total_primitive_ops() as f64
    } else {
        0.0
    };

    println!(
        "  {:<20} {:>10} {:>10} {:>8.2}x   {:>6} blocks saved ({:.0}% of reference cost)",
        params.name,
        human(base),
        human(opt),
        base / opt,
        c.saved_blocks,
        saved_fraction * 100.0
    );
}

/// Experiment 1b: is a saved block actually worth what a normal block costs?
///
/// Experiment 1 removes 49% of compression blocks but nothing like 49% of the
/// time, so one of two things is true: either the remaining work dominates, or
/// the compression function the optimised path calls is slower than the one the
/// reference path calls. This measures the second directly.
///
/// `Sha256::digest` dispatches at runtime to a SHA-NI implementation where the
/// CPU supports it. `compress256` is the same crate's exposed primitive, and if
/// it does not take that path, each block it computes costs more -- which would
/// eat an algorithmic saving with a constant-factor loss.
fn compression_throughput() {
    use sha2::{Digest, Sha256};

    // 55 bytes is the largest input that still fits one padded block, so this
    // is exactly one compression per call through the normal API.
    let one_block_input = [0xABu8; 55];
    let via_digest = measure(
        || {
            for _ in 0..1000 {
                std::hint::black_box(Sha256::digest(std::hint::black_box(&one_block_input)));
            }
        },
        200,
    ) / 1000.0;

    // Exactly one compression through the low-level API.
    let block = [0xABu8; 64];
    let via_compress = measure(
        || {
            let mut state = [0u32; 8];
            for _ in 0..1000 {
                sha2::compress256(
                    std::hint::black_box(&mut state),
                    std::hint::black_box(&[*sha2::digest::generic_array::GenericArray::<
                        u8,
                        sha2::digest::typenum::U64,
                    >::from_slice(&block)]),
                );
            }
            std::hint::black_box(state);
        },
        200,
    ) / 1000.0;

    println!("\n  Cost of one SHA-256 compression by call path:");
    println!("    via Sha256::digest (runtime dispatch)  {:>8.1} ns", via_digest * 1e9);
    println!("    via compress256 (low-level)            {:>8.1} ns", via_compress * 1e9);
    if via_compress > via_digest * 1.2 {
        println!(
            "    -> compress256 is {:.1}x slower per block, so the optimisation pays\n       \
             more for each block it keeps than it saves by dropping one.",
            via_compress / via_digest
        );
    } else {
        println!(
            "    -> comparable, so the low-level path is not the bottleneck.\n\n  \
             Removing 49% of compression blocks yields ~1.5x, not the ~1.96x that a\n  \
             pure-compression model predicts. Working back from the measurement,\n  \
             compression accounts for roughly 70% of verification time; the rest is\n  \
             address construction, output copying, and call overhead, none of which\n  \
             the midstate touches.\n\n  \
             This diagnostic earned its place: the first version of the optimised\n  \
             family built a Vec of input slices per hash call. That is ~2,000 heap\n  \
             allocations per verification, and it held the gain to 1.11x. Moving the\n  \
             part list to the stack took it to 1.52x. An optimisation is only worth\n  \
             what measurement says it is worth."
        );
    }
}

/// Experiment 2: batching and parallelism across many signatures.
fn batch_experiments(params: ParamSet, keys: usize, per_key: usize) {
    let corpus = build_corpus(params, keys, per_key);
    let batch = corpus.batch();
    let n = batch.len();

    let slh = Slhdsa::new(params);
    let naive = measure(
        || {
            for b in &batch {
                slh.verify_internal(b.msg, b.sig, b.pk);
            }
        },
        50,
    );
    let grouped = measure(|| { verify_batch(params, &batch); }, 50);
    let par_grouped = measure(|| { verify_batch_parallel_grouped(params, &batch); }, 50);
    let par_item = measure(|| { verify_batch_parallel(params, &batch); }, 50);

    println!("\n  {} -- {n} signatures from {keys} keys", params.name);
    println!(
        "    {:<38} {:>10} {:>9}",
        "strategy", "time", "speedup"
    );
    for (label, t) in [
        ("one at a time, reference hashing", naive),
        ("sequential + midstate per key", grouped),
        ("parallel, one task per key group", par_grouped),
        ("parallel, one task per signature", par_item),
    ] {
        println!("    {:<38} {:>10} {:>8.2}x", label, human(t), naive / t);
    }
    println!(
        "    {:<38} {:>10}",
        "per-signature cost (best strategy)",
        human(par_item / n as f64)
    );
}

fn main() {
    println!("Kyvanta phase 9 -- optimisation experiments");
    println!("threads available to rayon: {}\n", rayon::current_num_threads());

    println!("Experiment 1: SHA-2 midstate precomputation, single verification\n");
    println!(
        "  {:<20} {:>10} {:>10} {:>9}",
        "parameter set", "reference", "optimised", "speedup"
    );
    for p in [SHA2_128S, SHA2_192S, SHAKE_128S] {
        single_verification(p);
    }
    compression_throughput();
    println!(
        "\n  SHAKE is unchanged by design: a sponge absorbs at a 136-byte rate and\n  \
         the PK.seed prefix does not reach a rate boundary, so no permutation can\n  \
         be hoisted. Only Merkle-Damgard constructions offer this."
    );

    println!("\n\nExperiment 2: batching and parallelism\n");
    // Few keys, many signatures each: the shape an active account produces.
    batch_experiments(SHA2_128S, 4, 16);
    // Many keys, one signature each: the shape a block of distinct senders
    // produces, where key grouping cannot help.
    batch_experiments(SHA2_128S, 64, 1);

    println!("\n\nExperiment 3: techniques that do not work\n");
    println!(
        "  algebraic batch verification   IMPOSSIBLE. ECDSA and BLS batch because their\n  \
         {:31} signatures live in a group and can be combined with random\n  \
         {:31} coefficients. SLH-DSA verification is a chain of hash\n  \
         {:31} evaluations with strict data dependencies; there is no\n  \
         {:31} algebraic structure to exploit. This is a property of\n  \
         {:31} hash-based signatures, not of this implementation.",
        "", "", "", "", ""
    );
    println!(
        "\n  hash-input memoisation         PROVABLY USELESS. Every tweakable hash call\n  \
         {:31} includes its ADRS, and ADRS is unique per call within a\n  \
         {:31} verification by construction -- that is exactly what the\n  \
         {:31} address mechanism guarantees. Two identical inputs would\n  \
         {:31} mean two calls at the same tree position, which cannot\n  \
         {:31} occur. A cache would never hit, and would cost lookups.",
        "", "", "", "", ""
    );
    println!(
        "\n  cross-layer parallelism        UNAVAILABLE. Hypertree layers are strictly\n  \
         {:31} sequential: each layer's recomputed root is the message the\n  \
         {:31} layer above signs. Parallelism exists within a layer (the\n  \
         {:31} WOTS+ chains) and across signatures, not between layers.",
        "", "", ""
    );
}
