//! Phase 10: what post-quantum verification would cost on Ethereum.
//!
//!     cargo run -p ky-bench --release --example gas_model
//!
//! Three paths are priced:
//!
//! 1. **In-EVM**, implementing the verifier in Solidity. Not modelled --
//!    *measured*, by `contracts/test/SlhDsaVerifier.t.sol`, which runs the real
//!    algorithm against a NIST-validated vector and reads `gasleft()`.
//! 2. **Native precompile**, a hypothetical `SPHINCS_VERIFY` at a reserved
//!    address. Modelled, by pricing the work it would do consistently with the
//!    SHA-256 precompile that already exists.
//! 3. **ECDSA `ecrecover`**, what Ethereum does today.
//!
//! The modelled figure is the one to be sceptical of, so its derivation is
//! spelled out rather than asserted.

use ky_slhdsa::{ParamSet, Slhdsa, ALL};
use rand::rngs::StdRng;
use rand::SeedableRng;

// --- Measured, not assumed -------------------------------------------------

/// Execution gas for one in-EVM SLH-DSA-SHA2-128s verification, from
/// `forge test --match-test test_GasVerification`.
const MEASURED_EVM_EXECUTION_GAS: u64 = 2_156_760;

/// Hash calls in that same verification, from the Rust instrumentation.
const MEASURED_HASH_CALLS: u64 = 2_204;

// --- Ethereum's current prices ---------------------------------------------

const GAS_TX_BASE: u64 = 21_000;
const GAS_CALLDATA_NONZERO: u64 = 16;
const GAS_ECRECOVER: u64 = 3_000;
const BLOCK_GAS_LIMIT: u64 = 30_000_000;

/// The SHA-256 precompile (address 0x02) charges 60 gas plus 12 per 32-byte
/// word. That marginal rate is the anchor for the precompile model: it is
/// Ethereum's own published opinion on what a SHA-256 compression is worth.
const GAS_SHA256_PRECOMPILE_BASE: u64 = 60;
const GAS_SHA256_PER_WORD: u64 = 12;

/// A 64-byte compression block is two words.
const GAS_PER_COMPRESSION_BLOCK: u64 = 2 * GAS_SHA256_PER_WORD;

/// Fixed overhead assumed for a native `SPHINCS_VERIFY` precompile: input
/// handling, parameter dispatch, and the final comparison. Set to the SHA-256
/// precompile's own base cost, since the work is comparable.
const GAS_PRECOMPILE_BASE: u64 = GAS_SHA256_PRECOMPILE_BASE;

struct Profile {
    params: ParamSet,
    sha256_blocks: u64,
    sig_bytes: u64,
    pk_bytes: u64,
}

/// Measures the exact hash profile of one verification for each parameter set.
fn profile(params: ParamSet) -> Profile {
    let slh = Slhdsa::new(params);
    let mut rng = StdRng::seed_from_u64(0x4B59);
    let (sk, pk) = slh.keygen(&mut rng);
    let msg = [0xABu8; 32];
    let sig = slh.sign_internal(&msg, &sk, None);

    slh.reset_counters();
    assert!(slh.verify_internal(&msg, &sig, &pk).is_valid());
    let c = slh.counts();

    Profile {
        params,
        // The SHAKE sets have no SHA-256 blocks; their Keccak permutations are
        // counted separately and are not directly comparable, so the model
        // below only prices the SHA-2 sets.
        sha256_blocks: c.sha256_blocks + c.sha512_blocks,
        sig_bytes: params.sig_bytes() as u64,
        pk_bytes: params.pk_bytes() as u64,
    }
}

impl Profile {
    /// Calldata cost of carrying the signature and the public key.
    ///
    /// Priced at the non-zero rate throughout, which is the worst case a wallet
    /// must budget for. About one byte in 256 of a signature is zero and costs
    /// 4 instead of 16, so the real figure runs a fraction of a percent lower.
    fn calldata_gas(&self) -> u64 {
        (self.sig_bytes + self.pk_bytes) * GAS_CALLDATA_NONZERO
    }

    /// Modelled execution cost of a native precompile.
    fn precompile_execution_gas(&self) -> u64 {
        GAS_PRECOMPILE_BASE + self.sha256_blocks * GAS_PER_COMPRESSION_BLOCK
    }

    fn precompile_total(&self) -> u64 {
        GAS_TX_BASE + self.calldata_gas() + self.precompile_execution_gas()
    }
}

fn human(gas: u64) -> String {
    if gas >= 1_000_000 {
        format!("{:.2}M", gas as f64 / 1e6)
    } else if gas >= 1_000 {
        format!("{:.0}k", gas as f64 / 1e3)
    } else {
        gas.to_string()
    }
}

fn main() {
    println!("Kyvanta phase 10 -- gas model\n");

    // -------------------------------------------------------------------
    println!("Baseline: what Ethereum does today");
    println!("  ecrecover                     {:>10} gas", GAS_ECRECOVER);
    println!("  ECDSA transfer, all in         {:>10} gas", GAS_TX_BASE);
    println!("  transfers per 30M block        {:>10}", BLOCK_GAS_LIMIT / GAS_TX_BASE);

    // -------------------------------------------------------------------
    println!("\n\nMEASURED: SLH-DSA-SHA2-128s verified inside the EVM");
    println!("  (contracts/test/SlhDsaVerifier.t.sol, real algorithm, real gasleft())\n");
    let p128s = profile(ky_slhdsa::params::SHA2_128S);
    println!("  execution                      {:>10} gas", MEASURED_EVM_EXECUTION_GAS);
    println!("  calldata ({} B sig + {} B pk) {:>10} gas", p128s.sig_bytes, p128s.pk_bytes, p128s.calldata_gas());
    println!("  base transaction               {:>10} gas", GAS_TX_BASE);
    println!("  {}", "-".repeat(46));
    let measured_total = GAS_TX_BASE + p128s.calldata_gas() + MEASURED_EVM_EXECUTION_GAS;
    println!("  total                          {:>10} gas", measured_total);
    println!("  multiple of an ECDSA transfer  {:>10}x", measured_total / GAS_TX_BASE);
    println!("  verifications per 30M block    {:>10}", BLOCK_GAS_LIMIT / measured_total);
    println!(
        "\n  gas per hash call              {:>10}",
        MEASURED_EVM_EXECUTION_GAS / MEASURED_HASH_CALLS
    );
    println!(
        "  ...against a nominal           {:>10} for the SHA-256 precompile at this size",
        GAS_SHA256_PRECOMPILE_BASE + 4 * GAS_SHA256_PER_WORD
    );
    println!("  The gap is EVM overhead: memory writes, staticcall framing, loop control.");
    println!("  Roughly 89% of in-EVM verification cost is not the hashing.");

    // -------------------------------------------------------------------
    println!("\n\nMODELLED: a native SPHINCS_VERIFY precompile\n");
    println!("  Priced from Ethereum's own valuation of a SHA-256 compression:");
    println!("  the 0x02 precompile charges {GAS_SHA256_PER_WORD} gas per 32-byte word,");
    println!("  so {GAS_PER_COMPRESSION_BLOCK} gas per 64-byte block, plus a {GAS_PRECOMPILE_BASE} gas base.\n");

    println!(
        "  {:<22} {:>8} {:>10} {:>10} {:>10} {:>8}",
        "parameter set", "blocks", "execution", "calldata", "total", "tx/block"
    );
    println!("  {}", "-".repeat(74));

    for params in ALL {
        // The SHAKE sets would need a software Keccak on chain; there is no
        // precompile to price against, so they are excluded rather than guessed.
        if params.family != ky_slhdsa::Family::Sha2 {
            continue;
        }
        let p = profile(params);
        println!(
            "  {:<22} {:>8} {:>10} {:>10} {:>10} {:>8}",
            p.params.name,
            p.sha256_blocks,
            human(p.precompile_execution_gas()),
            human(p.calldata_gas()),
            human(p.precompile_total()),
            BLOCK_GAS_LIMIT / p.precompile_total()
        );
    }

    // -------------------------------------------------------------------
    println!("\n\nThe three paths compared, at SLH-DSA-SHA2-128s\n");
    let evm = measured_total;
    let pre = p128s.precompile_total();
    println!(
        "  {:<28} {:>10} {:>12} {:>10}",
        "path", "gas", "vs ECDSA", "tx/block"
    );
    println!("  {}", "-".repeat(64));
    println!(
        "  {:<28} {:>10} {:>11}x {:>10}",
        "ECDSA (ecrecover, today)",
        GAS_TX_BASE,
        1,
        BLOCK_GAS_LIMIT / GAS_TX_BASE
    );
    println!(
        "  {:<28} {:>10} {:>11}x {:>10}",
        "post-quantum, in EVM",
        evm,
        evm / GAS_TX_BASE,
        BLOCK_GAS_LIMIT / evm
    );
    println!(
        "  {:<28} {:>10} {:>11}x {:>10}",
        "post-quantum, precompile",
        pre,
        pre / GAS_TX_BASE,
        BLOCK_GAS_LIMIT / pre
    );

    println!("\n  A precompile is {:.1}x cheaper than the in-EVM implementation.", evm as f64 / pre as f64);
    println!(
        "  Of the {} gas that remains, {} ({:.0}%) is calldata for the signature.",
        human(pre),
        human(p128s.calldata_gas()),
        100.0 * p128s.calldata_gas() as f64 / pre as f64
    );

    // -------------------------------------------------------------------
    println!("\n\nWhere the floor is\n");
    println!("  Even with a free verification -- execution priced at zero -- a");
    println!("  post-quantum transfer still costs base + calldata:");
    let floor = GAS_TX_BASE + p128s.calldata_gas();
    println!("    {:>10} gas, {}x an ECDSA transfer, {} per block",
        floor, floor / GAS_TX_BASE, BLOCK_GAS_LIMIT / floor);
    println!("\n  That is the hard limit. No amount of verification cleverness gets");
    println!("  past it, because the signature still has to be transmitted and");
    println!("  stored. Reducing it needs a smaller signature or a different place");
    println!("  to put it, not a faster verifier.");
}
