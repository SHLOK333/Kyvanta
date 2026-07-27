//! Block capacity under post-quantum authentication.
//!
//!     cargo run -p ky-evm --release --example capacity
//!
//! Two parts. First an analytic table across all twelve parameter sets, derived
//! from signature and key sizes rather than from signing, so it runs instantly
//! and the numbers are exact. Then a real end-to-end block -- keys generated,
//! transactions signed, signatures verified, state mutated -- to demonstrate
//! that the model the table describes actually runs.

use ky_evm::block::{DEFAULT_BLOCK_GAS_LIMIT, SLOT_SECONDS};
use ky_evm::tx::{max_intrinsic_gas, PqTransaction, TxFields, GAS_TX_BASE};
use ky_evm::{Address, BlockBuilder, Mempool, State, Transaction};
use ky_slhdsa::params::{SHAKE_128F, ALL};
use ky_slhdsa::{ParamSet, Slhdsa};
use rand::rngs::StdRng;
use rand::SeedableRng;

const CHAIN: u64 = 1;

/// Encoded transaction size for a parameter set, without signing anything.
///
/// Builds a transaction with correctly sized placeholder key and signature.
/// Only the lengths affect the encoding, so the result is exact.
fn encoded_size_for(params: &ParamSet) -> usize {
    let tx = PqTransaction {
        fields: TxFields::pq_transfer(CHAIN, 0, Address([0x11; 20]), 1, params),
        param_set_id: ky_evm::tx::id_for_param_set(params.name).unwrap(),
        public_key: vec![0xAB; params.pk_bytes()],
        signature: vec![0xCD; params.sig_bytes()],
    };
    tx.encode().len()
}

fn human(n: u64) -> String {
    if n >= 1_048_576 {
        format!("{:.1} MB", n as f64 / 1_048_576.0)
    } else if n >= 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{n} B")
    }
}

fn analytic_table() {
    // ECDSA baseline: 21,000 gas, and authentication data is not charged today.
    let ecdsa_gas = GAS_TX_BASE;
    let ecdsa_txs = DEFAULT_BLOCK_GAS_LIMIT / ecdsa_gas;

    println!("Block capacity at a {} gas limit, {SLOT_SECONDS:.0}s slots\n", DEFAULT_BLOCK_GAS_LIMIT);
    println!(
        "{:<22} {:>10} {:>9} {:>8} {:>8} {:>10} {:>11}",
        "scheme", "gas/tx", "size/tx", "tx/block", "tps", "block", "vs ECDSA"
    );
    println!("{}", "-".repeat(84));

    println!(
        "{:<22} {:>10} {:>9} {:>8} {:>8.1} {:>10} {:>11}",
        "ECDSA-secp256k1",
        ecdsa_gas,
        "109 B",
        ecdsa_txs,
        ecdsa_txs as f64 / SLOT_SECONDS,
        human(ecdsa_txs * 109),
        "1.0x"
    );

    for p in ALL {
        let gas = max_intrinsic_gas(&p);
        let size = encoded_size_for(&p);
        let txs = DEFAULT_BLOCK_GAS_LIMIT / gas;
        println!(
            "{:<22} {:>10} {:>9} {:>8} {:>8.1} {:>10} {:>10.3}x",
            p.name,
            gas,
            human(size as u64),
            txs,
            txs as f64 / SLOT_SECONDS,
            human(txs * size as u64),
            txs as f64 / ecdsa_txs as f64
        );
    }

    println!("\nSustained bandwidth implied by consecutive full blocks:");
    let best = ALL
        .iter()
        .min_by_key(|p| max_intrinsic_gas(p))
        .expect("parameter sets are non-empty");
    let best_txs = DEFAULT_BLOCK_GAS_LIMIT / max_intrinsic_gas(best);
    let best_bytes = best_txs * encoded_size_for(best) as u64;

    println!(
        "  {:<22} {:>10}/s",
        "ECDSA-secp256k1",
        human((ecdsa_txs * 109 / SLOT_SECONDS as u64) as u64)
    );
    println!(
        "  {:<22} {:>10}/s   (cheapest post-quantum set)",
        best.name,
        human(best_bytes / SLOT_SECONDS as u64)
    );
}

fn live_block_demo() {
    println!("\n\nEnd-to-end block, {} (signed and verified for real)\n", SHAKE_128F.name);

    let slh = Slhdsa::new(SHAKE_128F);
    let mut rng = StdRng::seed_from_u64(0x4B59); // "KY"
    let mut state = State::new(CHAIN);
    let mut pool = Mempool::new();

    // Six funded senders. One transaction each: the pool validates against
    // committed state, so it does not queue a second nonce from the same
    // sender -- see the `mempool` module's scope note.
    let mut senders = Vec::new();
    for _ in 0..6 {
        let (sk, _) = slh.keygen(&mut rng);
        let addr = Address::from_pq_public_key(
            ky_evm::tx::id_for_param_set(SHAKE_128F.name).unwrap(),
            sk.public_key().as_bytes(),
        );
        state.credit(addr, 10u128.pow(20));
        senders.push((sk, addr));
    }

    let recipient = Address([0x99; 20]);

    // Each sender submits one valid transfer.
    for (sk, _) in &senders {
        let fields = TxFields::pq_transfer(CHAIN, 0, recipient, 1_000, &SHAKE_128F);
        let tx = PqTransaction::sign(&slh, fields, sk, None).unwrap();
        pool.submit(&state, Transaction::PostQuantum(tx)).unwrap();
    }

    // Plus junk: a tampered transaction, and one with a stale nonce.
    let (sk0, _) = &senders[0];
    let fields = TxFields::pq_transfer(CHAIN, 0, recipient, 1_000, &SHAKE_128F);
    let mut tampered = PqTransaction::sign(&slh, fields, sk0, None).unwrap();
    tampered.fields.value = 999_999_999;
    let _ = pool.submit(&state, Transaction::PostQuantum(tampered));

    let fields = TxFields::pq_transfer(CHAIN, 77, recipient, 1_000, &SHAKE_128F);
    let mut stale = PqTransaction::sign(&slh, fields, sk0, None).unwrap();
    stale.signature[0] ^= 0xFF;
    let _ = pool.submit(&state, Transaction::PostQuantum(stale));

    let s = pool.stats();
    println!("  mempool: {} admitted, {} rejected cheaply, {} rejected after verification",
        s.admitted, s.rejected_cheaply, s.rejected_after_verification);
    for (reason, count) in &s.by_reason {
        println!("    {reason}: {count}");
    }
    println!(
        "  cheap rejection ratio: {:.0}% of junk never reached the verifier",
        s.cheap_rejection_ratio() * 100.0
    );

    let mut builder = BlockBuilder::new(1, DEFAULT_BLOCK_GAS_LIMIT);
    let before = state.total_balance();
    for tx in pool.take_for_block(DEFAULT_BLOCK_GAS_LIMIT) {
        builder.try_add(&mut state, tx).expect("pool only holds valid transactions");
    }
    let block = builder.seal();

    println!("\n  block #{}: {} transactions", block.number, block.transactions.len());
    println!("    gas used   : {} / {} ({:.2}% full)",
        block.gas_used, block.gas_limit, block.fullness() * 100.0);
    println!("    encoded    : {}", human(block.encoded_size() as u64));
    println!("    recipient  : {} wei received", state.balance(recipient));
    println!("    fees burned: {} wei", before - state.total_balance());
    println!("\n  every signature above was verified against the FIPS 205 implementation.");
}

fn main() {
    analytic_table();
    live_block_demo();
}
