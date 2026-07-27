//! Block assembly and capacity analysis.
//!
//! Blocks here carry no state root, no receipts trie, and no consensus data.
//! What they do carry is the constraint that actually binds a post-quantum
//! migration: a fixed gas limit, and transactions that each consume far more of
//! it than an ECDSA transfer does.
//!
//! [`estimate_capacity`] turns that into the numbers the research question
//! needs -- transactions per block, bytes per block, and transactions per
//! second -- for any scheme, using the gas model from [`crate::tx`].

use crate::state::{Receipt, RejectReason, State};
use crate::tx::Transaction;

/// Ethereum mainnet's block gas limit at the time of writing.
pub const DEFAULT_BLOCK_GAS_LIMIT: u64 = 30_000_000;

/// Seconds per slot under proof of stake.
pub const SLOT_SECONDS: f64 = 12.0;

/// A sealed block.
#[derive(Debug, Clone)]
pub struct Block {
    pub number: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub transactions: Vec<Transaction>,
    pub receipts: Vec<Receipt>,
}

impl Block {
    /// Total serialised size -- what propagates across the network and is
    /// stored by every node permanently.
    pub fn encoded_size(&self) -> usize {
        self.transactions.iter().map(|t| t.encoded_size()).sum()
    }

    /// Fraction of the gas limit consumed.
    pub fn fullness(&self) -> f64 {
        self.gas_used as f64 / self.gas_limit as f64
    }
}

/// Assembles a block, applying each transaction to state as it is added.
#[derive(Debug)]
pub struct BlockBuilder {
    number: u64,
    gas_limit: u64,
    gas_used: u64,
    transactions: Vec<Transaction>,
    receipts: Vec<Receipt>,
}

impl BlockBuilder {
    pub fn new(number: u64, gas_limit: u64) -> Self {
        BlockBuilder {
            number,
            gas_limit,
            gas_used: 0,
            transactions: Vec::new(),
            receipts: Vec::new(),
        }
    }

    pub fn gas_used(&self) -> u64 {
        self.gas_used
    }

    pub fn gas_remaining(&self) -> u64 {
        self.gas_limit.saturating_sub(self.gas_used)
    }

    /// Adds a transaction, applying it to `state`.
    ///
    /// The gas check comes before validation so that a full block stops doing
    /// verification work it cannot use.
    pub fn try_add(
        &mut self,
        state: &mut State,
        tx: Transaction,
    ) -> Result<&Receipt, RejectReason> {
        let cost = tx.intrinsic_gas();
        if cost > self.gas_remaining() {
            return Err(RejectReason::BlockGasLimitExceeded {
                needed: cost,
                remaining: self.gas_remaining(),
            });
        }

        let receipt = state.apply(&tx)?;
        self.gas_used += receipt.gas_used;
        self.transactions.push(tx);
        self.receipts.push(receipt);
        Ok(self.receipts.last().expect("just pushed"))
    }

    pub fn seal(self) -> Block {
        Block {
            number: self.number,
            gas_limit: self.gas_limit,
            gas_used: self.gas_used,
            transactions: self.transactions,
            receipts: self.receipts,
        }
    }
}

/// What a block's worth of one transaction type looks like.
#[derive(Debug, Clone)]
pub struct CapacityEstimate {
    pub scheme: String,
    pub intrinsic_gas: u64,
    pub encoded_bytes: usize,
    pub txs_per_block: u64,
    pub block_bytes: u64,
    pub tps: f64,
    /// Sustained bandwidth implied by the block size, in bytes per second.
    pub bytes_per_second: f64,
}

/// Estimates block capacity if every transaction were like `tx`.
///
/// A homogeneous block is not realistic traffic, but it is the right way to
/// compare schemes: it isolates the per-transaction cost from any assumption
/// about the mix.
pub fn estimate_capacity(
    tx: &Transaction,
    block_gas_limit: u64,
    slot_seconds: f64,
) -> CapacityEstimate {
    let intrinsic_gas = tx.intrinsic_gas();
    let encoded_bytes = tx.encoded_size();
    let txs_per_block = block_gas_limit / intrinsic_gas.max(1);
    let block_bytes = txs_per_block * encoded_bytes as u64;

    CapacityEstimate {
        scheme: tx.scheme(),
        intrinsic_gas,
        encoded_bytes,
        txs_per_block,
        block_bytes,
        tps: txs_per_block as f64 / slot_seconds,
        bytes_per_second: block_bytes as f64 / slot_seconds,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::Address;
    use crate::tx::{EcdsaTransaction, PqTransaction, TxFields};
    use ky_slhdsa::params::SHAKE_128F;
    use ky_slhdsa::{SecretKey, Slhdsa};
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    const CHAIN: u64 = 1;

    fn setup(seed: u64) -> (Slhdsa, SecretKey, Address, State) {
        let slh = Slhdsa::new(SHAKE_128F);
        let mut rng = StdRng::seed_from_u64(seed);
        let (sk, _) = slh.keygen(&mut rng);
        let sender = Address::from_pq_public_key(
            crate::tx::id_for_param_set(SHAKE_128F.name).unwrap(),
            sk.public_key().as_bytes(),
        );
        let mut state = State::new(CHAIN);
        state.credit(sender, 10u128.pow(24));
        (slh, sk, sender, state)
    }

    fn pq_tx(slh: &Slhdsa, sk: &SecretKey, nonce: u64) -> Transaction {
        let fields = TxFields::pq_transfer(CHAIN, nonce, Address([0x77; 20]), 1_000, &SHAKE_128F);
        Transaction::PostQuantum(PqTransaction::sign(slh, fields, sk, None).unwrap())
    }

    fn ecdsa_tx() -> Transaction {
        use k256::ecdsa::SigningKey;
        let mut rng = StdRng::seed_from_u64(99);
        let sk = SigningKey::random(&mut rng);
        let fields = TxFields::transfer(CHAIN, 0, Address([0x77; 20]), 1_000);
        let hash = EcdsaTransaction::signing_hash(&fields);
        let (sig, recid) = sk.sign_prehash_recoverable(&hash).unwrap();
        Transaction::Ecdsa(EcdsaTransaction {
            fields,
            signature: sig.to_bytes().into(),
            recovery_id: recid.to_byte(),
        })
    }

    #[test]
    fn a_block_of_valid_transactions_applies_in_order() {
        let (slh, sk, sender, mut state) = setup(1);
        let mut b = BlockBuilder::new(1, DEFAULT_BLOCK_GAS_LIMIT);

        for nonce in 0..5 {
            b.try_add(&mut state, pq_tx(&slh, &sk, nonce)).unwrap();
        }
        let block = b.seal();

        assert_eq!(block.transactions.len(), 5);
        assert_eq!(state.nonce(sender), 5);
        assert_eq!(state.balance(Address([0x77; 20])), 5_000);
        assert_eq!(
            block.gas_used,
            block.receipts.iter().map(|r| r.gas_used).sum::<u64>()
        );
        assert!(block.encoded_size() > 5 * 7_000, "signatures dominate block size");
    }

    #[test]
    fn a_tampered_transaction_is_rejected_and_the_block_continues() {
        let (slh, sk, _s, mut state) = setup(2);
        let mut b = BlockBuilder::new(1, DEFAULT_BLOCK_GAS_LIMIT);

        b.try_add(&mut state, pq_tx(&slh, &sk, 0)).unwrap();

        let mut bad = match pq_tx(&slh, &sk, 1) {
            Transaction::PostQuantum(p) => p,
            _ => unreachable!(),
        };
        bad.fields.value = 999_999;
        let err = b
            .try_add(&mut state, Transaction::PostQuantum(bad))
            .unwrap_err();
        assert!(matches!(err, RejectReason::InvalidSignature(_)));

        // The good transaction after it still applies, with the nonce the
        // rejected one did not consume.
        b.try_add(&mut state, pq_tx(&slh, &sk, 1)).unwrap();

        let block = b.seal();
        assert_eq!(block.transactions.len(), 2);
    }

    #[test]
    fn the_gas_limit_stops_the_block() {
        let (slh, sk, _s, mut state) = setup(3);

        // Size the block from the actual costs of the two transactions that
        // will go in. Their intrinsic gas is not identical -- see
        // `intrinsic_gas_varies_between_identical_transfers` -- so assuming one
        // figure covers both would make this test's own arithmetic wrong.
        let first = pq_tx(&slh, &sk, 0);
        let second = pq_tx(&slh, &sk, 1);
        let room = first.intrinsic_gas() + second.intrinsic_gas();

        let mut b = BlockBuilder::new(1, room);
        b.try_add(&mut state, first).unwrap();
        b.try_add(&mut state, second).unwrap();
        assert_eq!(b.gas_remaining(), 0, "block is exactly full");

        let err = b.try_add(&mut state, pq_tx(&slh, &sk, 2)).unwrap_err();
        assert!(matches!(err, RejectReason::BlockGasLimitExceeded { .. }));
        assert_eq!(b.seal().transactions.len(), 2);
    }

    /// Two transfers identical in every field still cost different gas.
    ///
    /// EIP-2028 charges 4 gas for a zero byte and 16 for a non-zero one, and
    /// the signature differs between transactions, so the number of zero bytes
    /// differs. For a 17 KB signature the spread is small in relative terms but
    /// hundreds of gas in absolute terms -- enough that a block builder packing
    /// to an exact limit cannot assume a single per-transaction figure.
    #[test]
    fn intrinsic_gas_varies_between_identical_transfers() {
        let (slh, sk, _s, _state) = setup(7);
        let costs: Vec<u64> = (0..6)
            .map(|nonce| pq_tx(&slh, &sk, nonce).intrinsic_gas())
            .collect();

        let min = *costs.iter().min().unwrap();
        let max = *costs.iter().max().unwrap();
        assert!(
            max > min,
            "expected zero-byte counts to differ across signatures, all were {min}"
        );

        // A signature of random bytes has roughly 1 byte in 256 equal to zero,
        // so the saving against an all-non-zero worst case stays under 1%.
        let worst_case = crate::tx::max_intrinsic_gas(&SHAKE_128F);
        assert!(max <= worst_case, "worst-case budget must bound reality");
        assert!(
            ((worst_case - min) as f64 / worst_case as f64) < 0.01,
            "over-reservation should be under 1%"
        );
    }

    /// The capacity collapse, stated as an assertion rather than a claim.
    #[test]
    fn post_quantum_capacity_is_an_order_of_magnitude_below_ecdsa() {
        let (slh, sk, _s, _state) = setup(4);
        let pq = estimate_capacity(&pq_tx(&slh, &sk, 0), DEFAULT_BLOCK_GAS_LIMIT, SLOT_SECONDS);
        let ec = estimate_capacity(&ecdsa_tx(), DEFAULT_BLOCK_GAS_LIMIT, SLOT_SECONDS);

        assert_eq!(ec.txs_per_block, DEFAULT_BLOCK_GAS_LIMIT / 21_000);
        assert!(
            pq.txs_per_block * 10 < ec.txs_per_block,
            "expected a >10x capacity drop, got {} vs {}",
            pq.txs_per_block,
            ec.txs_per_block
        );
        assert!(
            pq.block_bytes > ec.block_bytes,
            "fewer transactions but more bytes: {} vs {}",
            pq.block_bytes,
            ec.block_bytes
        );
    }

    #[test]
    fn capacity_estimates_are_internally_consistent() {
        let (slh, sk, _s, _state) = setup(5);
        let e = estimate_capacity(&pq_tx(&slh, &sk, 0), DEFAULT_BLOCK_GAS_LIMIT, SLOT_SECONDS);

        assert!(e.txs_per_block * e.intrinsic_gas <= DEFAULT_BLOCK_GAS_LIMIT);
        assert_eq!(e.block_bytes, e.txs_per_block * e.encoded_bytes as u64);
        assert!((e.tps - e.txs_per_block as f64 / SLOT_SECONDS).abs() < 1e-9);
    }
}
