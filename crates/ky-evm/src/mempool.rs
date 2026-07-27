//! Transaction pool.
//!
//! The mempool is where a signature scheme's denial-of-service posture is
//! actually decided. Every node accepts transactions from anyone, unauthenticated,
//! and must decide what to do with them before knowing whether they are
//! genuine. If deciding costs as much as verifying, the pool is the attack
//! surface.
//!
//! This implementation admits transactions in two stages and records how many
//! were discarded at each. That accounting is the point: it turns "post-quantum
//! signatures are expensive to verify" into a measurable claim about how much
//! verification a node can be *forced* to perform.
//!
//! ## Scope
//!
//! Transactions are validated against *committed* state, so a sender cannot
//! queue nonce `n + 1` before nonce `n` has been included -- it is rejected as
//! [`RejectReason::NonceTooHigh`]. Real implementations track pending nonces
//! per sender to allow exactly that.
//!
//! The omission is deliberate. Pending-nonce tracking changes which
//! transactions are admitted, not what admitting one costs, and every figure
//! this module exists to produce is a cost.

use std::collections::BTreeMap;

use crate::state::{RejectReason, State};
use crate::tx::Transaction;

/// What the pool did with the traffic it saw.
#[derive(Debug, Clone, Default)]
pub struct MempoolStats {
    pub admitted: usize,
    /// Discarded by a cheap check, before any signature verification.
    pub rejected_cheaply: usize,
    /// Discarded by signature verification -- the expensive path.
    pub rejected_after_verification: usize,
    /// Counts by reason, for reporting.
    pub by_reason: BTreeMap<String, usize>,
}

impl MempoolStats {
    pub fn total_seen(&self) -> usize {
        self.admitted + self.rejected_cheaply + self.rejected_after_verification
    }

    /// Fraction of rejected traffic that never reached the verifier.
    ///
    /// The closer to 1.0, the better the pool resists a flood of junk.
    pub fn cheap_rejection_ratio(&self) -> f64 {
        let rejected = self.rejected_cheaply + self.rejected_after_verification;
        if rejected == 0 {
            1.0
        } else {
            self.rejected_cheaply as f64 / rejected as f64
        }
    }

    fn record(&mut self, reason: &RejectReason) {
        let key = match reason {
            RejectReason::ChainIdMismatch { .. } => "chain id mismatch",
            RejectReason::UnknownParamSet(_) => "unknown parameter set",
            RejectReason::UnrecoverableSender => "unrecoverable sender",
            RejectReason::NonceTooLow { .. } => "nonce too low",
            RejectReason::NonceTooHigh { .. } => "nonce too high",
            RejectReason::InsufficientBalance { .. } => "insufficient balance",
            RejectReason::GasLimitBelowIntrinsic { .. } => "gas limit below intrinsic",
            RejectReason::InvalidSignature(_) => "invalid signature",
            RejectReason::BlockGasLimitExceeded { .. } => "block gas limit exceeded",
        };
        *self.by_reason.entry(key.to_string()).or_insert(0) += 1;
    }
}

/// A pending transaction and the fee it offers.
#[derive(Debug, Clone)]
struct Pending {
    tx: Transaction,
    /// Fee offered per gas, which is how transactions are ordered.
    fee_per_gas: u128,
}

/// A priority-ordered pool of validated transactions.
#[derive(Debug, Default)]
pub struct Mempool {
    pending: Vec<Pending>,
    stats: MempoolStats,
}

impl Mempool {
    pub fn new() -> Self {
        Mempool::default()
    }

    pub fn len(&self) -> usize {
        self.pending.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    pub fn stats(&self) -> &MempoolStats {
        &self.stats
    }

    /// Offers a transaction to the pool.
    ///
    /// Cheap checks run first and their failures are counted separately, so the
    /// statistics distinguish traffic a node shrugged off from traffic that
    /// cost it real work.
    pub fn submit(&mut self, state: &State, tx: Transaction) -> Result<(), RejectReason> {
        // Stage one: everything that does not require verification.
        let cheap = state
            .sender_of(&tx)
            .and_then(|sender| state.check_without_signature(&tx, sender));

        if let Err(reason) = cheap {
            self.stats.rejected_cheaply += 1;
            self.stats.record(&reason);
            return Err(reason);
        }

        // Stage two: the expensive one.
        if let Err(reason) = State::check_signature(&tx) {
            self.stats.rejected_after_verification += 1;
            self.stats.record(&reason);
            return Err(reason);
        }

        self.stats.admitted += 1;
        let fee_per_gas = tx.fields().max_fee_per_gas;
        self.pending.push(Pending { tx, fee_per_gas });
        Ok(())
    }

    /// Removes transactions for a block, highest fee first, until the gas limit
    /// would be exceeded.
    ///
    /// Keeps scanning past a transaction that does not fit, since a cheaper one
    /// further down may still slot into the remaining space. With post-quantum
    /// transactions costing well over 100,000 gas each this matters: the tail
    /// of a block is mostly wasted otherwise.
    pub fn take_for_block(&mut self, gas_limit: u64) -> Vec<Transaction> {
        self.pending
            .sort_by(|a, b| b.fee_per_gas.cmp(&a.fee_per_gas));

        let mut chosen = Vec::new();
        let mut gas_used = 0u64;
        let mut leftover = Vec::new();

        for p in std::mem::take(&mut self.pending) {
            let cost = p.tx.intrinsic_gas();
            if gas_used + cost <= gas_limit {
                gas_used += cost;
                chosen.push(p.tx);
            } else {
                leftover.push(p);
            }
        }

        self.pending = leftover;
        chosen
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::Address;
    use crate::tx::{PqTransaction, TxFields};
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
        state.credit(sender, 10u128.pow(20));
        (slh, sk, sender, state)
    }

    fn tx(slh: &Slhdsa, sk: &SecretKey, nonce: u64, fee: u128) -> Transaction {
        let mut fields = TxFields::pq_transfer(CHAIN, nonce, Address([0x77; 20]), 1_000, &SHAKE_128F);
        fields.max_fee_per_gas = fee;
        Transaction::PostQuantum(PqTransaction::sign(slh, fields, sk, None).unwrap())
    }

    #[test]
    fn a_valid_transaction_is_admitted() {
        let (slh, sk, _s, state) = setup(1);
        let mut pool = Mempool::new();
        assert!(pool.submit(&state, tx(&slh, &sk, 0, 20)).is_ok());
        assert_eq!(pool.len(), 1);
        assert_eq!(pool.stats().admitted, 1);
    }

    #[test]
    fn an_invalid_signature_is_rejected_and_counted_as_expensive() {
        let (slh, sk, _s, state) = setup(2);
        let mut pool = Mempool::new();

        let mut t = match tx(&slh, &sk, 0, 20) {
            Transaction::PostQuantum(p) => p,
            _ => unreachable!(),
        };
        t.signature[100] ^= 0xFF;

        assert!(pool.submit(&state, Transaction::PostQuantum(t)).is_err());
        assert_eq!(pool.len(), 0);
        assert_eq!(pool.stats().rejected_after_verification, 1);
        assert_eq!(pool.stats().rejected_cheaply, 0);
    }

    /// The property the module exists to demonstrate: junk with a bad nonce
    /// costs a node nothing, no matter how corrupt its signature is.
    #[test]
    fn junk_traffic_is_discarded_before_verification() {
        let (slh, sk, _s, state) = setup(3);
        let mut pool = Mempool::new();

        for nonce in 5..25 {
            let mut t = match tx(&slh, &sk, nonce, 20) {
                Transaction::PostQuantum(p) => p,
                _ => unreachable!(),
            };
            t.signature[0] ^= 0xFF;
            let _ = pool.submit(&state, Transaction::PostQuantum(t));
        }

        let s = pool.stats();
        assert_eq!(s.rejected_cheaply, 20);
        assert_eq!(s.rejected_after_verification, 0);
        assert_eq!(s.cheap_rejection_ratio(), 1.0);
    }

    #[test]
    fn transactions_are_ordered_by_fee() {
        let (slh, sk, _s, state) = setup(4);
        let mut pool = Mempool::new();

        // Same sender, so nonces must be sequential; submit out of fee order.
        pool.submit(&state, tx(&slh, &sk, 0, 10)).unwrap();

        let (slh2, sk2, sender2, _) = setup(5);
        let mut state2 = state.clone();
        state2.credit(sender2, 10u128.pow(20));
        pool.submit(&state2, tx(&slh2, &sk2, 0, 90)).unwrap();

        let block = pool.take_for_block(30_000_000);
        assert_eq!(block.len(), 2);
        assert_eq!(block[0].fields().max_fee_per_gas, 90, "highest fee first");
    }

    #[test]
    fn the_block_gas_limit_bounds_what_is_taken() {
        let (slh, sk, _s, state) = setup(6);
        let mut pool = Mempool::new();
        pool.submit(&state, tx(&slh, &sk, 0, 20)).unwrap();

        let cost = pool.pending[0].tx.intrinsic_gas();
        // A limit one gas short of the only transaction.
        let taken = pool.take_for_block(cost - 1);
        assert!(taken.is_empty());
        assert_eq!(pool.len(), 1, "it stays pending for a later block");

        let taken = pool.take_for_block(cost);
        assert_eq!(taken.len(), 1);
        assert!(pool.is_empty());
    }
}
