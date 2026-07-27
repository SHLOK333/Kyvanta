//! Account state and the state transition.
//!
//! A deliberately small world model: balances and nonces, value transfers, and
//! no contract execution. Kyvanta is studying the cost of *authentication*, and
//! an EVM interpreter would add a great deal of code without changing any of
//! the numbers being measured.
//!
//! ## Validation order is a security property
//!
//! Checks run cheapest-first, and the signature check runs last. That ordering
//! is what stops an attacker from making a node do 2,000 hash operations for
//! every junk packet they send: a transaction with a stale nonce or an empty
//! account is discarded long before anything is verified.
//!
//! Post-quantum transactions turn out to be *better* placed here than ECDSA
//! ones, which is not the result one expects. Because the public key is carried
//! in the transaction, the sender is one Keccak hash away, so nonce and balance
//! can be checked before the expensive work. With ECDSA the sender is only
//! knowable by performing the elliptic-curve recovery -- which is the expensive
//! work. The scheme with the enormous signatures has the cheaper reject path.

use std::collections::BTreeMap;

use crate::address::Address;
use crate::tx::Transaction;

/// Why a transaction was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RejectReason {
    ChainIdMismatch { expected: u64, got: u64 },
    UnknownParamSet(u8),
    /// ECDSA recovery failed, so there is no sender to charge.
    UnrecoverableSender,
    /// Already used; a replay or a duplicate.
    NonceTooLow { expected: u64, got: u64 },
    /// Valid later, but not yet -- a gap in the sender's sequence.
    NonceTooHigh { expected: u64, got: u64 },
    InsufficientBalance { required: u128, available: u128 },
    GasLimitBelowIntrinsic { intrinsic: u64, limit: u64 },
    InvalidSignature(ky_slhdsa::InvalidReason),
    /// The block has no room left.
    BlockGasLimitExceeded { needed: u64, remaining: u64 },
}

impl std::fmt::Display for RejectReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RejectReason::ChainIdMismatch { expected, got } => {
                write!(f, "chain id {got} != {expected}")
            }
            RejectReason::UnknownParamSet(id) => write!(f, "unknown parameter set {id:#04x}"),
            RejectReason::UnrecoverableSender => write!(f, "sender could not be recovered"),
            RejectReason::NonceTooLow { expected, got } => {
                write!(f, "nonce {got} already used (expected {expected})")
            }
            RejectReason::NonceTooHigh { expected, got } => {
                write!(f, "nonce {got} leaves a gap (expected {expected})")
            }
            RejectReason::InsufficientBalance { required, available } => {
                write!(f, "needs {required} wei, has {available}")
            }
            RejectReason::GasLimitBelowIntrinsic { intrinsic, limit } => {
                write!(f, "gas limit {limit} below intrinsic cost {intrinsic}")
            }
            RejectReason::InvalidSignature(r) => write!(f, "invalid signature: {r}"),
            RejectReason::BlockGasLimitExceeded { needed, remaining } => {
                write!(f, "needs {needed} gas, block has {remaining} left")
            }
        }
    }
}

impl std::error::Error for RejectReason {}

/// An account.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Account {
    pub balance: u128,
    pub nonce: u64,
}

/// The outcome of applying a transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    pub sender: Address,
    pub recipient: Address,
    pub value: u128,
    pub gas_used: u64,
    pub fee_paid: u128,
    pub scheme: String,
}

/// World state.
#[derive(Debug, Clone)]
pub struct State {
    accounts: BTreeMap<Address, Account>,
    chain_id: u64,
}

impl State {
    pub fn new(chain_id: u64) -> Self {
        State {
            accounts: BTreeMap::new(),
            chain_id,
        }
    }

    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// Accounts that have never been touched read as zero, as on Ethereum.
    pub fn account(&self, address: Address) -> Account {
        self.accounts.get(&address).copied().unwrap_or_default()
    }

    pub fn balance(&self, address: Address) -> u128 {
        self.account(address).balance
    }

    pub fn nonce(&self, address: Address) -> u64 {
        self.account(address).nonce
    }

    /// Funds an account, for test setup and genesis allocation.
    pub fn credit(&mut self, address: Address, amount: u128) {
        let entry = self.accounts.entry(address).or_default();
        entry.balance = entry.balance.saturating_add(amount);
    }

    pub fn accounts(&self) -> impl Iterator<Item = (&Address, &Account)> {
        self.accounts.iter()
    }

    /// Total wei held across all accounts.
    ///
    /// Used by tests to assert conservation: transfers move value, they do not
    /// create it. Fees leave the system here since there is no coinbase, so the
    /// supply falls by exactly the fees paid.
    pub fn total_balance(&self) -> u128 {
        self.accounts.values().map(|a| a.balance).sum()
    }

    /// Determines the sender without verifying the signature.
    ///
    /// Cheap for post-quantum transactions, expensive for ECDSA. See the module
    /// documentation.
    pub fn sender_of(&self, tx: &Transaction) -> Result<Address, RejectReason> {
        match tx {
            Transaction::PostQuantum(t) => {
                if t.param_set().is_none() {
                    return Err(RejectReason::UnknownParamSet(t.param_set_id));
                }
                Ok(t.sender())
            }
            Transaction::Ecdsa(t) => t.sender().ok_or(RejectReason::UnrecoverableSender),
        }
    }

    /// Runs every check except the signature.
    ///
    /// Split out so the mempool can reject cheaply and only pay for
    /// verification on transactions that would otherwise be admissible.
    pub fn check_without_signature(
        &self,
        tx: &Transaction,
        sender: Address,
    ) -> Result<u64, RejectReason> {
        let f = tx.fields();

        if f.chain_id != self.chain_id {
            return Err(RejectReason::ChainIdMismatch {
                expected: self.chain_id,
                got: f.chain_id,
            });
        }

        let intrinsic = tx.intrinsic_gas();
        if f.gas_limit < intrinsic {
            return Err(RejectReason::GasLimitBelowIntrinsic {
                intrinsic,
                limit: f.gas_limit,
            });
        }

        let account = self.account(sender);
        match f.nonce.cmp(&account.nonce) {
            std::cmp::Ordering::Less => {
                return Err(RejectReason::NonceTooLow {
                    expected: account.nonce,
                    got: f.nonce,
                })
            }
            std::cmp::Ordering::Greater => {
                return Err(RejectReason::NonceTooHigh {
                    expected: account.nonce,
                    got: f.nonce,
                })
            }
            std::cmp::Ordering::Equal => {}
        }

        // Ethereum reserves the full gas limit up front and refunds the
        // remainder, so a sender must be able to afford the worst case even if
        // the transaction ends up cheaper.
        let max_fee = f.gas_limit as u128 * f.max_fee_per_gas;
        let required = f.value.saturating_add(max_fee);
        if account.balance < required {
            return Err(RejectReason::InsufficientBalance {
                required,
                available: account.balance,
            });
        }

        Ok(intrinsic)
    }

    /// Verifies the signature. The expensive step, kept separate so callers
    /// control when it happens.
    pub fn check_signature(tx: &Transaction) -> Result<(), RejectReason> {
        match tx {
            Transaction::PostQuantum(t) => match t.verify_signature() {
                ky_slhdsa::Verdict::Valid => Ok(()),
                ky_slhdsa::Verdict::Invalid(r) => Err(RejectReason::InvalidSignature(r)),
            },
            // For ECDSA, successful recovery to the claimed sender *is* the
            // verification; there is nothing further to check.
            Transaction::Ecdsa(_) => Ok(()),
        }
    }

    /// Fully validates a transaction against current state.
    pub fn validate(&self, tx: &Transaction) -> Result<Address, RejectReason> {
        let sender = self.sender_of(tx)?;
        self.check_without_signature(tx, sender)?;
        Self::check_signature(tx)?;
        Ok(sender)
    }

    /// Validates and applies a transaction, mutating state.
    ///
    /// All-or-nothing: on rejection the state is untouched.
    pub fn apply(&mut self, tx: &Transaction) -> Result<Receipt, RejectReason> {
        let sender = self.validate(tx)?;
        let f = tx.fields();
        let gas_used = tx.intrinsic_gas();
        let fee = gas_used as u128 * f.max_fee_per_gas;

        // Debit value and the fee actually consumed; the unused gas reservation
        // is simply never taken.
        {
            let account = self.accounts.entry(sender).or_default();
            account.balance -= f.value + fee;
            account.nonce += 1;
        }
        self.credit(f.to, f.value);

        Ok(Receipt {
            sender,
            recipient: f.to,
            value: f.value,
            gas_used,
            fee_paid: fee,
            scheme: tx.scheme(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tx::{PqTransaction, TxFields};
    use ky_slhdsa::params::SHAKE_128F;
    use ky_slhdsa::{SecretKey, Slhdsa};
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    const CHAIN: u64 = 1;

    fn setup() -> (Slhdsa, SecretKey, Address, State) {
        let slh = Slhdsa::new(SHAKE_128F);
        let mut rng = StdRng::seed_from_u64(42);
        let (sk, _) = slh.keygen(&mut rng);
        let sender = Address::from_pq_public_key(
            crate::tx::id_for_param_set(SHAKE_128F.name).unwrap(),
            sk.public_key().as_bytes(),
        );
        let mut state = State::new(CHAIN);
        state.credit(sender, 10u128.pow(20)); // 100 ether
        (slh, sk, sender, state)
    }

    fn tx(slh: &Slhdsa, sk: &SecretKey, nonce: u64, to: Address, value: u128) -> Transaction {
        let fields = TxFields::pq_transfer(CHAIN, nonce, to, value, &SHAKE_128F);
        Transaction::PostQuantum(PqTransaction::sign(slh, fields, sk, None).unwrap())
    }

    #[test]
    fn a_valid_transfer_moves_value_and_advances_the_nonce() {
        let (slh, sk, sender, mut state) = setup();
        let to = Address([0x77; 20]);
        let before = state.balance(sender);

        let receipt = state.apply(&tx(&slh, &sk, 0, to, 5_000)).unwrap();

        assert_eq!(receipt.sender, sender);
        assert_eq!(state.balance(to), 5_000);
        assert_eq!(state.nonce(sender), 1);
        assert_eq!(
            state.balance(sender),
            before - 5_000 - receipt.fee_paid,
            "sender pays value plus fee"
        );
    }

    #[test]
    fn value_is_conserved_apart_from_fees() {
        let (slh, sk, _sender, mut state) = setup();
        let before = state.total_balance();
        let r = state.apply(&tx(&slh, &sk, 0, Address([0x77; 20]), 5_000)).unwrap();
        assert_eq!(state.total_balance(), before - r.fee_paid);
    }

    #[test]
    fn replaying_a_transaction_is_rejected() {
        let (slh, sk, _sender, mut state) = setup();
        let t = tx(&slh, &sk, 0, Address([0x77; 20]), 1_000);
        assert!(state.apply(&t).is_ok());
        assert_eq!(
            state.apply(&t),
            Err(RejectReason::NonceTooLow { expected: 1, got: 0 })
        );
    }

    #[test]
    fn a_nonce_gap_is_rejected() {
        let (slh, sk, _sender, mut state) = setup();
        assert_eq!(
            state.apply(&tx(&slh, &sk, 5, Address([0x77; 20]), 1)),
            Err(RejectReason::NonceTooHigh { expected: 0, got: 5 })
        );
    }

    #[test]
    fn spending_more_than_the_balance_is_rejected() {
        let (slh, sk, _sender, mut state) = setup();
        let huge = 10u128.pow(30);
        assert!(matches!(
            state.apply(&tx(&slh, &sk, 0, Address([0x77; 20]), huge)),
            Err(RejectReason::InsufficientBalance { .. })
        ));
    }

    #[test]
    fn a_transaction_for_another_chain_is_rejected() {
        let (slh, sk, _sender, mut state) = setup();
        let fields = TxFields::pq_transfer(999, 0, Address([0x77; 20]), 1, &SHAKE_128F);
        let t = Transaction::PostQuantum(PqTransaction::sign(&slh, fields, &sk, None).unwrap());
        assert_eq!(
            state.apply(&t),
            Err(RejectReason::ChainIdMismatch { expected: CHAIN, got: 999 })
        );
    }

    #[test]
    fn a_tampered_transaction_is_rejected_and_leaves_state_untouched() {
        let (slh, sk, sender, mut state) = setup();
        let mut t = match tx(&slh, &sk, 0, Address([0x77; 20]), 1_000) {
            Transaction::PostQuantum(p) => p,
            _ => unreachable!(),
        };
        t.fields.value = 999_999;

        let before = state.clone();
        let result = state.apply(&Transaction::PostQuantum(t));

        assert!(matches!(result, Err(RejectReason::InvalidSignature(_))));
        assert_eq!(state.balance(sender), before.balance(sender));
        assert_eq!(state.nonce(sender), 0, "a rejected transaction must not advance the nonce");
    }

    /// The denial-of-service property: a transaction that fails a cheap check
    /// must never reach the verifier.
    #[test]
    fn cheap_checks_reject_before_any_signature_verification() {
        let (slh, sk, _sender, state) = setup();
        let mut t = match tx(&slh, &sk, 9, Address([0x77; 20]), 1_000) {
            Transaction::PostQuantum(p) => p,
            _ => unreachable!(),
        };
        // Corrupt the signature too: if verification ran, it would be the
        // reported failure. The nonce error proves it did not run.
        t.signature[0] ^= 0xFF;

        assert_eq!(
            state.validate(&Transaction::PostQuantum(t)),
            Err(RejectReason::NonceTooHigh { expected: 0, got: 9 })
        );
    }

    #[test]
    fn a_gas_limit_below_intrinsic_cost_is_rejected() {
        let (slh, sk, _sender, state) = setup();
        let mut fields = TxFields::pq_transfer(CHAIN, 0, Address([0x77; 20]), 1, &SHAKE_128F);
        fields.gas_limit = 21_000; // below the post-quantum intrinsic cost
        let t = Transaction::PostQuantum(PqTransaction::sign(&slh, fields, &sk, None).unwrap());

        assert!(matches!(
            state.validate(&t),
            Err(RejectReason::GasLimitBelowIntrinsic { .. })
        ));
    }

    #[test]
    fn an_unknown_parameter_set_is_rejected_without_verification() {
        let (slh, sk, _sender, state) = setup();
        let mut t = match tx(&slh, &sk, 0, Address([0x77; 20]), 1) {
            Transaction::PostQuantum(p) => p,
            _ => unreachable!(),
        };
        t.param_set_id = 0xFE;
        assert_eq!(
            state.validate(&Transaction::PostQuantum(t)),
            Err(RejectReason::UnknownParamSet(0xFE))
        );
    }
}
