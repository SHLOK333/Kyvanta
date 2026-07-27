//! # ky-evm
//!
//! An Ethereum-like transaction format and state machine that accepts
//! post-quantum signatures alongside ECDSA.
//!
//! The point is not to reimplement Ethereum. It is to put SLH-DSA into a
//! setting where the costs that matter -- calldata, block capacity, mempool
//! denial-of-service resistance -- become measurable rather than hypothetical.
//! Everything here exists because it changes one of those numbers.
//!
//! ## What the model includes, and why
//!
//! - **Real RLP encoding** ([`rlp`]), so signing hashes are byte-compatible
//!   with what a real client would compute for the same fields.
//! - **Real address derivation** ([`address`]), which is where the first
//!   structural consequence appears: hash-based signatures have no public key
//!   recovery, so a post-quantum transaction must carry its key.
//! - **EIP-2718 typed transactions** ([`tx`]), with a gas model that prices
//!   authentication data. That pricing is a proposal, not current Ethereum
//!   behaviour, and it is the most consequential modelling choice in the
//!   project.
//! - **Cheapest-first validation** ([`state`], [`mempool`]), which turns out to
//!   favour post-quantum transactions.
//!
//! ## What it leaves out
//!
//! Contract execution, receipts tries, state roots, the fee market, and
//! consensus. None of them affect the cost of authenticating a transfer, and
//! including them would add a great deal of code without moving a single
//! measured number.
//!
//! ## The result in one sentence
//!
//! A post-quantum transfer costs several times an ECDSA transfer in gas and
//! over a hundred times as many bytes, but it is *cheaper* to reject when
//! invalid -- see [`mempool::MempoolStats::cheap_rejection_ratio`].

pub mod address;
pub mod block;
pub mod mempool;
pub mod rlp;
pub mod state;
pub mod tx;

pub use address::Address;
pub use block::{estimate_capacity, Block, BlockBuilder, CapacityEstimate};
pub use mempool::{Mempool, MempoolStats};
pub use state::{Account, Receipt, RejectReason, State};
pub use tx::{EcdsaTransaction, PqTransaction, Transaction, TxFields};
