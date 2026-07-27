//! Errors and verification verdicts.
//!
//! Verification distinguishes *structural* rejection (the signature is not even
//! the right shape) from *cryptographic* rejection (it is well formed but does
//! not authenticate). The distinction is not cosmetic: a node that can reject a
//! malformed signature by inspecting its length avoids tens of thousands of
//! hash operations, which is a meaningful denial-of-service defence when a
//! single verification is this expensive. Phase 8's mempool relies on it.

/// Why a signature failed to verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidReason {
    /// The signature is not the exact length this parameter set requires.
    ///
    /// SLH-DSA signatures are fixed length, so anything else is malformed.
    SignatureLength { expected: usize, actual: usize },

    /// The public key is not the exact length this parameter set requires.
    PublicKeyLength { expected: usize, actual: usize },

    /// The signature is well formed, but the root recomputed from it does not
    /// equal the root in the public key. This is the actual cryptographic
    /// failure, and the only one an attacker cannot trivially avoid.
    RootMismatch,
}

impl std::fmt::Display for InvalidReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InvalidReason::SignatureLength { expected, actual } => {
                write!(f, "signature length {actual} != required {expected}")
            }
            InvalidReason::PublicKeyLength { expected, actual } => {
                write!(f, "public key length {actual} != required {expected}")
            }
            InvalidReason::RootMismatch => {
                write!(f, "recomputed hypertree root does not match the public key")
            }
        }
    }
}

/// The result of verifying a signature.
///
/// Deliberately a two-state type rather than a `bool`. A `bool` invites the
/// classic mistake of treating an error path as success; this cannot be
/// accidentally coerced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Valid,
    Invalid(InvalidReason),
}

impl Verdict {
    /// True only for [`Verdict::Valid`].
    #[inline]
    pub fn is_valid(&self) -> bool {
        matches!(self, Verdict::Valid)
    }

    /// The rejection reason, if any.
    #[inline]
    pub fn reason(&self) -> Option<InvalidReason> {
        match self {
            Verdict::Valid => None,
            Verdict::Invalid(r) => Some(*r),
        }
    }
}

impl std::fmt::Display for Verdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Verdict::Valid => write!(f, "VALID"),
            Verdict::Invalid(r) => write!(f, "INVALID ({r})"),
        }
    }
}

/// Errors from operations that can fail for reasons other than a bad signature.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("private key length {actual} != required {expected}")]
    PrivateKeyLength { expected: usize, actual: usize },

    #[error("public key length {actual} != required {expected}")]
    PublicKeyLength { expected: usize, actual: usize },

    #[error("seed length {actual} != required {expected}")]
    SeedLength { expected: usize, actual: usize },

    #[error("unknown parameter set: {0}")]
    UnknownParamSet(String),
}
