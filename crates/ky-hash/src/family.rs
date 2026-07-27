//! The tweakable hash function interface (FIPS 205 section 11).
//!
//! SLH-DSA is parameterised over a family of six hash functions. Everything
//! above this layer -- WOTS+, FORS, the hypertree -- is pure tree-shaped
//! plumbing; all of the cryptographic strength and essentially all of the
//! runtime cost live here.
//!
//! Two families are specified: one built on SHAKE256 and one on SHA-2. They are
//! not interchangeable within a parameter set, but the layers above cannot tell
//! them apart, which is exactly what this trait buys us.

use crate::adrs::Adrs;
use crate::counter::{HashCounter, Primitive};

/// Largest security parameter across all parameter sets (SLH-DSA-*-256*).
pub const MAX_N: usize = 32;

/// Largest message digest length across all parameter sets
/// (SLH-DSA-SHA2-256f and SLH-DSA-SHAKE-256f, at 49 bytes).
pub const MAX_M: usize = 49;

/// An `n`-byte hash output held inline.
///
/// Every tweakable hash except `H_msg` returns exactly `n` bytes, where `n` is
/// 16, 24, or 32. Returning a `Vec` for each of the hundreds of thousands of
/// hash calls in a single verification would make allocation, not hashing, the
/// dominant cost -- and would badly distort the Phase 9 measurements.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Hn {
    buf: [u8; MAX_N],
    len: u8,
}

impl Hn {
    /// Builds an output from a slice, which must be at most `MAX_N` bytes.
    #[inline]
    pub fn from_slice(s: &[u8]) -> Self {
        debug_assert!(s.len() <= MAX_N, "hash output exceeds MAX_N");
        let mut buf = [0u8; MAX_N];
        buf[..s.len()].copy_from_slice(s);
        Hn {
            buf,
            len: s.len() as u8,
        }
    }

    /// A zeroed output of the given length.
    #[inline]
    pub fn zeroed(len: usize) -> Self {
        debug_assert!(len <= MAX_N);
        Hn {
            buf: [0u8; MAX_N],
            len: len as u8,
        }
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len as usize
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl std::ops::Deref for Hn {
    type Target = [u8];
    #[inline]
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl std::fmt::Debug for Hn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Hn(")?;
        for b in self.as_slice() {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

/// The six tweakable hash functions of FIPS 205.
///
/// Implementations are `Send + Sync` so that Phase 9 can share one instance
/// across a `rayon` pool. They hold no mutable state beyond the atomic counter.
pub trait TweakableHash: Send + Sync {
    /// Security parameter in bytes: 16, 24, or 32.
    fn n(&self) -> usize;

    /// Message digest length in bytes, parameter-set dependent.
    fn m(&self) -> usize;

    /// Which underlying primitive dominates this family, for reporting.
    fn primitive(&self) -> Primitive;

    /// Human-readable family name, e.g. `"SHAKE"` or `"SHA2"`.
    fn family_name(&self) -> &'static str;

    /// `PRF(PK.seed, SK.seed, ADRS)` -- derives a secret key element.
    ///
    /// Signing only. A verifier never calls this, which is why the verify path
    /// is so much cheaper than the sign path despite touching the same trees.
    fn prf(&self, pk_seed: &[u8], sk_seed: &[u8], adrs: &Adrs) -> Hn;

    /// `PRF_msg(SK.prf, opt_rand, M)` -- derives the message randomizer `R`.
    fn prf_msg(&self, sk_prf: &[u8], opt_rand: &[u8], msg: &[u8]) -> Hn;

    /// `H_msg(R, PK.seed, PK.root, M)` -- the message digest, `m` bytes.
    ///
    /// Writes into `out`, which must be exactly `m()` bytes. This is the one
    /// variable-length output, and it is called once per signature, so the
    /// slightly clumsier signature costs nothing.
    fn h_msg(&self, r: &[u8], pk_seed: &[u8], pk_root: &[u8], msg: &[u8], out: &mut [u8]);

    /// `F(PK.seed, ADRS, M1)` -- compresses one `n`-byte block.
    ///
    /// The hot function: this is every step of every WOTS+ chain and every FORS
    /// leaf. If a single call gets faster, the whole scheme gets faster.
    fn f(&self, pk_seed: &[u8], adrs: &Adrs, m1: &[u8]) -> Hn;

    /// `H(PK.seed, ADRS, M2)` -- compresses two `n`-byte blocks into one.
    ///
    /// Takes the halves separately so that Merkle tree code need not
    /// concatenate into a scratch buffer on every internal node.
    fn h(&self, pk_seed: &[u8], adrs: &Adrs, left: &[u8], right: &[u8]) -> Hn;

    /// `T_l(PK.seed, ADRS, M_l)` -- compresses `l` concatenated `n`-byte blocks.
    fn t_l(&self, pk_seed: &[u8], adrs: &Adrs, blocks: &[u8]) -> Hn;

    /// The instrumentation counter shared by all calls into this family.
    fn counter(&self) -> &HashCounter;
}
