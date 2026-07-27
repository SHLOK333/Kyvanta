//! The SHAKE256 tweakable hash family (FIPS 205 section 11.1).
//!
//! The simplest of the two families: every one of the six functions is a single
//! SHAKE256 call over a concatenation, with the output length set by the caller.
//! There is no truncation, no padding block, and no separate construction for
//! the higher security categories.
//!
//! That uniformity is why we implement it first -- it isolates bugs in the tree
//! logic above from bugs in the hash plumbing below.

use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;

use crate::adrs::Adrs;
use crate::counter::{HashCounter, Primitive, Tweak};
use crate::family::{Hn, TweakableHash};

/// SHAKE256-based tweakable hashes for a given `(n, m)`.
#[derive(Debug)]
pub struct ShakeFamily {
    n: usize,
    m: usize,
    counter: HashCounter,
}

impl ShakeFamily {
    /// `n` is the security parameter in bytes; `m` the message digest length.
    pub fn new(n: usize, m: usize) -> Self {
        assert!(matches!(n, 16 | 24 | 32), "unsupported security parameter n={n}");
        ShakeFamily {
            n,
            m,
            counter: HashCounter::new(),
        }
    }

    /// Sum of the lengths of the parts, for instrumentation.
    #[inline]
    fn absorb_len(parts: &[&[u8]]) -> usize {
        parts.iter().map(|p| p.len()).sum()
    }

    /// One SHAKE256 call, recording the work against `tweak`.
    fn hash(&self, tweak: Tweak, parts: &[&[u8]], out: &mut [u8]) {
        let mut h = Shake256::default();
        for p in parts {
            h.update(p);
        }
        h.finalize_xof().read(out);
        self.counter
            .record(tweak, Primitive::Shake256, Self::absorb_len(parts), out.len());
    }

    /// One SHAKE256 call squeezing exactly `n` bytes.
    fn hash_n(&self, tweak: Tweak, parts: &[&[u8]]) -> Hn {
        let mut out = [0u8; crate::family::MAX_N];
        let out = &mut out[..self.n];
        self.hash(tweak, parts, out);
        Hn::from_slice(out)
    }
}

impl TweakableHash for ShakeFamily {
    fn n(&self) -> usize {
        self.n
    }

    fn m(&self) -> usize {
        self.m
    }

    fn primitive(&self) -> Primitive {
        Primitive::Shake256
    }

    fn family_name(&self) -> &'static str {
        "SHAKE"
    }

    fn prf(&self, pk_seed: &[u8], sk_seed: &[u8], adrs: &Adrs) -> Hn {
        self.hash_n(Tweak::Prf, &[pk_seed, adrs.as_bytes(), sk_seed])
    }

    fn prf_msg(&self, sk_prf: &[u8], opt_rand: &[u8], msg: &[u8]) -> Hn {
        self.hash_n(Tweak::PrfMsg, &[sk_prf, opt_rand, msg])
    }

    fn h_msg(&self, r: &[u8], pk_seed: &[u8], pk_root: &[u8], msg: &[u8], out: &mut [u8]) {
        debug_assert_eq!(out.len(), self.m, "H_msg output must be exactly m bytes");
        self.hash(Tweak::HMsg, &[r, pk_seed, pk_root, msg], out);
    }

    fn f(&self, pk_seed: &[u8], adrs: &Adrs, m1: &[u8]) -> Hn {
        self.hash_n(Tweak::F, &[pk_seed, adrs.as_bytes(), m1])
    }

    fn h(&self, pk_seed: &[u8], adrs: &Adrs, left: &[u8], right: &[u8]) -> Hn {
        self.hash_n(Tweak::H, &[pk_seed, adrs.as_bytes(), left, right])
    }

    fn t_l(&self, pk_seed: &[u8], adrs: &Adrs, blocks: &[u8]) -> Hn {
        self.hash_n(Tweak::Tl, &[pk_seed, adrs.as_bytes(), blocks])
    }

    fn counter(&self) -> &HashCounter {
        &self.counter
    }
}
