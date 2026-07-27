//! SHA-2 tweakable hashes with midstate precomputation.
//!
//! Functionally identical to [`crate::sha2_family::Sha2Family`] -- it must
//! produce the same bytes, and a test asserts exactly that -- but roughly twice
//! as fast on the calls that dominate verification.
//!
//! ## The observation
//!
//! Every SHA-2 tweakable hash begins with the same prefix:
//!
//! ```text
//!     PK.seed || 0^(B - n)
//! ```
//!
//! where `B` is the primitive's block size. That prefix is exactly `B` bytes:
//! one entire compression block. And `PK.seed` is fixed for the lifetime of a
//! key.
//!
//! So for any one public key, the compression of that first block is a
//! constant. The reference implementation recomputes it on every call. There
//! are roughly 1,900 calls to `F` in a single SLH-DSA-SHA2-128s verification,
//! and each one is a two-block hash of which the first block never changes.
//! Caching the midstate removes one of the two, very nearly halving the work.
//!
//! This is not a trick played on the specification. FIPS 205 pads the prefix to
//! a block boundary *deliberately*, precisely so implementations can do this.
//! Measuring how much it is worth is the point of phase 9.
//!
//! ## Why it does not help the SHAKE family
//!
//! SHAKE256 absorbs at a 136-byte rate. The prefix is `PK.seed || ADRS`, which
//! is 48 bytes at `n = 16` -- nowhere near a rate boundary, so no permutation
//! can be hoisted out. Sponge constructions simply do not offer this. The
//! SHAKE family is therefore left alone, and the resulting divergence between
//! the two families is itself a finding.

// sha2 0.10's `compress256`/`compress512` take `GenericArray` block types, and
// that crate marks them deprecated in favour of generic-array 1.x. There is no
// alternative signature to call on this version, so the warning is suppressed
// here rather than at every call site.
#![allow(deprecated)]

use sha2::digest::generic_array::GenericArray;
use sha2::digest::typenum::{U128, U64};
use sha2::{compress256, compress512};

use crate::adrs::Adrs;
use crate::counter::{HashCounter, Primitive, Tweak};
use crate::family::{Hn, TweakableHash};

/// SHA-256 initial state (FIPS 180-4).
const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// SHA-512 initial state (FIPS 180-4).
const SHA512_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

/// Streams data into a SHA-256 state that has already absorbed `prefix_len`
/// bytes, then finalises.
///
/// The length in the padding must count the prefix, not just what is streamed
/// here -- otherwise the digest would differ from a normal SHA-256 over the
/// whole input, which is the one thing this must not do.
fn sha256_finish(mid: &[u32; 8], prefix_len: usize, parts: &[&[u8]]) -> [u8; 32] {
    let mut state = *mid;
    let mut buf = [0u8; 64];
    let mut filled = 0usize;
    let mut total = prefix_len;

    for part in parts {
        total += part.len();
        let mut offset = 0;
        while offset < part.len() {
            let take = (64 - filled).min(part.len() - offset);
            buf[filled..filled + take].copy_from_slice(&part[offset..offset + take]);
            filled += take;
            offset += take;
            if filled == 64 {
                compress256(&mut state, &[*GenericArray::<u8, U64>::from_slice(&buf)]);
                filled = 0;
            }
        }
    }

    // Merkle-Damgard padding: 0x80, zeros, then the 64-bit length in bits.
    buf[filled] = 0x80;
    filled += 1;
    if filled > 56 {
        buf[filled..].fill(0);
        compress256(&mut state, &[*GenericArray::<u8, U64>::from_slice(&buf)]);
        filled = 0;
    }
    buf[filled..56].fill(0);
    buf[56..64].copy_from_slice(&((total as u64) * 8).to_be_bytes());
    compress256(&mut state, &[*GenericArray::<u8, U64>::from_slice(&buf)]);

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// SHA-512 equivalent of [`sha256_finish`].
///
/// SHA-512 uses 128-byte blocks and a 128-bit length field. The high half of
/// that length is always zero here: it would need an input of 2^64 bits.
fn sha512_finish(mid: &[u64; 8], prefix_len: usize, parts: &[&[u8]]) -> [u8; 64] {
    let mut state = *mid;
    let mut buf = [0u8; 128];
    let mut filled = 0usize;
    let mut total = prefix_len;

    for part in parts {
        total += part.len();
        let mut offset = 0;
        while offset < part.len() {
            let take = (128 - filled).min(part.len() - offset);
            buf[filled..filled + take].copy_from_slice(&part[offset..offset + take]);
            filled += take;
            offset += take;
            if filled == 128 {
                compress512(&mut state, &[*GenericArray::<u8, U128>::from_slice(&buf)]);
                filled = 0;
            }
        }
    }

    buf[filled] = 0x80;
    filled += 1;
    if filled > 112 {
        buf[filled..].fill(0);
        compress512(&mut state, &[*GenericArray::<u8, U128>::from_slice(&buf)]);
        filled = 0;
    }
    buf[filled..112].fill(0);
    buf[112..120].copy_from_slice(&0u64.to_be_bytes());
    buf[120..128].copy_from_slice(&((total as u64) * 8).to_be_bytes());
    compress512(&mut state, &[*GenericArray::<u8, U128>::from_slice(&buf)]);

    let mut out = [0u8; 64];
    for (i, word) in state.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// SHA-2 tweakable hashes bound to one `PK.seed`, with its prefix midstate
/// precomputed.
///
/// Bound at construction rather than per call: the whole benefit comes from the
/// seed being fixed, so making it an argument would defeat the purpose.
#[derive(Debug)]
pub struct Sha2FastFamily {
    n: usize,
    m: usize,
    wide: bool,
    pk_seed: Vec<u8>,
    sha256_mid: [u32; 8],
    sha512_mid: [u64; 8],
    counter: HashCounter,
}

impl Sha2FastFamily {
    /// Precomputes the prefix midstates for `pk_seed`.
    ///
    /// Costs one SHA-256 compression, and one SHA-512 compression at security
    /// categories 3 and 5. Against the thousands of hashes in a single
    /// verification that is free.
    pub fn new(n: usize, m: usize, pk_seed: &[u8]) -> Self {
        assert!(matches!(n, 16 | 24 | 32), "unsupported security parameter n={n}");
        assert_eq!(pk_seed.len(), n, "PK.seed must be exactly n bytes");

        // PK.seed || 0^(64-n) is precisely one SHA-256 block.
        let mut block256 = [0u8; 64];
        block256[..n].copy_from_slice(pk_seed);
        let mut sha256_mid = SHA256_IV;
        compress256(&mut sha256_mid, &[*GenericArray::<u8, U64>::from_slice(&block256)]);

        // PK.seed || 0^(128-n) is precisely one SHA-512 block.
        let mut block512 = [0u8; 128];
        block512[..n].copy_from_slice(pk_seed);
        let mut sha512_mid = SHA512_IV;
        compress512(&mut sha512_mid, &[*GenericArray::<u8, U128>::from_slice(&block512)]);

        Sha2FastFamily {
            n,
            m,
            wide: n > 16,
            pk_seed: pk_seed.to_vec(),
            sha256_mid,
            sha512_mid,
            counter: HashCounter::new(),
        }
    }

    /// The seed this instance is specialised for.
    pub fn pk_seed(&self) -> &[u8] {
        &self.pk_seed
    }

    #[inline]
    fn total_len(parts: &[&[u8]]) -> usize {
        parts.iter().map(|p| p.len()).sum()
    }

    /// Records the work *as the reference implementation would have done it*.
    ///
    /// The counters must stay comparable with the unoptimised family, or the
    /// hash-operation figures that phase 10's gas model rests on would silently
    /// change meaning. The saved block is reported separately by
    /// [`HashCounter::record_saved_blocks`].
    fn record(&self, tweak: Tweak, prim: Primitive, logical_len: usize, out_len: usize) {
        self.counter.record(tweak, prim, logical_len, out_len);
        self.counter.record_saved_blocks(prim, 1);
    }

    fn sha256_trunc(&self, tweak: Tweak, adrs_c: &[u8], parts: &[&[u8]]) -> Hn {
        const PREFIX: usize = 64;
        // Stack, not a Vec. This is the hot path -- roughly two thousand calls
        // per verification -- and heap-allocating a part list on each one cost
        // more than the compression block this optimisation removes. `H` is the
        // widest caller at two parts, so four slots is ample.
        let mut all: [&[u8]; 4] = [&[]; 4];
        all[0] = adrs_c;
        all[1..1 + parts.len()].copy_from_slice(parts);
        let all = &all[..1 + parts.len()];

        let digest = sha256_finish(&self.sha256_mid, PREFIX, all);
        self.record(tweak, Primitive::Sha256, PREFIX + Self::total_len(all), 32);
        Hn::from_slice(&digest[..self.n])
    }

    fn sha512_trunc(&self, tweak: Tweak, adrs_c: &[u8], parts: &[&[u8]]) -> Hn {
        const PREFIX: usize = 128;
        let mut all: [&[u8]; 4] = [&[]; 4];
        all[0] = adrs_c;
        all[1..1 + parts.len()].copy_from_slice(parts);
        let all = &all[..1 + parts.len()];

        let digest = sha512_finish(&self.sha512_mid, PREFIX, all);
        self.record(tweak, Primitive::Sha512, PREFIX + Self::total_len(all), 64);
        Hn::from_slice(&digest[..self.n])
    }
}

impl TweakableHash for Sha2FastFamily {
    fn n(&self) -> usize {
        self.n
    }

    fn m(&self) -> usize {
        self.m
    }

    fn primitive(&self) -> Primitive {
        Primitive::Sha256
    }

    fn family_name(&self) -> &'static str {
        "SHA2+midstate"
    }

    fn prf(&self, pk_seed: &[u8], sk_seed: &[u8], adrs: &Adrs) -> Hn {
        debug_assert_eq!(pk_seed, &self.pk_seed[..], "instance is bound to one PK.seed");
        self.sha256_trunc(Tweak::Prf, &adrs.compressed(), &[sk_seed])
    }

    fn prf_msg(&self, sk_prf: &[u8], opt_rand: &[u8], msg: &[u8]) -> Hn {
        // Keyed by HMAC rather than prefixed, so there is no constant block to
        // hoist. Shares the reference implementation.
        crate::sha2_family::prf_msg_into(self.n, self.wide, sk_prf, opt_rand, msg, &self.counter)
    }

    fn h_msg(&self, r: &[u8], pk_seed: &[u8], pk_root: &[u8], msg: &[u8], out: &mut [u8]) {
        debug_assert_eq!(out.len(), self.m, "H_msg output must be exactly m bytes");
        // An inner hash over the message plus MGF1: no hoistable prefix either.
        crate::sha2_family::h_msg_into(self.wide, r, pk_seed, pk_root, msg, out, &self.counter);
    }

    fn f(&self, pk_seed: &[u8], adrs: &Adrs, m1: &[u8]) -> Hn {
        debug_assert_eq!(pk_seed, &self.pk_seed[..], "instance is bound to one PK.seed");
        self.sha256_trunc(Tweak::F, &adrs.compressed(), &[m1])
    }

    fn h(&self, pk_seed: &[u8], adrs: &Adrs, left: &[u8], right: &[u8]) -> Hn {
        debug_assert_eq!(pk_seed, &self.pk_seed[..], "instance is bound to one PK.seed");
        let c = adrs.compressed();
        if self.wide {
            self.sha512_trunc(Tweak::H, &c, &[left, right])
        } else {
            self.sha256_trunc(Tweak::H, &c, &[left, right])
        }
    }

    fn t_l(&self, pk_seed: &[u8], adrs: &Adrs, blocks: &[u8]) -> Hn {
        debug_assert_eq!(pk_seed, &self.pk_seed[..], "instance is bound to one PK.seed");
        let c = adrs.compressed();
        if self.wide {
            self.sha512_trunc(Tweak::Tl, &c, &[blocks])
        } else {
            self.sha256_trunc(Tweak::Tl, &c, &[blocks])
        }
    }

    fn counter(&self) -> &HashCounter {
        &self.counter
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha2_family::Sha2Family;
    use crate::AdrsType;

    /// The property that makes the optimisation legitimate: identical output.
    ///
    /// If this ever fails, the optimised verifier is not verifying SLH-DSA any
    /// more, and every measurement taken with it is meaningless.
    #[test]
    fn produces_byte_identical_output_to_the_reference() {
        for n in [16usize, 24, 32] {
            let m = 30;
            let pk_seed = vec![0x5Au8; n];
            let reference = Sha2Family::new(n, m);
            let fast = Sha2FastFamily::new(n, m, &pk_seed);

            let mut adrs = Adrs::new();
            adrs.set_layer(3)
                .set_tree(0x0102030405060708)
                .set_type(AdrsType::WotsHash)
                .set_key_pair(9)
                .set_chain(11)
                .set_hash(13);

            let m1 = vec![0xC3u8; n];
            let m2 = vec![0x7Eu8; n];
            let blocks = vec![0x11u8; n * 35];
            let sk_seed = vec![0x22u8; n];

            assert_eq!(
                reference.f(&pk_seed, &adrs, &m1),
                fast.f(&pk_seed, &adrs, &m1),
                "F mismatch at n={n}"
            );
            assert_eq!(
                reference.h(&pk_seed, &adrs, &m1, &m2),
                fast.h(&pk_seed, &adrs, &m1, &m2),
                "H mismatch at n={n}"
            );
            assert_eq!(
                reference.t_l(&pk_seed, &adrs, &blocks),
                fast.t_l(&pk_seed, &adrs, &blocks),
                "T_l mismatch at n={n}"
            );
            assert_eq!(
                reference.prf(&pk_seed, &sk_seed, &adrs),
                fast.prf(&pk_seed, &sk_seed, &adrs),
                "PRF mismatch at n={n}"
            );
        }
    }

    /// Exercises the multi-block path, where the streaming buffer must handle
    /// a payload spanning several compression blocks.
    #[test]
    fn multi_block_inputs_match_the_reference() {
        let n = 16;
        let pk_seed = vec![0x01u8; n];
        let reference = Sha2Family::new(n, 30);
        let fast = Sha2FastFamily::new(n, 30, &pk_seed);
        let adrs = Adrs::new();

        // Sweep lengths across several block boundaries, including the awkward
        // cases where the length field is pushed into an extra block.
        for len in [0usize, 1, 25, 26, 33, 34, 64, 89, 90, 91, 128, 500, 2144] {
            let blocks = vec![0xABu8; len];
            assert_eq!(
                reference.t_l(&pk_seed, &adrs, &blocks),
                fast.t_l(&pk_seed, &adrs, &blocks),
                "T_l mismatch at payload length {len}"
            );
        }
    }

    #[test]
    fn wide_variants_match_across_block_boundaries() {
        for n in [24usize, 32] {
            let pk_seed = vec![0x09u8; n];
            let reference = Sha2Family::new(n, 39);
            let fast = Sha2FastFamily::new(n, 39, &pk_seed);
            let adrs = Adrs::new();

            for len in [0usize, 50, 100, 101, 102, 128, 256, 1000] {
                let blocks = vec![0x5Cu8; len];
                assert_eq!(
                    reference.t_l(&pk_seed, &adrs, &blocks),
                    fast.t_l(&pk_seed, &adrs, &blocks),
                    "n={n} T_l mismatch at payload length {len}"
                );
            }
        }
    }

    /// The saving, counted rather than asserted in prose.
    #[test]
    fn one_compression_block_is_saved_per_call() {
        let pk_seed = vec![0u8; 16];
        let fast = Sha2FastFamily::new(16, 30, &pk_seed);
        let adrs = Adrs::new();

        for _ in 0..100 {
            fast.f(&pk_seed, &adrs, &[0xAA; 16]);
        }

        let c = fast.counter().snapshot();
        assert_eq!(c.f, 100);
        assert_eq!(c.saved_blocks, 100, "one hoisted block per call");
        // F at n=16 is a two-block hash, so skipping one halves it.
        assert_eq!(c.sha256_blocks, 200, "reference cost is still reported");
    }
}
