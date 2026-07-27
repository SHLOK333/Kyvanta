//! The SHA-2 tweakable hash family (FIPS 205 section 11.2).
//!
//! Messier than the SHAKE family in three ways, all of which matter for this
//! project:
//!
//! 1. **Truncation.** SHA-256 emits 32 bytes; a parameter set with `n = 16`
//!    keeps only the first 16. The discarded work is real cost that buys
//!    nothing.
//!
//! 2. **A padded prefix.** Every call to `F`, `H`, `T_l`, and `PRF` begins with
//!    `PK.seed || 0^(B-n)`, where `B` is the primitive's block size. That is a
//!    deliberate design choice: the prefix occupies exactly one full block, and
//!    `PK.seed` is fixed for the lifetime of a key, so an implementation may
//!    compute the compression of that first block once and reuse the resulting
//!    midstate for every subsequent call. Phase 9 measures exactly how much
//!    that is worth.
//!
//! 3. **Split primitives at higher security levels.** At `n = 24` and `n = 32`,
//!    `F` and `PRF` stay on SHA-256 while `H`, `T_l`, `H_msg`, and `PRF_msg`
//!    move to SHA-512. `F` is by far the most-called function, so keeping it on
//!    the cheaper primitive is a considered trade, not an inconsistency.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha512};

use crate::adrs::Adrs;
use crate::counter::{HashCounter, Primitive, Tweak};
use crate::family::{Hn, TweakableHash};

/// Zero padding. The largest run needed is `128 - 16` for a SHA-512 prefix at
/// the smallest security parameter -- a combination no parameter set actually
/// uses, but sizing for it keeps the indexing trivial.
const ZEROS: [u8; 112] = [0u8; 112];

/// SHA-2-based tweakable hashes for a given `(n, m)`.
#[derive(Debug)]
pub struct Sha2Family {
    n: usize,
    m: usize,
    /// True for security categories 3 and 5, where `H`/`T_l` use SHA-512.
    wide: bool,
    counter: HashCounter,
}

impl Sha2Family {
    /// `n` is the security parameter in bytes; `m` the message digest length.
    pub fn new(n: usize, m: usize) -> Self {
        assert!(matches!(n, 16 | 24 | 32), "unsupported security parameter n={n}");
        Sha2Family {
            n,
            m,
            wide: n > 16,
            counter: HashCounter::new(),
        }
    }

    /// The `0^(64-n)` padding that follows `PK.seed` in SHA-256-based calls.
    #[inline]
    fn pad256(&self) -> &'static [u8] {
        &ZEROS[..64 - self.n]
    }

    /// The `0^(128-n)` padding that follows `PK.seed` in SHA-512-based calls.
    #[inline]
    fn pad512(&self) -> &'static [u8] {
        &ZEROS[..128 - self.n]
    }

    #[inline]
    fn total_len(parts: &[&[u8]]) -> usize {
        parts.iter().map(|p| p.len()).sum()
    }

    /// SHA-256 over the concatenation of `parts`, truncated to `n` bytes.
    fn sha256_trunc(&self, tweak: Tweak, parts: &[&[u8]]) -> Hn {
        let mut h = Sha256::new();
        for p in parts {
            h.update(p);
        }
        let d = h.finalize();
        self.counter
            .record(tweak, Primitive::Sha256, Self::total_len(parts), 32);
        Hn::from_slice(&d[..self.n])
    }

    /// SHA-512 over the concatenation of `parts`, truncated to `n` bytes.
    fn sha512_trunc(&self, tweak: Tweak, parts: &[&[u8]]) -> Hn {
        let mut h = Sha512::new();
        for p in parts {
            h.update(p);
        }
        let d = h.finalize();
        self.counter
            .record(tweak, Primitive::Sha512, Self::total_len(parts), 64);
        Hn::from_slice(&d[..self.n])
    }

}

/// MGF1 mask generation (RFC 8017) over `seed_parts`, filling `out`.
///
/// Counted as primitive-only work: the caller has already recorded the
/// enclosing tweak.
///
/// Free-standing because both the reference and the midstate-optimised SHA-2
/// families need it and neither can hoist any work out of it -- MGF1 has no
/// `PK.seed`-padded prefix.
pub(crate) fn mgf1_into(use_512: bool, seed_parts: &[&[u8]], out: &mut [u8], counter: &HashCounter) {
    {
        let h_len = if use_512 { 64 } else { 32 };
        let seed_len: usize = seed_parts.iter().map(|p| p.len()).sum();
        let mut written = 0usize;
        let mut ctr: u32 = 0;

        while written < out.len() {
            let take = (out.len() - written).min(h_len);
            if use_512 {
                let mut h = Sha512::new();
                for p in seed_parts {
                    h.update(p);
                }
                h.update(ctr.to_be_bytes());
                out[written..written + take].copy_from_slice(&h.finalize()[..take]);
                counter.record_extra(Primitive::Sha512, seed_len + 4, 64);
            } else {
                let mut h = Sha256::new();
                for p in seed_parts {
                    h.update(p);
                }
                h.update(ctr.to_be_bytes());
                out[written..written + take].copy_from_slice(&h.finalize()[..take]);
                counter.record_extra(Primitive::Sha256, seed_len + 4, 32);
            }
            written += take;
            ctr += 1;
        }
    }
}

impl TweakableHash for Sha2Family {
    fn n(&self) -> usize {
        self.n
    }

    fn m(&self) -> usize {
        self.m
    }

    fn primitive(&self) -> Primitive {
        // F dominates the call count at every security level, and F is always
        // SHA-256.
        Primitive::Sha256
    }

    fn family_name(&self) -> &'static str {
        "SHA2"
    }

    fn prf(&self, pk_seed: &[u8], sk_seed: &[u8], adrs: &Adrs) -> Hn {
        // PRF stays on SHA-256 at every security category.
        let c = adrs.compressed();
        self.sha256_trunc(Tweak::Prf, &[pk_seed, self.pad256(), &c, sk_seed])
    }

    fn prf_msg(&self, sk_prf: &[u8], opt_rand: &[u8], msg: &[u8]) -> Hn {
        prf_msg_into(self.n, self.wide, sk_prf, opt_rand, msg, &self.counter)
    }

    fn h_msg(&self, r: &[u8], pk_seed: &[u8], pk_root: &[u8], msg: &[u8], out: &mut [u8]) {
        debug_assert_eq!(out.len(), self.m, "H_msg output must be exactly m bytes");
        h_msg_into(self.wide, r, pk_seed, pk_root, msg, out, &self.counter);
    }

    fn f(&self, pk_seed: &[u8], adrs: &Adrs, m1: &[u8]) -> Hn {
        // F stays on SHA-256 at every security category.
        let c = adrs.compressed();
        self.sha256_trunc(Tweak::F, &[pk_seed, self.pad256(), &c, m1])
    }

    fn h(&self, pk_seed: &[u8], adrs: &Adrs, left: &[u8], right: &[u8]) -> Hn {
        let c = adrs.compressed();
        if self.wide {
            self.sha512_trunc(Tweak::H, &[pk_seed, self.pad512(), &c, left, right])
        } else {
            self.sha256_trunc(Tweak::H, &[pk_seed, self.pad256(), &c, left, right])
        }
    }

    fn t_l(&self, pk_seed: &[u8], adrs: &Adrs, blocks: &[u8]) -> Hn {
        let c = adrs.compressed();
        if self.wide {
            self.sha512_trunc(Tweak::Tl, &[pk_seed, self.pad512(), &c, blocks])
        } else {
            self.sha256_trunc(Tweak::Tl, &[pk_seed, self.pad256(), &c, blocks])
        }
    }

    fn counter(&self) -> &HashCounter {
        &self.counter
    }
}

/// `PRF_msg` for the SHA-2 family, shared by both implementations.
///
/// HMAC keys the hash rather than prefixing it, so there is no constant block
/// to hoist and the midstate-optimised family gains nothing here. It is called
/// once per signature, so that costs nothing worth measuring.
pub(crate) fn prf_msg_into(
    n: usize,
    wide: bool,
    sk_prf: &[u8],
    opt_rand: &[u8],
    msg: &[u8],
    counter: &HashCounter,
) -> Hn {
    // HMAC is two primitive invocations: an inner hash over the block-sized
    // padded key plus the data, and an outer hash over the padded key plus the
    // inner digest.
    if wide {
        let mut mac = <Hmac<Sha512>>::new_from_slice(sk_prf).expect("HMAC accepts any key length");
        mac.update(opt_rand);
        mac.update(msg);
        let tag = mac.finalize().into_bytes();
        counter.record(
            Tweak::PrfMsg,
            Primitive::Sha512,
            128 + opt_rand.len() + msg.len(),
            64,
        );
        counter.record_extra(Primitive::Sha512, 128 + 64, 64);
        Hn::from_slice(&tag[..n])
    } else {
        let mut mac = <Hmac<Sha256>>::new_from_slice(sk_prf).expect("HMAC accepts any key length");
        mac.update(opt_rand);
        mac.update(msg);
        let tag = mac.finalize().into_bytes();
        counter.record(
            Tweak::PrfMsg,
            Primitive::Sha256,
            64 + opt_rand.len() + msg.len(),
            32,
        );
        counter.record_extra(Primitive::Sha256, 64 + 32, 32);
        Hn::from_slice(&tag[..n])
    }
}

/// `H_msg` for the SHA-2 family, shared by both implementations.
///
/// An inner hash over the whole message, then an MGF1 expansion to `m` bytes.
/// Only the inner hash touches the message, which keeps this cheap for large
/// payloads. Like `PRF_msg`, it has no hoistable prefix.
#[allow(clippy::too_many_arguments)]
pub(crate) fn h_msg_into(
    wide: bool,
    r: &[u8],
    pk_seed: &[u8],
    pk_root: &[u8],
    msg: &[u8],
    out: &mut [u8],
    counter: &HashCounter,
) {
    if wide {
        let mut h = Sha512::new();
        h.update(r);
        h.update(pk_seed);
        h.update(pk_root);
        h.update(msg);
        let inner = h.finalize();
        counter.record(
            Tweak::HMsg,
            Primitive::Sha512,
            r.len() + pk_seed.len() + pk_root.len() + msg.len(),
            64,
        );
        mgf1_into(true, &[r, pk_seed, &inner], out, counter);
    } else {
        let mut h = Sha256::new();
        h.update(r);
        h.update(pk_seed);
        h.update(pk_root);
        h.update(msg);
        let inner = h.finalize();
        counter.record(
            Tweak::HMsg,
            Primitive::Sha256,
            r.len() + pk_seed.len() + pk_root.len() + msg.len(),
            32,
        );
        mgf1_into(false, &[r, pk_seed, &inner], out, counter);
    }
}
