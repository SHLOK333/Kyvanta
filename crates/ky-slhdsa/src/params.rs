//! The twelve SLH-DSA parameter sets (FIPS 205 Table 2).
//!
//! Each set is a point on a three-way trade-off between signature size,
//! signing time, and verification time. The `s` ("small") sets use a taller
//! hypertree with fewer layers: signatures shrink, verification gets cheaper,
//! and signing gets dramatically more expensive. The `f` ("fast") sets do the
//! reverse.
//!
//! For a blockchain the relevant axis is unusual. Signing happens once, off
//! chain, on a user's machine where seconds are tolerable. Verification happens
//! on every node in the network, forever. And the signature is *calldata*,
//! which on Ethereum is paid for by the byte and replicated to every archive
//! node in existence.
//!
//! That points hard at the `s` variants, and it is worth stating early: the
//! usual "fast is better" instinct is inverted here.

use ky_hash::{Sha2Family, ShakeFamily, TweakableHash};

/// Which tweakable hash family a parameter set uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Shake,
    Sha2,
}

/// A complete SLH-DSA parameter set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParamSet {
    /// Canonical FIPS 205 name, e.g. `"SLH-DSA-SHA2-128s"`.
    pub name: &'static str,
    pub family: Family,
    /// Security parameter in bytes.
    pub n: usize,
    /// Total hypertree height.
    pub h: u32,
    /// Number of hypertree layers.
    pub d: u32,
    /// Height of one layer's tree, equal to `h / d`.
    pub h_prime: u32,
    /// Height of a FORS tree.
    pub a: u32,
    /// Number of FORS trees.
    pub k: usize,
    /// Base-2 logarithm of the Winternitz parameter.
    pub lg_w: u32,
    /// Message digest length in bytes.
    pub m: usize,
    /// Claimed NIST security category (1, 3, or 5).
    pub category: u8,
}

impl ParamSet {
    /// Winternitz parameter `w = 2^lg_w`. Always 16 in FIPS 205.
    #[inline]
    pub const fn w(&self) -> u32 {
        1 << self.lg_w
    }

    /// Number of base-`w` digits in the message part of a WOTS+ signature.
    #[inline]
    pub const fn len1(&self) -> usize {
        (8 * self.n).div_ceil(self.lg_w as usize)
    }

    /// Number of base-`w` digits in the WOTS+ checksum.
    ///
    /// This is `floor(log2(len1 * (w - 1)) / lg_w) + 1`, evaluated without
    /// floating point.
    #[inline]
    pub const fn len2(&self) -> usize {
        let max_checksum = self.len1() as u32 * (self.w() - 1);
        // ilog2 of max_checksum, then divide by lg_w.
        let bits = u32::BITS - max_checksum.leading_zeros() - 1;
        (bits / self.lg_w) as usize + 1
    }

    /// Total number of WOTS+ chains, `len1 + len2`.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len1() + self.len2()
    }

    /// Public key size in bytes: `PK.seed || PK.root`.
    #[inline]
    pub const fn pk_bytes(&self) -> usize {
        2 * self.n
    }

    /// Private key size in bytes: `SK.seed || SK.prf || PK.seed || PK.root`.
    #[inline]
    pub const fn sk_bytes(&self) -> usize {
        4 * self.n
    }

    /// Signature size in bytes: `R || SIG_FORS || SIG_HT`.
    #[inline]
    pub const fn sig_bytes(&self) -> usize {
        self.n * (1 + self.k * (self.a as usize + 1) + self.h as usize + self.d as usize * self.len())
    }

    /// Byte length of the FORS portion of a signature.
    #[inline]
    pub const fn fors_sig_bytes(&self) -> usize {
        self.k * (self.a as usize + 1) * self.n
    }

    /// Byte length of the hypertree portion of a signature.
    #[inline]
    pub const fn ht_sig_bytes(&self) -> usize {
        (self.h as usize + self.d as usize * self.len()) * self.n
    }

    /// Bytes of the digest consumed by the FORS indices.
    #[inline]
    pub const fn md_bytes(&self) -> usize {
        (self.k * self.a as usize).div_ceil(8)
    }

    /// Bytes of the digest consumed by the hypertree index.
    #[inline]
    pub const fn tree_idx_bytes(&self) -> usize {
        ((self.h - self.h / self.d) as usize).div_ceil(8)
    }

    /// Bytes of the digest consumed by the leaf index.
    #[inline]
    pub const fn leaf_idx_bytes(&self) -> usize {
        (self.h as usize).div_ceil(8 * self.d as usize)
    }

    /// Instantiates the tweakable hash family for this parameter set.
    pub fn hasher(&self) -> Box<dyn TweakableHash> {
        match self.family {
            Family::Shake => Box::new(ShakeFamily::new(self.n, self.m)),
            Family::Sha2 => Box::new(Sha2Family::new(self.n, self.m)),
        }
    }

    /// Looks up a parameter set by its canonical name, case-insensitively.
    pub fn by_name(name: &str) -> Option<&'static ParamSet> {
        ALL.iter().find(|p| p.name.eq_ignore_ascii_case(name))
    }
}

macro_rules! param_set {
    ($id:ident, $name:literal, $family:expr, $n:expr, $h:expr, $d:expr, $a:expr, $k:expr, $m:expr, $cat:expr) => {
        pub const $id: ParamSet = ParamSet {
            name: $name,
            family: $family,
            n: $n,
            h: $h,
            d: $d,
            h_prime: $h / $d,
            a: $a,
            k: $k,
            lg_w: 4,
            m: $m,
            category: $cat,
        };
    };
}

//         id                name                  family         n   h   d   a   k   m  cat
param_set!(SHA2_128S,  "SLH-DSA-SHA2-128s",  Family::Sha2,  16, 63,  7, 12, 14, 30, 1);
param_set!(SHAKE_128S, "SLH-DSA-SHAKE-128s", Family::Shake, 16, 63,  7, 12, 14, 30, 1);
param_set!(SHA2_128F,  "SLH-DSA-SHA2-128f",  Family::Sha2,  16, 66, 22,  6, 33, 34, 1);
param_set!(SHAKE_128F, "SLH-DSA-SHAKE-128f", Family::Shake, 16, 66, 22,  6, 33, 34, 1);
param_set!(SHA2_192S,  "SLH-DSA-SHA2-192s",  Family::Sha2,  24, 63,  7, 14, 17, 39, 3);
param_set!(SHAKE_192S, "SLH-DSA-SHAKE-192s", Family::Shake, 24, 63,  7, 14, 17, 39, 3);
param_set!(SHA2_192F,  "SLH-DSA-SHA2-192f",  Family::Sha2,  24, 66, 22,  8, 33, 42, 3);
param_set!(SHAKE_192F, "SLH-DSA-SHAKE-192f", Family::Shake, 24, 66, 22,  8, 33, 42, 3);
param_set!(SHA2_256S,  "SLH-DSA-SHA2-256s",  Family::Sha2,  32, 64,  8, 14, 22, 47, 5);
param_set!(SHAKE_256S, "SLH-DSA-SHAKE-256s", Family::Shake, 32, 64,  8, 14, 22, 47, 5);
param_set!(SHA2_256F,  "SLH-DSA-SHA2-256f",  Family::Sha2,  32, 68, 17,  9, 35, 49, 5);
param_set!(SHAKE_256F, "SLH-DSA-SHAKE-256f", Family::Shake, 32, 68, 17,  9, 35, 49, 5);

/// Every parameter set, in a stable order suitable for benchmark tables.
pub const ALL: [ParamSet; 12] = [
    SHA2_128S, SHAKE_128S, SHA2_128F, SHAKE_128F, SHA2_192S, SHAKE_192S, SHA2_192F, SHAKE_192F,
    SHA2_256S, SHAKE_256S, SHA2_256F, SHAKE_256F,
];

#[cfg(test)]
mod tests {
    use super::*;

    /// Sizes published in FIPS 205 Table 2. If a derived formula drifts, this
    /// catches it immediately rather than three phases later.
    #[test]
    fn signature_sizes_match_the_standard() {
        let expected: &[(&str, usize)] = &[
            ("SLH-DSA-SHA2-128s", 7856),
            ("SLH-DSA-SHAKE-128s", 7856),
            ("SLH-DSA-SHA2-128f", 17088),
            ("SLH-DSA-SHAKE-128f", 17088),
            ("SLH-DSA-SHA2-192s", 16224),
            ("SLH-DSA-SHAKE-192s", 16224),
            ("SLH-DSA-SHA2-192f", 35664),
            ("SLH-DSA-SHAKE-192f", 35664),
            ("SLH-DSA-SHA2-256s", 29792),
            ("SLH-DSA-SHAKE-256s", 29792),
            ("SLH-DSA-SHA2-256f", 49856),
            ("SLH-DSA-SHAKE-256f", 49856),
        ];
        for (name, size) in expected {
            let p = ParamSet::by_name(name).expect(name);
            assert_eq!(p.sig_bytes(), *size, "{name}");
        }
    }

    #[test]
    fn key_sizes_match_the_standard() {
        for p in ALL {
            let (pk, sk) = match p.n {
                16 => (32, 64),
                24 => (48, 96),
                32 => (64, 128),
                _ => unreachable!(),
            };
            assert_eq!(p.pk_bytes(), pk, "{}", p.name);
            assert_eq!(p.sk_bytes(), sk, "{}", p.name);
        }
    }

    #[test]
    fn wots_lengths_match_the_standard() {
        for p in ALL {
            assert_eq!(p.len1(), 2 * p.n, "{}", p.name);
            assert_eq!(p.len2(), 3, "{}", p.name);
            assert_eq!(p.len(), 2 * p.n + 3, "{}", p.name);
        }
    }

    /// `m` must be exactly the number of digest bytes the three index fields
    /// consume -- no slack, no shortfall. A mismatch here would silently
    /// misalign the tree index and produce a verifier that rejects everything.
    #[test]
    fn digest_length_accounts_for_every_index_field() {
        for p in ALL {
            assert_eq!(
                p.md_bytes() + p.tree_idx_bytes() + p.leaf_idx_bytes(),
                p.m,
                "{}",
                p.name
            );
        }
    }

    #[test]
    fn signature_parts_sum_to_the_whole() {
        for p in ALL {
            assert_eq!(
                p.n + p.fors_sig_bytes() + p.ht_sig_bytes(),
                p.sig_bytes(),
                "{}",
                p.name
            );
        }
    }

    #[test]
    fn layer_height_divides_evenly() {
        for p in ALL {
            assert_eq!(p.h_prime * p.d, p.h, "{}", p.name);
        }
    }

    /// The FORS index extraction reads `a` bits per tree from `md`; the tree
    /// height must therefore be addressable by a `u32` index.
    #[test]
    fn fors_and_layer_indices_fit_in_u32() {
        for p in ALL {
            assert!(p.a < 32, "{}", p.name);
            assert!(p.h_prime < 32, "{}", p.name);
        }
    }

    #[test]
    fn lookup_is_case_insensitive_and_rejects_unknown_names() {
        assert!(ParamSet::by_name("slh-dsa-sha2-128s").is_some());
        assert!(ParamSet::by_name("SPHINCS+-128s").is_none());
    }
}
