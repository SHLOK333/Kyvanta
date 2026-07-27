//! # ky-hash
//!
//! The tweakable hash layer for Kyvanta's SLH-DSA (SPHINCS+)
//! implementation, plus the instrumentation that makes the rest of the project
//! measurable.
//!
//! SLH-DSA's security rests entirely on hash functions -- there is no number
//! theory anywhere in the scheme, which is precisely why it survives Shor's
//! algorithm. The flip side is that a single signature verification costs tens
//! of thousands of hash invocations where ECDSA costs one scalar multiplication.
//! Understanding and reducing that count is the research problem.
//!
//! ## Layout
//!
//! - [`adrs`] -- hash addresses, the domain-separation mechanism
//! - [`family`] -- the [`TweakableHash`] trait implemented by both families
//! - [`shake`] -- SHAKE256 instantiation
//! - [`sha2_family`] -- SHA-2 instantiation
//! - [`sha2_fast`] -- SHA-2 with midstate precomputation (phase 9)
//! - [`counter`] -- invocation and primitive-operation counting
//!
//! ## Example
//!
//! ```
//! use ky_hash::{Adrs, AdrsType, ShakeFamily, TweakableHash};
//!
//! let fam = ShakeFamily::new(16, 30);
//! let mut adrs = Adrs::new();
//! adrs.set_layer(0).set_type(AdrsType::WotsHash).set_chain(3).set_hash(0);
//!
//! let out = fam.f(&[0u8; 16], &adrs, &[0xAA; 16]);
//! assert_eq!(out.len(), 16);
//! assert_eq!(fam.counter().snapshot().f, 1);
//! ```

pub mod adrs;
pub mod counter;
pub mod family;
pub mod sha2_fast;
pub mod sha2_family;
pub mod shake;

pub use adrs::{Adrs, AdrsType};
pub use counter::{HashCounter, HashCounts, Primitive, Tweak};
pub use family::{Hn, TweakableHash, MAX_M, MAX_N};
pub use sha2_family::Sha2Family;
pub use sha2_fast::Sha2FastFamily;
pub use shake::ShakeFamily;

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds one family of each kind at security category 1.
    fn families() -> Vec<Box<dyn TweakableHash>> {
        vec![
            Box::new(ShakeFamily::new(16, 30)),
            Box::new(Sha2Family::new(16, 30)),
        ]
    }

    #[test]
    fn outputs_have_the_declared_length() {
        for fam in families() {
            let seed = vec![1u8; fam.n()];
            let adrs = Adrs::new();
            assert_eq!(fam.f(&seed, &adrs, &vec![2u8; fam.n()]).len(), fam.n());
            assert_eq!(
                fam.h(&seed, &adrs, &vec![2u8; fam.n()], &vec![3u8; fam.n()])
                    .len(),
                fam.n()
            );
            assert_eq!(fam.t_l(&seed, &adrs, &vec![4u8; fam.n() * 5]).len(), fam.n());
            assert_eq!(fam.prf(&seed, &vec![5u8; fam.n()], &adrs).len(), fam.n());

            let mut digest = vec![0u8; fam.m()];
            fam.h_msg(&seed, &seed, &seed, b"message", &mut digest);
            assert_eq!(digest.len(), fam.m());
        }
    }

    /// The whole point of `ADRS`: identical input at a different address must
    /// produce an unrelated output. Without this, a WOTS+ chain value could be
    /// reused as a Merkle node and the scheme would be forgeable.
    #[test]
    fn address_separates_domains() {
        for fam in families() {
            let seed = vec![0u8; fam.n()];
            let msg = vec![0xAB; fam.n()];

            let mut a = Adrs::new();
            a.set_type(AdrsType::WotsHash).set_chain(0).set_hash(0);
            let mut b = Adrs::new();
            b.set_type(AdrsType::WotsHash).set_chain(0).set_hash(1);
            let mut c = Adrs::new();
            c.set_type(AdrsType::ForsTree).set_tree_index(0);

            let ha = fam.f(&seed, &a, &msg);
            let hb = fam.f(&seed, &b, &msg);
            let hc = fam.f(&seed, &c, &msg);

            assert_ne!(ha, hb, "{}: chain position must separate", fam.family_name());
            assert_ne!(ha, hc, "{}: address type must separate", fam.family_name());
        }
    }

    /// A different public seed must yield a different output. This is what
    /// makes multi-target attacks against a set of keys no easier than
    /// attacking one.
    #[test]
    fn public_seed_separates_keys() {
        for fam in families() {
            let adrs = Adrs::new();
            let msg = vec![0xAB; fam.n()];
            let h1 = fam.f(&vec![0u8; fam.n()], &adrs, &msg);
            let h2 = fam.f(&vec![1u8; fam.n()], &adrs, &msg);
            assert_ne!(h1, h2, "{}", fam.family_name());
        }
    }

    #[test]
    fn hashes_are_deterministic() {
        for fam in families() {
            let seed = vec![7u8; fam.n()];
            let adrs = Adrs::new();
            let msg = vec![0x5C; fam.n()];
            assert_eq!(fam.f(&seed, &adrs, &msg), fam.f(&seed, &adrs, &msg));
        }
    }

    #[test]
    fn counter_records_a_plausible_profile() {
        let fam = ShakeFamily::new(16, 30);
        let seed = [0u8; 16];
        let adrs = Adrs::new();

        for _ in 0..10 {
            fam.f(&seed, &adrs, &[0u8; 16]);
        }
        fam.h(&seed, &adrs, &[0u8; 16], &[0u8; 16]);
        let mut d = [0u8; 30];
        fam.h_msg(&seed, &seed, &seed, b"m", &mut d);

        let s = fam.counter().snapshot();
        assert_eq!(s.f, 10);
        assert_eq!(s.h, 1);
        assert_eq!(s.h_msg, 1);
        assert_eq!(s.total_tweaks(), 12);
        assert!(s.keccak_perms >= 12, "each call needs at least one permutation");
        assert_eq!(s.sha256_blocks, 0, "SHAKE family must not touch SHA-2");
    }

    /// The SHA-2 family's `H_msg` is an inner hash plus an MGF1 expansion, so
    /// it must charge more primitive work than the single tweak suggests.
    #[test]
    fn sha2_h_msg_accounts_for_mgf1_expansion() {
        let fam = Sha2Family::new(16, 30);
        let seed = [0u8; 16];
        let mut d = [0u8; 30];
        fam.h_msg(&seed, &seed, &seed, b"m", &mut d);

        let s = fam.counter().snapshot();
        assert_eq!(s.h_msg, 1, "one tweak invocation");
        // Inner SHA-256 plus one MGF1 iteration (30 bytes fits in one 32-byte
        // block of output).
        assert!(
            s.sha256_blocks >= 2,
            "expected inner hash plus MGF1, got {} blocks",
            s.sha256_blocks
        );
    }

    #[test]
    fn counter_reset_clears_state() {
        let fam = ShakeFamily::new(16, 30);
        fam.f(&[0u8; 16], &Adrs::new(), &[0u8; 16]);
        assert_eq!(fam.counter().snapshot().f, 1);
        fam.counter().reset();
        assert_eq!(fam.counter().snapshot(), HashCounts::default());
    }
}
