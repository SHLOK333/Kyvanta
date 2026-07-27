//! FORS -- Forest Of Random Subsets (FIPS 205 section 8).
//!
//! FORS is a *few-time* signature: it may safely sign a limited number of
//! messages with the same key, unlike WOTS+ which tolerates exactly one. That
//! property is what lets SLH-DSA be stateless. A signer picks a leaf at random
//! rather than tracking which ones it has used, accepting a small probability
//! of collision, and FORS is chosen with enough margin that the collisions do
//! not matter.
//!
//! ## Construction
//!
//! `k` independent Merkle trees, each of height `a`, each over `2^a` random
//! secret values. The message digest is split into `k` indices of `a` bits
//! each; index `i` selects one leaf of tree `i`. The signature reveals that
//! leaf's secret plus its authentication path.
//!
//! Signing a second message reveals a different leaf from each tree. An
//! attacker who has seen several signatures can forge only a digest whose every
//! index happens to fall on an already-revealed leaf -- and the parameters are
//! sized so that assembling such a digest is as hard as the target security
//! level.
//!
//! ## Cost
//!
//! Verification costs `k` calls to `F` (one per revealed leaf) plus `k * a`
//! calls to `H` (the authentication paths), plus one `T_k`. At
//! SLH-DSA-SHA2-128s that is 14 + 168 + 1 = 183 hash calls -- an order of
//! magnitude cheaper than the hypertree above it, which is exactly the point.

use ky_hash::{Adrs, AdrsType, Hn};

use crate::{Slhdsa, MAX_K};

impl Slhdsa {
    /// Splits `x` into `out.len()` unsigned integers of `b` bits each, read
    /// most significant bit first (FIPS 205 algorithm 4, `base_2b`).
    ///
    /// Unlike [`Slhdsa::base_w`], `b` here is 6 to 14 and does not divide 8, so
    /// indices straddle byte boundaries.
    pub(crate) fn base_2b(&self, x: &[u8], b: u32, out: &mut [u32]) {
        debug_assert!(b <= 32);
        let mask: u64 = (1u64 << b) - 1;
        let mut input = 0usize;
        let mut total: u64 = 0;
        let mut bits: u32 = 0;

        for value in out.iter_mut() {
            while bits < b {
                total = (total << 8) | x[input] as u64;
                input += 1;
                bits += 8;
            }
            bits -= b;
            *value = ((total >> bits) & mask) as u32;
            // Drop the consumed high bits so `total` cannot overflow across
            // many iterations.
            total &= (1u64 << bits) - 1;
        }
    }

    /// Extracts the `k` FORS leaf indices from a message digest.
    pub(crate) fn fors_indices(&self, md: &[u8], out: &mut [u32]) {
        debug_assert_eq!(out.len(), self.params.k);
        self.base_2b(md, self.params.a, out);
    }

    /// Derives the secret value at leaf `idx` of the FORS forest.
    pub(crate) fn fors_sk_gen(
        &self,
        sk_seed: &[u8],
        pk_seed: &[u8],
        adrs: &Adrs,
        idx: u32,
    ) -> Hn {
        let mut sk_adrs = *adrs;
        sk_adrs
            .set_type(AdrsType::ForsPrf)
            .set_key_pair(adrs.key_pair());
        sk_adrs.set_tree_index(idx);
        self.hasher.prf(pk_seed, sk_seed, &sk_adrs)
    }

    /// Computes the FORS node at height `z`, index `i` (FIPS 205 algorithm 15).
    ///
    /// Recursive, which mirrors the specification and keeps the correspondence
    /// obvious. Depth is bounded by `a <= 14`, so the stack cost is trivial;
    /// the leaf count `2^a` is what makes this expensive, and only the signer
    /// pays it.
    pub(crate) fn fors_node(
        &self,
        sk_seed: &[u8],
        i: u32,
        z: u32,
        pk_seed: &[u8],
        adrs: &mut Adrs,
    ) -> Hn {
        if z == 0 {
            let sk = self.fors_sk_gen(sk_seed, pk_seed, adrs, i);
            adrs.set_tree_height(0);
            adrs.set_tree_index(i);
            self.hasher.f(pk_seed, adrs, sk.as_slice())
        } else {
            let l = self.fors_node(sk_seed, 2 * i, z - 1, pk_seed, adrs);
            let r = self.fors_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs);
            adrs.set_tree_height(z);
            adrs.set_tree_index(i);
            self.hasher.h(pk_seed, adrs, l.as_slice(), r.as_slice())
        }
    }

    /// Produces a FORS signature over the digest `md` (FIPS 205 algorithm 16).
    ///
    /// Writes `k * (a + 1) * n` bytes into `out`: for each tree, the revealed
    /// leaf secret followed by its `a`-node authentication path.
    pub(crate) fn fors_sign(
        &self,
        md: &[u8],
        sk_seed: &[u8],
        pk_seed: &[u8],
        adrs: &mut Adrs,
        out: &mut [u8],
    ) {
        let p = &self.params;
        let (n, k, a) = (p.n, p.k, p.a);
        debug_assert_eq!(out.len(), k * (a as usize + 1) * n);

        let mut indices = [0u32; MAX_K];
        let indices = &mut indices[..k];
        self.fors_indices(md, indices);

        let mut off = 0usize;
        for i in 0..k {
            let tree_base = (i as u32) << a;

            // The revealed leaf secret.
            let sk = self.fors_sk_gen(sk_seed, pk_seed, adrs, tree_base + indices[i]);
            out[off..off + n].copy_from_slice(sk.as_slice());
            off += n;

            // Its authentication path: at each height, the sibling of the node
            // on the path from the leaf to the root.
            for j in 0..a {
                let sibling = (indices[i] >> j) ^ 1;
                let node = self.fors_node(
                    sk_seed,
                    (i as u32) << (a - j) | sibling,
                    j,
                    pk_seed,
                    adrs,
                );
                out[off..off + n].copy_from_slice(node.as_slice());
                off += n;
            }
        }
    }

    /// Recovers the FORS public key implied by a signature (FIPS 205
    /// algorithm 17, `fors_pkFromSig`).
    ///
    /// The verifier's primitive. Like WOTS+, it always returns *some* key;
    /// whether it is the right one is settled by the hypertree above.
    pub(crate) fn fors_pk_from_sig(
        &self,
        sig: &[u8],
        md: &[u8],
        pk_seed: &[u8],
        adrs: &mut Adrs,
    ) -> Hn {
        let p = &self.params;
        let (n, k, a) = (p.n, p.k, p.a);
        debug_assert_eq!(sig.len(), k * (a as usize + 1) * n);

        let mut indices = [0u32; MAX_K];
        let indices = &mut indices[..k];
        self.fors_indices(md, indices);

        let key_pair = adrs.key_pair();
        let mut roots = [0u8; MAX_K * ky_hash::MAX_N];
        let roots = &mut roots[..k * n];

        let stride = (a as usize + 1) * n;
        for i in 0..k {
            let block = &sig[i * stride..(i + 1) * stride];
            let sk = &block[..n];
            let auth = &block[n..];

            // Hash the revealed secret into its leaf.
            adrs.set_tree_height(0);
            adrs.set_tree_index(((i as u32) << a) + indices[i]);
            let mut node = self.hasher.f(pk_seed, adrs, sk);

            // Walk up, combining with each authentication node on the correct
            // side. Getting this parity wrong yields a verifier that rejects
            // every valid signature, so it is worth reading carefully.
            for j in 0..a {
                let auth_j = &auth[j as usize * n..(j as usize + 1) * n];
                adrs.set_tree_height(j + 1);
                let idx = adrs.tree_index();
                if (indices[i] >> j) % 2 == 0 {
                    adrs.set_tree_index(idx / 2);
                    node = self
                        .hasher
                        .h(pk_seed, adrs, node.as_slice(), auth_j);
                } else {
                    adrs.set_tree_index((idx - 1) / 2);
                    node = self
                        .hasher
                        .h(pk_seed, adrs, auth_j, node.as_slice());
                }
            }
            roots[i * n..(i + 1) * n].copy_from_slice(node.as_slice());
        }

        let mut pk_adrs = *adrs;
        pk_adrs.set_type(AdrsType::ForsRoots).set_key_pair(key_pair);
        self.hasher.t_l(pk_seed, &pk_adrs, roots)
    }
}

#[cfg(test)]
mod tests {
    use crate::params::{SHAKE_128F, SHAKE_128S};
    use crate::Slhdsa;
    use ky_hash::{Adrs, AdrsType};

    fn fors_adrs() -> Adrs {
        let mut a = Adrs::new();
        a.set_layer(0)
            .set_tree(0)
            .set_type(AdrsType::ForsTree)
            .set_key_pair(3);
        a
    }

    /// Uses the small-`a` fast parameter set so the signer's `2^a` leaf walk
    /// stays quick in a debug build.
    #[test]
    fn sign_then_recover_reproduces_the_fors_root() {
        let p = SHAKE_128F;
        let s = Slhdsa::new(p);
        let sk_seed = vec![0xA1u8; p.n];
        let pk_seed = vec![0xB2u8; p.n];
        let md = vec![0x5Au8; p.md_bytes()];

        let mut sig = vec![0u8; p.fors_sig_bytes()];
        s.fors_sign(&md, &sk_seed, &pk_seed, &mut fors_adrs(), &mut sig);

        let recovered = s.fors_pk_from_sig(&sig, &md, &pk_seed, &mut fors_adrs());

        // Independently recompute the FORS public key from the tree roots.
        let mut roots = Vec::new();
        for i in 0..p.k {
            let mut a = fors_adrs();
            let node = s.fors_node(&sk_seed, i as u32, p.a, &pk_seed, &mut a);
            roots.extend_from_slice(node.as_slice());
        }
        let mut pk_adrs = fors_adrs();
        pk_adrs
            .set_type(AdrsType::ForsRoots)
            .set_key_pair(fors_adrs().key_pair());
        let expected = s.hasher().t_l(&pk_seed, &pk_adrs, &roots);

        assert_eq!(recovered, expected);
    }

    #[test]
    fn a_different_digest_recovers_a_different_key() {
        let p = SHAKE_128F;
        let s = Slhdsa::new(p);
        let sk_seed = vec![0xA1u8; p.n];
        let pk_seed = vec![0xB2u8; p.n];
        let md = vec![0x5Au8; p.md_bytes()];

        let mut sig = vec![0u8; p.fors_sig_bytes()];
        s.fors_sign(&md, &sk_seed, &pk_seed, &mut fors_adrs(), &mut sig);

        let mut other = md.clone();
        other[0] ^= 0x80;

        let a = s.fors_pk_from_sig(&sig, &md, &pk_seed, &mut fors_adrs());
        let b = s.fors_pk_from_sig(&sig, &other, &pk_seed, &mut fors_adrs());
        assert_ne!(a, b);
    }

    /// Flipping any single bit of the signature must change the recovered key.
    /// Covers both the revealed secrets and the authentication paths.
    #[test]
    fn every_signature_region_affects_the_result() {
        let p = SHAKE_128F;
        let s = Slhdsa::new(p);
        let sk_seed = vec![0xA1u8; p.n];
        let pk_seed = vec![0xB2u8; p.n];
        let md = vec![0x5Au8; p.md_bytes()];

        let mut sig = vec![0u8; p.fors_sig_bytes()];
        s.fors_sign(&md, &sk_seed, &pk_seed, &mut fors_adrs(), &mut sig);
        let good = s.fors_pk_from_sig(&sig, &md, &pk_seed, &mut fors_adrs());

        // Sample positions across the signature rather than all of them.
        for pos in (0..sig.len()).step_by(p.n / 2 + 1) {
            let mut tampered = sig.clone();
            tampered[pos] ^= 0x01;
            let got = s.fors_pk_from_sig(&tampered, &md, &pk_seed, &mut fors_adrs());
            assert_ne!(good, got, "byte {pos} had no effect on the recovered key");
        }
    }

    #[test]
    fn base_2b_reads_big_endian_bit_order() {
        let s = Slhdsa::new(SHAKE_128S);
        // 0b1010_1010_1100_1100 split into 4-bit fields.
        let mut out = [0u32; 4];
        s.base_2b(&[0xAA, 0xCC], 4, &mut out);
        assert_eq!(out, [0xA, 0xA, 0xC, 0xC]);

        // 12-bit fields straddling byte boundaries: 0xABC, 0xDEF.
        let mut out = [0u32; 2];
        s.base_2b(&[0xAB, 0xCD, 0xEF], 12, &mut out);
        assert_eq!(out, [0xABC, 0xDEF]);
    }

    #[test]
    fn indices_stay_within_tree_bounds() {
        for p in [SHAKE_128S, SHAKE_128F] {
            let s = Slhdsa::new(p);
            let mut idx = vec![0u32; p.k];
            for fill in [0x00u8, 0xFF, 0x5A, 0xA5] {
                s.fors_indices(&vec![fill; p.md_bytes()], &mut idx);
                for i in &idx {
                    assert!(*i < (1 << p.a), "{} index {} exceeds 2^a", p.name, i);
                }
            }
        }
    }

    /// Confirms the cost model in this module's documentation.
    #[test]
    fn verification_cost_matches_the_predicted_hash_count() {
        let p = SHAKE_128S;
        let s = Slhdsa::new(p);
        let pk_seed = vec![0xB2u8; p.n];
        let md = vec![0x5Au8; p.md_bytes()];
        let sig = vec![0x00u8; p.fors_sig_bytes()];

        s.reset_counters();
        let _ = s.fors_pk_from_sig(&sig, &md, &pk_seed, &mut fors_adrs());
        let c = s.counts();

        assert_eq!(c.f, p.k as u64, "one leaf hash per FORS tree");
        assert_eq!(c.h, (p.k as u64) * (p.a as u64), "one per auth path node");
        assert_eq!(c.t_l, 1, "one compression of the k roots");
        assert_eq!(c.prf, 0, "verification must never derive private key material");
    }
}
