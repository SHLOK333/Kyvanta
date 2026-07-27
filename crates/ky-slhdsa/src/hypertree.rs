//! XMSS trees and the hypertree (FIPS 205 sections 6 and 7).
//!
//! WOTS+ keys can each sign once. FORS keys can sign a few times. Neither is
//! usable on its own for a general-purpose signature scheme. The hypertree is
//! the structure that turns a huge supply of one-time keys into a single
//! reusable public key.
//!
//! ## XMSS
//!
//! One XMSS tree is a Merkle tree of height `h'` whose `2^h'` leaves are WOTS+
//! public keys. A signature is a WOTS+ signature plus the authentication path
//! proving that leaf belongs under the root. The root is `n` bytes regardless
//! of how many leaves sit beneath it -- that compression is what makes the
//! whole design viable.
//!
//! ## The hypertree
//!
//! Stacking `d` XMSS layers gives `2^h` bottom-layer leaves, where `h = d * h'`.
//! Each layer's WOTS+ key signs the root of the tree below it. Only the top
//! root is published. At SLH-DSA-SHA2-128s, `h = 63`: about 9.2 quintillion
//! leaves, enough that a signer can choose one uniformly at random and never
//! reasonably expect a collision. That is what makes the scheme *stateless*.
//!
//! ## Cost
//!
//! Verification does `d` rounds of (one WOTS+ recovery + `h'` Merkle steps).
//! The WOTS+ recovery dominates. This term is why `s` parameter sets verify so
//! much faster than `f` ones: fewer layers, and `d` multiplies the expensive
//! part.

use ky_hash::{Adrs, AdrsType, Hn};

use crate::Slhdsa;

impl Slhdsa {
    /// Byte length of one layer's XMSS signature: a WOTS+ signature plus an
    /// `h'`-node authentication path.
    #[inline]
    pub(crate) fn xmss_sig_bytes(&self) -> usize {
        (self.params.len() + self.params.h_prime as usize) * self.params.n
    }

    /// Computes the XMSS node at height `z`, index `i` (FIPS 205 algorithm 9).
    ///
    /// Signer-side only, and brutally expensive: computing a root at
    /// `z = h' = 9` means generating 512 WOTS+ public keys, each of which is
    /// `len` chains of 15 hashes. This single function is why the `s` parameter
    /// sets take seconds to sign.
    pub(crate) fn xmss_node(
        &self,
        sk_seed: &[u8],
        i: u32,
        z: u32,
        pk_seed: &[u8],
        adrs: &mut Adrs,
    ) -> Hn {
        if z == 0 {
            adrs.set_type(AdrsType::WotsHash).set_key_pair(i);
            self.wots_pk_gen(sk_seed, pk_seed, adrs)
        } else {
            let l = self.xmss_node(sk_seed, 2 * i, z - 1, pk_seed, adrs);
            let r = self.xmss_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs);
            adrs.set_type(AdrsType::Tree);
            adrs.set_tree_height(z);
            adrs.set_tree_index(i);
            self.hasher.h(pk_seed, adrs, l.as_slice(), r.as_slice())
        }
    }

    /// Produces an XMSS signature over `msg` at leaf `idx` (FIPS 205
    /// algorithm 10). Writes [`Self::xmss_sig_bytes`] bytes into `out`.
    pub(crate) fn xmss_sign(
        &self,
        msg: &[u8],
        sk_seed: &[u8],
        idx: u32,
        pk_seed: &[u8],
        adrs: &mut Adrs,
        out: &mut [u8],
    ) {
        let p = &self.params;
        let n = p.n;
        debug_assert_eq!(out.len(), self.xmss_sig_bytes());

        // The WOTS+ signature comes first in the wire format.
        adrs.set_type(AdrsType::WotsHash).set_key_pair(idx);
        self.wots_sign(msg, sk_seed, pk_seed, adrs, &mut out[..p.len() * n]);

        // Then the authentication path, bottom-up.
        let mut off = p.len() * n;
        for j in 0..p.h_prime {
            let sibling = (idx >> j) ^ 1;
            let node = self.xmss_node(sk_seed, sibling, j, pk_seed, adrs);
            out[off..off + n].copy_from_slice(node.as_slice());
            off += n;
        }
    }

    /// Recovers the XMSS root implied by a signature (FIPS 205 algorithm 11,
    /// `xmss_pkFromSig`).
    pub(crate) fn xmss_pk_from_sig(
        &self,
        idx: u32,
        sig: &[u8],
        msg: &[u8],
        pk_seed: &[u8],
        adrs: &mut Adrs,
    ) -> Hn {
        let p = &self.params;
        let n = p.n;
        debug_assert_eq!(sig.len(), self.xmss_sig_bytes());

        let (wots_sig, auth) = sig.split_at(p.len() * n);

        adrs.set_type(AdrsType::WotsHash).set_key_pair(idx);
        let mut node = self.wots_pk_from_sig(wots_sig, msg, pk_seed, adrs);

        adrs.set_type(AdrsType::Tree);
        adrs.set_tree_index(idx);
        for k in 0..p.h_prime {
            let auth_k = &auth[k as usize * n..(k as usize + 1) * n];
            adrs.set_tree_height(k + 1);
            let cur = adrs.tree_index();
            if (idx >> k) % 2 == 0 {
                adrs.set_tree_index(cur / 2);
                node = self.hasher.h(pk_seed, adrs, node.as_slice(), auth_k);
            } else {
                adrs.set_tree_index((cur - 1) / 2);
                node = self.hasher.h(pk_seed, adrs, auth_k, node.as_slice());
            }
        }
        node
    }

    /// Produces a hypertree signature (FIPS 205 algorithm 12, `ht_sign`).
    ///
    /// Writes `(h + d * len) * n` bytes into `out`: `d` XMSS signatures, bottom
    /// layer first.
    pub(crate) fn ht_sign(
        &self,
        msg: &[u8],
        sk_seed: &[u8],
        pk_seed: &[u8],
        idx_tree: u64,
        idx_leaf: u32,
        out: &mut [u8],
    ) {
        let p = &self.params;
        let stride = self.xmss_sig_bytes();
        debug_assert_eq!(out.len(), p.ht_sig_bytes());

        let mut adrs = Adrs::new();
        let mut idx_tree = idx_tree;
        let mut idx_leaf = idx_leaf;

        adrs.set_layer(0);
        adrs.set_tree(idx_tree);
        self.xmss_sign(msg, sk_seed, idx_leaf, pk_seed, &mut adrs, &mut out[..stride]);

        let mut root = {
            let mut a = Adrs::new();
            a.set_layer(0);
            a.set_tree(idx_tree);
            self.xmss_pk_from_sig(idx_leaf, &out[..stride], msg, pk_seed, &mut a)
        };

        for layer in 1..p.d {
            // The tree index at this layer becomes the leaf index at the next.
            idx_leaf = (idx_tree & ((1u64 << p.h_prime) - 1)) as u32;
            idx_tree >>= p.h_prime;

            let mut a = Adrs::new();
            a.set_layer(layer);
            a.set_tree(idx_tree);

            let slice = &mut out[layer as usize * stride..(layer as usize + 1) * stride];
            self.xmss_sign(root.as_slice(), sk_seed, idx_leaf, pk_seed, &mut a, slice);

            if layer < p.d - 1 {
                let mut a = Adrs::new();
                a.set_layer(layer);
                a.set_tree(idx_tree);
                root = self.xmss_pk_from_sig(idx_leaf, slice, root.as_slice(), pk_seed, &mut a);
            }
        }
    }

    /// Recomputes the hypertree root implied by a signature.
    ///
    /// Returns the root rather than a boolean so that the caller performs the
    /// comparison. Keeping the decision in one place makes it easy to audit
    /// that the check is actually done.
    pub(crate) fn ht_root_from_sig(
        &self,
        msg: &[u8],
        sig: &[u8],
        pk_seed: &[u8],
        idx_tree: u64,
        idx_leaf: u32,
    ) -> Hn {
        let p = &self.params;
        let stride = self.xmss_sig_bytes();
        debug_assert_eq!(sig.len(), p.ht_sig_bytes());

        let mut idx_tree = idx_tree;
        let mut idx_leaf = idx_leaf;

        let mut adrs = Adrs::new();
        adrs.set_layer(0);
        adrs.set_tree(idx_tree);
        let mut node = self.xmss_pk_from_sig(idx_leaf, &sig[..stride], msg, pk_seed, &mut adrs);

        for layer in 1..p.d {
            idx_leaf = (idx_tree & ((1u64 << p.h_prime) - 1)) as u32;
            idx_tree >>= p.h_prime;

            let mut a = Adrs::new();
            a.set_layer(layer);
            a.set_tree(idx_tree);

            let slice = &sig[layer as usize * stride..(layer as usize + 1) * stride];
            node = self.xmss_pk_from_sig(idx_leaf, slice, node.as_slice(), pk_seed, &mut a);
        }
        node
    }
}

#[cfg(test)]
mod tests {
    use crate::params::{SHAKE_128F, SHAKE_128S};
    use crate::Slhdsa;
    use ky_hash::Adrs;

    /// One XMSS layer: sign at a leaf, recover the root, and check it against
    /// the root computed directly from the secret seed.
    #[test]
    fn xmss_signature_recovers_the_tree_root() {
        // 128f has h' = 3, so a tree is only 8 leaves and this stays fast.
        let p = SHAKE_128F;
        let s = Slhdsa::new(p);
        let sk_seed = vec![0x01u8; p.n];
        let pk_seed = vec![0x02u8; p.n];
        let msg = vec![0x03u8; p.n];

        for idx in 0..(1u32 << p.h_prime) {
            let mut a = Adrs::new();
            let expected = s.xmss_node(&sk_seed, 0, p.h_prime, &pk_seed, &mut a);

            let mut sig = vec![0u8; s.xmss_sig_bytes()];
            let mut a = Adrs::new();
            s.xmss_sign(&msg, &sk_seed, idx, &pk_seed, &mut a, &mut sig);

            let mut a = Adrs::new();
            let recovered = s.xmss_pk_from_sig(idx, &sig, &msg, &pk_seed, &mut a);
            assert_eq!(expected, recovered, "leaf {idx}");
        }
    }

    /// A signature made at one leaf must not verify as if it were at another.
    #[test]
    fn a_signature_is_bound_to_its_leaf() {
        let p = SHAKE_128F;
        let s = Slhdsa::new(p);
        let sk_seed = vec![0x01u8; p.n];
        let pk_seed = vec![0x02u8; p.n];
        let msg = vec![0x03u8; p.n];

        let mut sig = vec![0u8; s.xmss_sig_bytes()];
        let mut a = Adrs::new();
        s.xmss_sign(&msg, &sk_seed, 2, &pk_seed, &mut a, &mut sig);

        let mut a = Adrs::new();
        let at_2 = s.xmss_pk_from_sig(2, &sig, &msg, &pk_seed, &mut a);
        let mut a = Adrs::new();
        let at_3 = s.xmss_pk_from_sig(3, &sig, &msg, &pk_seed, &mut a);
        assert_ne!(at_2, at_3);
    }

    /// Verification cost per layer: one WOTS+ recovery plus `h'` Merkle steps.
    #[test]
    fn xmss_verification_cost_matches_the_predicted_hash_count() {
        let p = SHAKE_128S;
        let s = Slhdsa::new(p);
        let pk_seed = vec![0x02u8; p.n];
        let msg = vec![0x00u8; p.n];
        let sig = vec![0x00u8; s.xmss_sig_bytes()];

        s.reset_counters();
        let mut a = Adrs::new();
        let _ = s.xmss_pk_from_sig(0, &sig, &msg, &pk_seed, &mut a);
        let c = s.counts();

        let mut digits = vec![0u32; p.len()];
        s.wots_digits(&msg, &mut digits);
        let chain_steps: u64 = digits.iter().map(|d| (p.w() - 1 - d) as u64).sum();

        assert_eq!(c.f, chain_steps);
        assert_eq!(c.t_l, 1, "the WOTS+ public key compression");
        assert_eq!(c.h, p.h_prime as u64, "one per authentication path node");
    }
}
