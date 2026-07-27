//! WOTS+ -- the Winternitz one-time signature (FIPS 205 section 5).
//!
//! WOTS+ is where the bulk of verification time goes, so it is worth being
//! precise about what it does.
//!
//! The private key is `len` independent random `n`-byte values. The public key
//! is obtained by hashing each of them `w - 1 = 15` times and compressing the
//! results. To sign, the message is split into `len1` base-16 digits; chain `i`
//! is advanced `msg[i]` steps and that intermediate value is published. A
//! verifier advances each chain the *remaining* `w - 1 - msg[i]` steps and
//! recompresses; if the message was the one signed, it lands exactly on the
//! public key.
//!
//! Publishing a chain value at step `k` lets anyone forge a signature on any
//! digit greater than `k` -- you just keep hashing. The checksum digits exist
//! to prevent that: they move in the opposite direction, so increasing any
//! message digit necessarily decreases a checksum digit, which cannot be
//! reached by hashing forward.
//!
//! ## Cost
//!
//! A verification advances each of `len` chains by `w - 1 - msg[i]` steps, so
//! on average `len * (w - 1) / 2` calls to `F`, plus one `T_len`. At `n = 16`
//! that is roughly 262 hash calls -- and the hypertree contains `d` of these,
//! one per layer. This is the single largest term in the cost model.

use ky_hash::{Adrs, AdrsType, Hn};

use crate::{Slhdsa, MAX_LEN};

impl Slhdsa {
    /// Advances `x` along its hash chain from step `start` for `steps` steps.
    ///
    /// `ADRS` must already have its chain address set; this sets the hash
    /// address at each step so that every position in every chain of every
    /// WOTS+ key in the whole hypertree gets a distinct tweak.
    pub(crate) fn chain(&self, x: &[u8], start: u32, steps: u32, pk_seed: &[u8], adrs: &mut Adrs) -> Hn {
        let mut tmp = Hn::from_slice(x);
        for j in start..start + steps {
            adrs.set_hash(j);
            tmp = self.hasher.f(pk_seed, adrs, tmp.as_slice());
        }
        tmp
    }

    /// Converts `x` into `out.len()` base-`w` digits, most significant first.
    ///
    /// FIPS 205 only ever uses `lg_w = 4`, so this consumes one nibble per
    /// digit, but the loop is written generally to stay readable against the
    /// specification.
    pub(crate) fn base_w(&self, x: &[u8], out: &mut [u32]) {
        let lg_w = self.params.lg_w;
        let mask = self.params.w() - 1;
        let mut input = 0usize;
        let mut total = 0u32;
        let mut bits = 0u32;

        for digit in out.iter_mut() {
            if bits == 0 {
                total = x[input] as u32;
                input += 1;
                bits = 8;
            }
            bits -= lg_w;
            *digit = (total >> bits) & mask;
        }
    }

    /// Expands an `n`-byte message into the full `len` digits that a WOTS+
    /// signature covers: `len1` message digits followed by `len2` checksum
    /// digits.
    pub(crate) fn wots_digits(&self, msg: &[u8], out: &mut [u32]) {
        let p = &self.params;
        let (len1, len2) = (p.len1(), p.len2());
        debug_assert_eq!(out.len(), len1 + len2);
        debug_assert_eq!(msg.len(), p.n);

        self.base_w(msg, &mut out[..len1]);

        // The checksum runs opposite to the message digits, which is what makes
        // forgery-by-further-hashing impossible.
        let mut csum: u32 = 0;
        for d in &out[..len1] {
            csum += p.w() - 1 - d;
        }

        // Left-align the checksum within its byte encoding so that base_w reads
        // its digits from the top of the first byte.
        let csum_bits = len2 as u32 * p.lg_w;
        csum <<= (8 - (csum_bits % 8)) % 8;

        let csum_bytes = (csum_bits as usize).div_ceil(8);
        let encoded = csum.to_be_bytes();
        // Take the low `csum_bytes` bytes of the big-endian encoding.
        let start = 4 - csum_bytes;
        self.base_w(&encoded[start..], &mut out[len1..]);
    }

    /// Recovers the WOTS+ public key implied by a signature (FIPS 205
    /// algorithm 8, `wots_pkFromSig`).
    ///
    /// This is the verifier's primitive. It never touches the private key, and
    /// it always succeeds -- it returns *some* public key. Whether that is the
    /// right one is decided further up the tree.
    pub(crate) fn wots_pk_from_sig(
        &self,
        sig: &[u8],
        msg: &[u8],
        pk_seed: &[u8],
        adrs: &mut Adrs,
    ) -> Hn {
        let p = &self.params;
        let (n, len) = (p.n, p.len());
        debug_assert_eq!(sig.len(), len * n);

        let mut digits = [0u32; MAX_LEN];
        let digits = &mut digits[..len];
        self.wots_digits(msg, digits);

        let key_pair = adrs.key_pair();
        let mut tmp = [0u8; MAX_LEN * ky_hash::MAX_N];
        let tmp = &mut tmp[..len * n];

        for i in 0..len {
            adrs.set_chain(i as u32);
            // Advance the remaining steps: the signer did msg[i], we do the rest.
            let end = self.chain(
                &sig[i * n..(i + 1) * n],
                digits[i],
                p.w() - 1 - digits[i],
                pk_seed,
                adrs,
            );
            tmp[i * n..(i + 1) * n].copy_from_slice(end.as_slice());
        }

        let mut pk_adrs = *adrs;
        pk_adrs.set_type(AdrsType::WotsPk).set_key_pair(key_pair);
        self.hasher.t_l(pk_seed, &pk_adrs, tmp)
    }

    /// Derives the `i`-th WOTS+ private key element.
    ///
    /// Signing only. The private key is never stored; it is regenerated from
    /// `SK.seed` on demand, which is what keeps SLH-DSA private keys at `4n`
    /// bytes instead of gigabytes.
    pub(crate) fn wots_sk(&self, i: u32, sk_seed: &[u8], pk_seed: &[u8], adrs: &Adrs) -> Hn {
        let mut sk_adrs = *adrs;
        sk_adrs
            .set_type(AdrsType::WotsPrf)
            .set_key_pair(adrs.key_pair());
        sk_adrs.set_chain(i);
        sk_adrs.set_hash(0);
        self.hasher.prf(pk_seed, sk_seed, &sk_adrs)
    }

    /// Generates a WOTS+ public key (FIPS 205 algorithm 6, `wots_pkGen`).
    pub(crate) fn wots_pk_gen(&self, sk_seed: &[u8], pk_seed: &[u8], adrs: &mut Adrs) -> Hn {
        let p = &self.params;
        let (n, len) = (p.n, p.len());
        let key_pair = adrs.key_pair();

        let mut tmp = [0u8; MAX_LEN * ky_hash::MAX_N];
        let tmp = &mut tmp[..len * n];

        for i in 0..len {
            let sk = self.wots_sk(i as u32, sk_seed, pk_seed, adrs);
            adrs.set_chain(i as u32);
            let end = self.chain(sk.as_slice(), 0, p.w() - 1, pk_seed, adrs);
            tmp[i * n..(i + 1) * n].copy_from_slice(end.as_slice());
        }

        let mut pk_adrs = *adrs;
        pk_adrs.set_type(AdrsType::WotsPk).set_key_pair(key_pair);
        self.hasher.t_l(pk_seed, &pk_adrs, tmp)
    }

    /// Produces a WOTS+ signature (FIPS 205 algorithm 7, `wots_sign`).
    ///
    /// Writes `len * n` bytes into `out`.
    pub(crate) fn wots_sign(
        &self,
        msg: &[u8],
        sk_seed: &[u8],
        pk_seed: &[u8],
        adrs: &mut Adrs,
        out: &mut [u8],
    ) {
        let p = &self.params;
        let (n, len) = (p.n, p.len());
        debug_assert_eq!(out.len(), len * n);

        let mut digits = [0u32; MAX_LEN];
        let digits = &mut digits[..len];
        self.wots_digits(msg, digits);

        for i in 0..len {
            let sk = self.wots_sk(i as u32, sk_seed, pk_seed, adrs);
            adrs.set_chain(i as u32);
            let sig_i = self.chain(sk.as_slice(), 0, digits[i], pk_seed, adrs);
            out[i * n..(i + 1) * n].copy_from_slice(sig_i.as_slice());
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::params::{SHA2_128S, SHAKE_128S, SHAKE_256S};
    use crate::Slhdsa;
    use ky_hash::{Adrs, AdrsType};

    fn ctx(p: crate::ParamSet) -> Slhdsa {
        Slhdsa::new(p)
    }

    fn wots_adrs() -> Adrs {
        let mut a = Adrs::new();
        a.set_layer(0)
            .set_tree(0)
            .set_type(AdrsType::WotsHash)
            .set_key_pair(7);
        a
    }

    /// The defining property: signing then recovering must reproduce the
    /// public key exactly.
    #[test]
    fn sign_then_recover_reproduces_the_public_key() {
        for p in [SHAKE_128S, SHA2_128S, SHAKE_256S] {
            let s = ctx(p);
            let sk_seed = vec![0x11u8; p.n];
            let pk_seed = vec![0x22u8; p.n];
            let msg = vec![0x33u8; p.n];

            let pk = s.wots_pk_gen(&sk_seed, &pk_seed, &mut wots_adrs());

            let mut sig = vec![0u8; p.len() * p.n];
            s.wots_sign(&msg, &sk_seed, &pk_seed, &mut wots_adrs(), &mut sig);

            let recovered = s.wots_pk_from_sig(&sig, &msg, &pk_seed, &mut wots_adrs());
            assert_eq!(pk, recovered, "{}", p.name);
        }
    }

    /// Recovering with a different message must land somewhere else. If it did
    /// not, the signature would authenticate nothing.
    #[test]
    fn a_different_message_recovers_a_different_key() {
        let p = SHAKE_128S;
        let s = ctx(p);
        let sk_seed = vec![0x11u8; p.n];
        let pk_seed = vec![0x22u8; p.n];
        let msg = vec![0x33u8; p.n];

        let pk = s.wots_pk_gen(&sk_seed, &pk_seed, &mut wots_adrs());
        let mut sig = vec![0u8; p.len() * p.n];
        s.wots_sign(&msg, &sk_seed, &pk_seed, &mut wots_adrs(), &mut sig);

        let mut other = msg.clone();
        other[0] ^= 0x01;
        let recovered = s.wots_pk_from_sig(&sig, &other, &pk_seed, &mut wots_adrs());
        assert_ne!(pk, recovered);
    }

    /// The key pair address must bind a WOTS+ key to its position in the tree,
    /// otherwise a signature valid at one leaf would be valid at every leaf.
    #[test]
    fn key_pair_address_binds_the_key_to_its_leaf() {
        let p = SHAKE_128S;
        let s = ctx(p);
        let sk_seed = vec![0x11u8; p.n];
        let pk_seed = vec![0x22u8; p.n];

        let mut a1 = wots_adrs();
        let mut a2 = wots_adrs();
        a2.set_key_pair(8);

        assert_ne!(
            s.wots_pk_gen(&sk_seed, &pk_seed, &mut a1),
            s.wots_pk_gen(&sk_seed, &pk_seed, &mut a2)
        );
    }

    /// Message digits and checksum digits must move in opposite directions.
    /// This is the property that makes WOTS+ unforgeable, so it deserves a
    /// direct test rather than being left implicit in the round-trip.
    #[test]
    fn checksum_digits_decrease_as_message_digits_increase() {
        let p = SHAKE_128S;
        let s = ctx(p);
        let (len1, len) = (p.len1(), p.len());

        let mut low = vec![0u32; len];
        s.wots_digits(&vec![0x00u8; p.n], &mut low);

        let mut high = vec![0u32; len];
        s.wots_digits(&vec![0xFFu8; p.n], &mut high);

        let csum_low: u32 = low[len1..].iter().sum();
        let csum_high: u32 = high[len1..].iter().sum();
        assert!(
            csum_high < csum_low,
            "all-ones message must have the smaller checksum: {csum_high} vs {csum_low}"
        );
    }

    #[test]
    fn base_w_splits_bytes_into_high_then_low_nibbles() {
        let s = ctx(SHAKE_128S);
        let mut out = [0u32; 4];
        s.base_w(&[0xAB, 0xCD], &mut out);
        assert_eq!(out, [0xA, 0xB, 0xC, 0xD]);
    }

    /// Every message digit is in `[0, w)`, and the checksum cannot overflow the
    /// digits allotted to it.
    #[test]
    fn digits_stay_within_range() {
        for p in [SHAKE_128S, SHAKE_256S] {
            let s = ctx(p);
            let mut digits = vec![0u32; p.len()];
            for fill in [0x00u8, 0x0F, 0xF0, 0xFF, 0x5A] {
                s.wots_digits(&vec![fill; p.n], &mut digits);
                for d in &digits {
                    assert!(*d < p.w(), "{} digit {} out of range", p.name, d);
                }
            }
        }
    }

    /// Confirms the cost model stated in this module's documentation: an
    /// all-zero message forces every chain to be walked the full `w - 1` steps,
    /// which is the worst case for a verifier.
    #[test]
    fn verification_cost_matches_the_predicted_hash_count() {
        let p = SHAKE_128S;
        let s = ctx(p);
        let sk_seed = vec![0x11u8; p.n];
        let pk_seed = vec![0x22u8; p.n];
        // All-zero message digits mean the signer advanced nothing, so the
        // verifier must advance all 15 steps on each of the len1 chains.
        let msg = vec![0x00u8; p.n];

        let mut sig = vec![0u8; p.len() * p.n];
        s.wots_sign(&msg, &sk_seed, &pk_seed, &mut wots_adrs(), &mut sig);

        s.reset_counters();
        let _ = s.wots_pk_from_sig(&sig, &msg, &pk_seed, &mut wots_adrs());
        let c = s.counts();

        let mut digits = vec![0u32; p.len()];
        s.wots_digits(&msg, &mut digits);
        let expected: u32 = digits.iter().map(|d| p.w() - 1 - d).sum();

        assert_eq!(c.f, expected as u64, "one F call per chain step");
        assert_eq!(c.t_l, 1, "one compression of the recovered chain ends");
        assert_eq!(c.prf, 0, "verification must never derive private key material");
    }
}
