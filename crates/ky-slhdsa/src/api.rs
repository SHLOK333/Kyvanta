//! Key generation, signing, and verification (FIPS 205 sections 9 and 10).
//!
//! ## Internal versus external interfaces
//!
//! FIPS 205 defines two layers. The *internal* functions operate on a message
//! exactly as given. The *external* ones prepend a domain separator and an
//! application context string:
//!
//! ```text
//!     M' = 0x00 || len(ctx) || ctx || M
//! ```
//!
//! Both are exposed here. The internal form is what NIST's test vectors
//! exercise directly, so phase 6 needs it; the external form is what an
//! application should actually use, because the context string prevents a
//! signature produced for one protocol from being replayed into another.
//! Phase 8's transaction simulator uses a context string for exactly that
//! reason.

use ky_hash::{Adrs, AdrsType, MAX_M};
use rand::RngCore;

use crate::error::{Error, InvalidReason, Verdict};
use crate::{ParamSet, Slhdsa};

/// An SLH-DSA public key: `PK.seed || PK.root`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    params: ParamSet,
    bytes: Vec<u8>,
}

impl PublicKey {
    /// Parses a public key from its `2n`-byte encoding.
    pub fn from_bytes(params: ParamSet, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != params.pk_bytes() {
            return Err(Error::PublicKeyLength {
                expected: params.pk_bytes(),
                actual: bytes.len(),
            });
        }
        Ok(PublicKey {
            params,
            bytes: bytes.to_vec(),
        })
    }

    /// The `2n`-byte encoding.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// `PK.seed`, the public randomizer that separates this key from all others.
    pub fn seed(&self) -> &[u8] {
        &self.bytes[..self.params.n]
    }

    /// `PK.root`, the top of the hypertree.
    pub fn root(&self) -> &[u8] {
        &self.bytes[self.params.n..]
    }

    pub fn params(&self) -> &ParamSet {
        &self.params
    }
}

/// An SLH-DSA private key: `SK.seed || SK.prf || PK.seed || PK.root`.
///
/// Note that it embeds the public key. That is not redundancy for convenience:
/// signing needs `PK.root` to compute the message digest, and recomputing it
/// from `SK.seed` would cost a full key generation every time.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretKey {
    params: ParamSet,
    bytes: Vec<u8>,
}

impl SecretKey {
    /// Parses a private key from its `4n`-byte encoding.
    pub fn from_bytes(params: ParamSet, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != params.sk_bytes() {
            return Err(Error::PrivateKeyLength {
                expected: params.sk_bytes(),
                actual: bytes.len(),
            });
        }
        Ok(SecretKey {
            params,
            bytes: bytes.to_vec(),
        })
    }

    /// The `4n`-byte encoding.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// `SK.seed`, from which every WOTS+ and FORS secret is derived.
    pub fn seed(&self) -> &[u8] {
        &self.bytes[..self.params.n]
    }

    /// `SK.prf`, the key for the message randomizer.
    pub fn prf(&self) -> &[u8] {
        &self.bytes[self.params.n..2 * self.params.n]
    }

    pub fn pk_seed(&self) -> &[u8] {
        &self.bytes[2 * self.params.n..3 * self.params.n]
    }

    pub fn pk_root(&self) -> &[u8] {
        &self.bytes[3 * self.params.n..]
    }

    /// The corresponding public key.
    pub fn public_key(&self) -> PublicKey {
        PublicKey {
            params: self.params,
            bytes: self.bytes[2 * self.params.n..].to_vec(),
        }
    }

    pub fn params(&self) -> &ParamSet {
        &self.params
    }
}

// Keep key material out of logs.
impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretKey")
            .field("params", &self.params.name)
            .field("bytes", &"<redacted>")
            .finish()
    }
}

/// The three index fields carved out of a message digest.
pub(crate) struct DigestIndices {
    /// The FORS message part.
    md: Vec<u8>,
    /// Which hypertree bottom-layer tree.
    idx_tree: u64,
    /// Which leaf within that tree.
    idx_leaf: u32,
}

/// Big-endian integer from at most 8 bytes.
fn to_int(bytes: &[u8]) -> u64 {
    debug_assert!(bytes.len() <= 8);
    bytes.iter().fold(0u64, |acc, b| (acc << 8) | *b as u64)
}

/// Low `bits` bits set. Handles `bits == 64`, which `1 << 64` would not.
fn mask(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

impl Slhdsa {
    /// Generates a key pair from explicit seeds (FIPS 205 algorithm 18,
    /// `slh_keygen_internal`).
    ///
    /// Expensive: computing `PK.root` means building an entire top-layer XMSS
    /// tree, which is `2^h'` WOTS+ key generations. At `h' = 9` that is 512 of
    /// them. Run release builds when this is on a hot path.
    pub fn keygen_from_seeds(
        &self,
        sk_seed: &[u8],
        sk_prf: &[u8],
        pk_seed: &[u8],
    ) -> Result<(SecretKey, PublicKey), Error> {
        let p = &self.params;
        for s in [sk_seed, sk_prf, pk_seed] {
            if s.len() != p.n {
                return Err(Error::SeedLength {
                    expected: p.n,
                    actual: s.len(),
                });
            }
        }

        let mut adrs = Adrs::new();
        adrs.set_layer(p.d - 1);
        let root = self.xmss_node(sk_seed, 0, p.h_prime, pk_seed, &mut adrs);

        let mut sk_bytes = Vec::with_capacity(p.sk_bytes());
        sk_bytes.extend_from_slice(sk_seed);
        sk_bytes.extend_from_slice(sk_prf);
        sk_bytes.extend_from_slice(pk_seed);
        sk_bytes.extend_from_slice(root.as_slice());

        let sk = SecretKey {
            params: *p,
            bytes: sk_bytes,
        };
        let pk = sk.public_key();
        Ok((sk, pk))
    }

    /// Generates a key pair from a random source.
    pub fn keygen<R: RngCore>(&self, rng: &mut R) -> (SecretKey, PublicKey) {
        let n = self.params.n;
        let mut buf = vec![0u8; 3 * n];
        rng.fill_bytes(&mut buf);
        self.keygen_from_seeds(&buf[..n], &buf[n..2 * n], &buf[2 * n..])
            .expect("seeds are constructed at the correct length")
    }

    /// Splits a message digest into the FORS message and the two hypertree
    /// indices.
    pub(crate) fn split_digest(&self, digest: &[u8]) -> DigestIndices {
        let p = &self.params;
        let (md_len, tree_len, leaf_len) = (p.md_bytes(), p.tree_idx_bytes(), p.leaf_idx_bytes());
        debug_assert_eq!(md_len + tree_len + leaf_len, p.m);

        let md = digest[..md_len].to_vec();
        let tree_bytes = &digest[md_len..md_len + tree_len];
        let leaf_bytes = &digest[md_len + tree_len..md_len + tree_len + leaf_len];

        DigestIndices {
            md,
            idx_tree: to_int(tree_bytes) & mask(p.h - p.h_prime),
            idx_leaf: (to_int(leaf_bytes) & mask(p.h_prime)) as u32,
        }
    }

    /// Signs a message exactly as given (FIPS 205 algorithm 19,
    /// `slh_sign_internal`).
    ///
    /// `opt_rand` supplies the additional randomness for the message
    /// randomizer. Passing `None` selects the deterministic variant, which uses
    /// `PK.seed` instead. Both are standard-conforming; the hedged form is
    /// preferred in general, but determinism is invaluable for reproducing a
    /// benchmark or a failing test.
    pub fn sign_internal(&self, msg: &[u8], sk: &SecretKey, opt_rand: Option<&[u8]>) -> Vec<u8> {
        let p = &self.params;
        let n = p.n;

        let opt_rand = opt_rand.unwrap_or_else(|| sk.pk_seed());
        let r = self.hasher.prf_msg(sk.prf(), opt_rand, msg);

        let mut digest = [0u8; MAX_M];
        let digest = &mut digest[..p.m];
        self.hasher
            .h_msg(r.as_slice(), sk.pk_seed(), sk.pk_root(), msg, digest);
        let idx = self.split_digest(digest);

        let mut sig = vec![0u8; p.sig_bytes()];
        sig[..n].copy_from_slice(r.as_slice());

        // FORS signs the message digest.
        let mut adrs = Adrs::new();
        adrs.set_tree(idx.idx_tree);
        adrs.set_type(AdrsType::ForsTree);
        adrs.set_key_pair(idx.idx_leaf);

        let fors_end = n + p.fors_sig_bytes();
        self.fors_sign(
            &idx.md,
            sk.seed(),
            sk.pk_seed(),
            &mut adrs,
            &mut sig[n..fors_end],
        );

        // The hypertree signs the FORS public key.
        let mut adrs = Adrs::new();
        adrs.set_tree(idx.idx_tree);
        adrs.set_type(AdrsType::ForsTree);
        adrs.set_key_pair(idx.idx_leaf);
        let pk_fors = self.fors_pk_from_sig(&sig[n..fors_end], &idx.md, sk.pk_seed(), &mut adrs);

        self.ht_sign(
            pk_fors.as_slice(),
            sk.seed(),
            sk.pk_seed(),
            idx.idx_tree,
            idx.idx_leaf,
            &mut sig[fors_end..],
        );

        sig
    }

    /// Verifies a signature over a message exactly as given (FIPS 205
    /// algorithm 20, `slh_verify_internal`).
    ///
    /// Structural checks come first so that a malformed signature is rejected
    /// without doing any hashing at all.
    pub fn verify_internal(&self, msg: &[u8], sig: &[u8], pk: &PublicKey) -> Verdict {
        let p = &self.params;
        let n = p.n;

        if pk.as_bytes().len() != p.pk_bytes() {
            return Verdict::Invalid(InvalidReason::PublicKeyLength {
                expected: p.pk_bytes(),
                actual: pk.as_bytes().len(),
            });
        }
        if sig.len() != p.sig_bytes() {
            return Verdict::Invalid(InvalidReason::SignatureLength {
                expected: p.sig_bytes(),
                actual: sig.len(),
            });
        }

        let r = &sig[..n];
        let fors_end = n + p.fors_sig_bytes();
        let sig_fors = &sig[n..fors_end];
        let sig_ht = &sig[fors_end..];

        let mut digest = [0u8; MAX_M];
        let digest = &mut digest[..p.m];
        self.hasher.h_msg(r, pk.seed(), pk.root(), msg, digest);
        let idx = self.split_digest(digest);

        let mut adrs = Adrs::new();
        adrs.set_tree(idx.idx_tree);
        adrs.set_type(AdrsType::ForsTree);
        adrs.set_key_pair(idx.idx_leaf);
        let pk_fors = self.fors_pk_from_sig(sig_fors, &idx.md, pk.seed(), &mut adrs);

        let root = self.ht_root_from_sig(
            pk_fors.as_slice(),
            sig_ht,
            pk.seed(),
            idx.idx_tree,
            idx.idx_leaf,
        );

        if root.as_slice() == pk.root() {
            Verdict::Valid
        } else {
            Verdict::Invalid(InvalidReason::RootMismatch)
        }
    }

    /// Builds `M' = 0x00 || len(ctx) || ctx || M` for the external interface.
    ///
    /// Returns `None` if the context exceeds the 255-byte limit the encoding
    /// can express.
    fn prepare_external(msg: &[u8], ctx: &[u8]) -> Option<Vec<u8>> {
        if ctx.len() > 255 {
            return None;
        }
        let mut out = Vec::with_capacity(2 + ctx.len() + msg.len());
        out.push(0x00); // domain separator: pure (not pre-hashed) variant
        out.push(ctx.len() as u8);
        out.extend_from_slice(ctx);
        out.extend_from_slice(msg);
        Some(out)
    }

    /// Signs with an application context string (FIPS 205 algorithm 22).
    ///
    /// Returns `None` if `ctx` is longer than 255 bytes.
    pub fn sign(
        &self,
        msg: &[u8],
        ctx: &[u8],
        sk: &SecretKey,
        opt_rand: Option<&[u8]>,
    ) -> Option<Vec<u8>> {
        let m = Self::prepare_external(msg, ctx)?;
        Some(self.sign_internal(&m, sk, opt_rand))
    }

    /// Verifies a signature made with an application context string (FIPS 205
    /// algorithm 24).
    ///
    /// A context longer than 255 bytes cannot correspond to any signature this
    /// implementation would produce, so it is rejected rather than truncated.
    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8], pk: &PublicKey) -> Verdict {
        match Self::prepare_external(msg, ctx) {
            Some(m) => self.verify_internal(&m, sig, pk),
            None => Verdict::Invalid(InvalidReason::RootMismatch),
        }
    }
}

/// Intermediate values from a verification.
///
/// Exposed so that a second implementation -- the Solidity verifier in
/// `contracts/` -- can be compared stage by stage rather than only at the final
/// verdict. A mismatch then points at the stage that broke instead of merely
/// reporting that something did.
#[derive(Debug, Clone)]
pub struct DebugStages {
    /// `H_msg` output, `m` bytes.
    pub digest: Vec<u8>,
    /// The FORS message portion of the digest.
    pub md: Vec<u8>,
    pub idx_tree: u64,
    pub idx_leaf: u32,
    /// The recovered FORS public key, which is what the hypertree signs.
    pub fors_pk: Vec<u8>,
    /// The recomputed hypertree root, which is compared against `PK.root`.
    pub ht_root: Vec<u8>,
}

/// Recomputes a verification, capturing its intermediate values.
///
/// Returns `None` only for structurally malformed input; a signature that is
/// well formed but invalid still produces stages, since the point is to see
/// *where* it diverges.
pub fn debug_stages(
    slh: &Slhdsa,
    msg: &[u8],
    sig: &[u8],
    pk: &PublicKey,
) -> Option<DebugStages> {
    let p = slh.params();
    let n = p.n;
    if sig.len() != p.sig_bytes() || pk.as_bytes().len() != p.pk_bytes() {
        return None;
    }

    let r = &sig[..n];
    let fors_end = n + p.fors_sig_bytes();

    let mut digest = vec![0u8; p.m];
    slh.hasher().h_msg(r, pk.seed(), pk.root(), msg, &mut digest);
    let idx = slh.split_digest(&digest);

    let mut adrs = Adrs::new();
    adrs.set_tree(idx.idx_tree);
    adrs.set_type(AdrsType::ForsTree);
    adrs.set_key_pair(idx.idx_leaf);
    let fors_pk = slh.fors_pk_from_sig(&sig[n..fors_end], &idx.md, pk.seed(), &mut adrs);

    let ht_root = slh.ht_root_from_sig(
        fors_pk.as_slice(),
        &sig[fors_end..],
        pk.seed(),
        idx.idx_tree,
        idx.idx_leaf,
    );

    Some(DebugStages {
        digest,
        md: idx.md,
        idx_tree: idx.idx_tree,
        idx_leaf: idx.idx_leaf,
        fors_pk: fors_pk.as_slice().to_vec(),
        ht_root: ht_root.as_slice().to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use crate::params::{SHAKE_128F, SHA2_128F};
    use crate::{Slhdsa, Verdict};
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    /// The `f` parameter sets keep `h'` small (3), so key generation is 8 WOTS+
    /// keys rather than 512. The `s` sets are covered in release-mode
    /// integration tests instead.
    fn fast_sets() -> [crate::ParamSet; 2] {
        [SHAKE_128F, SHA2_128F]
    }

    #[test]
    fn sign_then_verify_round_trips() {
        for p in fast_sets() {
            let s = Slhdsa::new(p);
            let mut rng = StdRng::seed_from_u64(42);
            let (sk, pk) = s.keygen(&mut rng);

            let msg = b"kyvanta round trip";
            let sig = s.sign_internal(msg, &sk, None);
            assert_eq!(sig.len(), p.sig_bytes(), "{}", p.name);
            assert_eq!(s.verify_internal(msg, &sig, &pk), Verdict::Valid, "{}", p.name);
        }
    }

    #[test]
    fn a_modified_message_does_not_verify() {
        let p = SHAKE_128F;
        let s = Slhdsa::new(p);
        let mut rng = StdRng::seed_from_u64(7);
        let (sk, pk) = s.keygen(&mut rng);

        let sig = s.sign_internal(b"transfer 1 ETH", &sk, None);
        assert!(!s.verify_internal(b"transfer 2 ETH", &sig, &pk).is_valid());
    }

    #[test]
    fn a_signature_from_another_key_does_not_verify() {
        let p = SHAKE_128F;
        let s = Slhdsa::new(p);
        let mut rng = StdRng::seed_from_u64(1);
        let (sk_a, _pk_a) = s.keygen(&mut rng);
        let (_sk_b, pk_b) = s.keygen(&mut rng);

        let msg = b"cross key";
        let sig = s.sign_internal(msg, &sk_a, None);
        assert!(!s.verify_internal(msg, &sig, &pk_b).is_valid());
    }

    #[test]
    fn structural_rejection_happens_before_any_hashing() {
        let p = SHAKE_128F;
        let s = Slhdsa::new(p);
        let mut rng = StdRng::seed_from_u64(3);
        let (_sk, pk) = s.keygen(&mut rng);

        s.reset_counters();
        let v = s.verify_internal(b"m", &vec![0u8; 10], &pk);
        assert!(matches!(
            v.reason(),
            Some(crate::InvalidReason::SignatureLength { .. })
        ));
        assert_eq!(
            s.counts().total_tweaks(),
            0,
            "a wrong-length signature must cost nothing to reject"
        );
    }

    #[test]
    fn deterministic_signing_is_reproducible_and_hedged_is_not() {
        let p = SHAKE_128F;
        let s = Slhdsa::new(p);
        let mut rng = StdRng::seed_from_u64(9);
        let (sk, pk) = s.keygen(&mut rng);
        let msg = b"determinism";

        let a = s.sign_internal(msg, &sk, None);
        let b = s.sign_internal(msg, &sk, None);
        assert_eq!(a, b, "deterministic mode must reproduce byte for byte");

        let c = s.sign_internal(msg, &sk, Some(&vec![0xAAu8; p.n]));
        assert_ne!(a, c, "different randomness must give a different signature");
        assert!(s.verify_internal(msg, &c, &pk).is_valid(), "but still verify");
    }

    #[test]
    fn context_string_is_bound_into_the_signature() {
        let p = SHAKE_128F;
        let s = Slhdsa::new(p);
        let mut rng = StdRng::seed_from_u64(11);
        let (sk, pk) = s.keygen(&mut rng);
        let msg = b"same message";

        let sig = s.sign(msg, b"kyvanta-tx", &sk, None).unwrap();
        assert!(s.verify(msg, b"kyvanta-tx", &sig, &pk).is_valid());
        assert!(
            !s.verify(msg, b"other-protocol", &sig, &pk).is_valid(),
            "a signature must not replay into a different context"
        );
    }

    #[test]
    fn over_long_context_is_refused() {
        let p = SHAKE_128F;
        let s = Slhdsa::new(p);
        let mut rng = StdRng::seed_from_u64(13);
        let (sk, _pk) = s.keygen(&mut rng);
        assert!(s.sign(b"m", &vec![0u8; 256], &sk, None).is_none());
    }

    #[test]
    fn public_key_round_trips_through_its_encoding() {
        let p = SHAKE_128F;
        let s = Slhdsa::new(p);
        let mut rng = StdRng::seed_from_u64(17);
        let (sk, pk) = s.keygen(&mut rng);

        let reparsed = crate::api::PublicKey::from_bytes(p, pk.as_bytes()).unwrap();
        assert_eq!(pk, reparsed);
        assert_eq!(sk.public_key(), pk);
        assert!(crate::api::PublicKey::from_bytes(p, &[0u8; 3]).is_err());
    }

    /// Verification must never touch `PRF`. If it did, a verifier would need
    /// private key material, which would defeat the entire scheme.
    #[test]
    fn verification_never_derives_secrets() {
        let p = SHAKE_128F;
        let s = Slhdsa::new(p);
        let mut rng = StdRng::seed_from_u64(19);
        let (sk, pk) = s.keygen(&mut rng);
        let sig = s.sign_internal(b"m", &sk, None);

        s.reset_counters();
        assert!(s.verify_internal(b"m", &sig, &pk).is_valid());
        assert_eq!(s.counts().prf, 0);
    }
}
