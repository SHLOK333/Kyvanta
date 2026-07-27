//! Batch and parallel verification.
//!
//! ## Why there is no algebraic batching
//!
//! For ECDSA or BLS, "batch verification" means something specific: a set of
//! signatures is combined into a single algebraic check that costs far less
//! than verifying each one. That works because those schemes live in a group,
//! and group elements can be summed with random coefficients.
//!
//! SLH-DSA has no group. Verification is a sequence of hash evaluations with
//! strict data dependencies -- each WOTS+ chain step feeds the next, each
//! Merkle node feeds its parent. There is nothing to combine. **No algebraic
//! batch verification of SLH-DSA is possible**, and this is a property of
//! hash-based signatures generally, not a gap in this implementation.
//!
//! That is a genuine negative result, and it matters for a migration proposal:
//! a chain that today amortises signature checking across a block cannot expect
//! to keep doing so.
//!
//! ## What batching does buy
//!
//! Two things, both real but neither algebraic.
//!
//! **Shared midstate.** Every SHA-2 hash in a verification begins with
//! `PK.seed || padding`, one full compression block. Verifying several
//! signatures under the *same* public key lets that block be compressed once
//! instead of once per call. See [`ky_hash::Sha2FastFamily`]. In a blockchain
//! this is worth having: an active account signs many transactions.
//!
//! **Embarrassing parallelism.** Signatures are independent, so verifying `k`
//! of them across `k` cores is a near-linear speedup. Unglamorous, and by far
//! the largest practical win available.
//!
//! These two do *not* compose the way they first appear to. Grouping signatures
//! by key to share one hasher limits the number of parallel tasks to the number
//! of distinct keys, and the setup it saves is a single compression. Specialising
//! per signature is both simpler and faster; see
//! [`verify_batch_parallel_grouped`] for the measured pessimisation.
//!
//! ## Why caching hash inputs does not help
//!
//! It might seem that repeated hash inputs within a verification could be
//! memoised. They cannot, and the reason is structural rather than empirical:
//! every tweakable hash call includes its `ADRS`, and `ADRS` is unique for every
//! call in a verification *by construction* -- that is precisely what the
//! address mechanism exists to guarantee. Two identical inputs would mean two
//! calls at the same tree position, which cannot happen. A memoisation cache
//! would therefore never register a hit, and would only add overhead.

use rayon::prelude::*;
use std::collections::HashMap;

use crate::api::PublicKey;
use crate::{ParamSet, Slhdsa, Verdict};

/// One signature to check.
#[derive(Debug, Clone, Copy)]
pub struct BatchItem<'a> {
    pub msg: &'a [u8],
    pub sig: &'a [u8],
    pub pk: &'a PublicKey,
}

/// Groups items by public key seed, so one specialised hasher serves each key.
///
/// Returns indices rather than clones: signatures are up to 50 KB and copying
/// them to group them would cost more than the grouping saves.
fn group_by_key<'a>(items: &[BatchItem<'a>]) -> HashMap<Vec<u8>, Vec<usize>> {
    let mut groups: HashMap<Vec<u8>, Vec<usize>> = HashMap::new();
    for (i, item) in items.iter().enumerate() {
        groups.entry(item.pk.seed().to_vec()).or_default().push(i);
    }
    groups
}

/// Verifies a batch sequentially, reusing one specialised hasher per key.
///
/// Results are returned in input order.
pub fn verify_batch(params: ParamSet, items: &[BatchItem<'_>]) -> Vec<Verdict> {
    let mut out = vec![Verdict::Invalid(crate::InvalidReason::RootMismatch); items.len()];

    for (seed, indices) in group_by_key(items) {
        let slh = Slhdsa::optimized_for(params, &seed);
        for i in indices {
            out[i] = slh.verify_internal(items[i].msg, items[i].sig, items[i].pk);
        }
    }
    out
}

/// Verifies a batch across a `rayon` thread pool, one task per **key group**.
///
/// Retained to document a mistake rather than because it should be used.
///
/// The intent was to amortise midstate setup across a key's signatures. The
/// flaw is that setup costs exactly *one* compression, against roughly two
/// thousand hashes per verification, so there is nothing worth amortising --
/// while grouping caps the number of parallel tasks at the number of distinct
/// keys. A batch of 64 signatures from 4 senders becomes 4 tasks on a 16-thread
/// machine, and measures more than twice as slow as
/// [`verify_batch_parallel`].
///
/// Two optimisations that each help can combine into one that hurts.
pub fn verify_batch_parallel_grouped(params: ParamSet, items: &[BatchItem<'_>]) -> Vec<Verdict> {
    let groups: Vec<(Vec<u8>, Vec<usize>)> = group_by_key(items).into_iter().collect();

    let results: Vec<(usize, Verdict)> = groups
        .par_iter()
        .flat_map(|(seed, indices)| {
            let slh = Slhdsa::optimized_for(params, seed);
            indices
                .iter()
                .map(|&i| (i, slh.verify_internal(items[i].msg, items[i].sig, items[i].pk)))
                .collect::<Vec<_>>()
        })
        .collect();

    let mut out = vec![Verdict::Invalid(crate::InvalidReason::RootMismatch); items.len()];
    for (i, verdict) in results {
        out[i] = verdict;
    }
    out
}

/// Verifies a batch across a `rayon` thread pool, one task per signature.
///
/// The recommended path. Each task builds its own specialised hasher, which
/// costs a single compression -- negligible against the work of a verification
/// -- so every signature gets the midstate benefit *and* the thread pool stays
/// fully fed regardless of how many distinct keys the batch contains.
pub fn verify_batch_parallel(params: ParamSet, items: &[BatchItem<'_>]) -> Vec<Verdict> {
    items
        .par_iter()
        .map(|item| {
            let slh = Slhdsa::optimized_for(params, item.pk.seed());
            slh.verify_internal(item.msg, item.sig, item.pk)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{SHA2_128F, SHAKE_128F};
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    /// Builds `keys` distinct keys, each signing `per_key` messages.
    fn corpus(
        params: ParamSet,
        keys: usize,
        per_key: usize,
    ) -> (Vec<PublicKey>, Vec<(usize, Vec<u8>, Vec<u8>)>) {
        let slh = Slhdsa::new(params);
        let mut rng = StdRng::seed_from_u64(7);
        let mut pks = Vec::new();
        let mut items = Vec::new();

        for k in 0..keys {
            let (sk, pk) = slh.keygen(&mut rng);
            for j in 0..per_key {
                let msg = format!("message {k}/{j}").into_bytes();
                let sig = slh.sign_internal(&msg, &sk, None);
                items.push((k, msg, sig));
            }
            pks.push(pk);
        }
        (pks, items)
    }

    fn as_batch<'a>(
        pks: &'a [PublicKey],
        items: &'a [(usize, Vec<u8>, Vec<u8>)],
    ) -> Vec<BatchItem<'a>> {
        items
            .iter()
            .map(|(k, msg, sig)| BatchItem {
                msg,
                sig,
                pk: &pks[*k],
            })
            .collect()
    }

    /// Every batch path must agree with one-at-a-time verification. An
    /// optimisation that changes a verdict is not an optimisation.
    #[test]
    fn every_batch_path_agrees_with_sequential_verification() {
        for params in [SHA2_128F, SHAKE_128F] {
            let (pks, items) = corpus(params, 3, 2);
            let batch = as_batch(&pks, &items);

            let slh = Slhdsa::new(params);
            let reference: Vec<Verdict> = batch
                .iter()
                .map(|b| slh.verify_internal(b.msg, b.sig, b.pk))
                .collect();

            assert!(reference.iter().all(|v| v.is_valid()), "{}", params.name);
            assert_eq!(verify_batch(params, &batch), reference, "{}", params.name);
            assert_eq!(
                verify_batch_parallel(params, &batch),
                reference,
                "{}",
                params.name
            );
            assert_eq!(
                verify_batch_parallel_grouped(params, &batch),
                reference,
                "{}",
                params.name
            );
        }
    }

    /// A single bad signature in a batch must fail alone. If batching let one
    /// forgery through on the strength of its neighbours, it would be worse
    /// than useless.
    #[test]
    fn one_invalid_signature_fails_alone() {
        let params = SHA2_128F;
        let (pks, mut items) = corpus(params, 2, 2);
        items[2].2[500] ^= 0xFF;
        let batch = as_batch(&pks, &items);

        for verdicts in [
            verify_batch(params, &batch),
            verify_batch_parallel(params, &batch),
            verify_batch_parallel_grouped(params, &batch),
        ] {
            assert_eq!(verdicts.len(), 4);
            assert!(verdicts[0].is_valid());
            assert!(verdicts[1].is_valid());
            assert!(!verdicts[2].is_valid(), "the tampered signature must fail");
            assert!(verdicts[3].is_valid());
        }
    }

    #[test]
    fn results_stay_in_input_order_when_keys_interleave() {
        let params = SHA2_128F;
        let slh = Slhdsa::new(params);
        let mut rng = StdRng::seed_from_u64(11);
        let (sk_a, pk_a) = slh.keygen(&mut rng);
        let (sk_b, pk_b) = slh.keygen(&mut rng);

        let msg = b"ordering";
        let sig_a = slh.sign_internal(msg, &sk_a, None);
        let mut sig_b = slh.sign_internal(msg, &sk_b, None);
        sig_b[10] ^= 0xFF;

        // Interleaved so grouping necessarily reorders the work.
        let batch = vec![
            BatchItem { msg, sig: &sig_a, pk: &pk_a },
            BatchItem { msg, sig: &sig_b, pk: &pk_b },
            BatchItem { msg, sig: &sig_a, pk: &pk_a },
        ];

        let verdicts = verify_batch_parallel(params, &batch);
        assert!(verdicts[0].is_valid());
        assert!(!verdicts[1].is_valid());
        assert!(verdicts[2].is_valid());
    }

    #[test]
    fn an_empty_batch_is_handled() {
        assert!(verify_batch(SHA2_128F, &[]).is_empty());
        assert!(verify_batch_parallel(SHA2_128F, &[]).is_empty());
    }
}
