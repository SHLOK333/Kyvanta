//! # ky-slhdsa
//!
//! SLH-DSA -- the FIPS 205 standardization of SPHINCS+ -- implemented over an
//! instrumented hash layer.
//!
//! ## Why implement it rather than bind to liboqs
//!
//! Kyvanta's research question is about *cost*, not about whether the
//! scheme works. Answering it requires counting hash invocations per signature
//! region, swapping in caching and batching strategies, and parallelizing
//! specific subtrees. None of that is reachable through an FFI boundary into a
//! reference implementation. Correctness is instead established the way it
//! should be: against NIST's own test vectors (see phase 6).
//!
//! ## Structure of the scheme
//!
//! SLH-DSA is three constructions stacked on each other, and its cost profile
//! only makes sense once you see the stack:
//!
//! ```text
//!   message
//!      |  H_msg  ->  (md, idx_tree, idx_leaf)
//!      v
//!   FORS          k few-time trees of height a, signing md
//!      |  root
//!      v
//!   WOTS+         a one-time signature over the FORS root
//!      |
//!      v
//!   XMSS tree     height h', authenticating that WOTS+ key
//!      |  root                                          |
//!      v                                                | repeated
//!   WOTS+ at the next layer up                          | d times
//!      ...                                              |
//!      v                                                v
//!   PK.root       the public key
//! ```
//!
//! Verification walks that picture bottom to top, recomputing each root from
//! the signature and checking the final one against the public key. It never
//! calls `PRF`, which is why verifying is far cheaper than signing.
//!
//! ## Naming
//!
//! FIPS 205 function names are preserved (`wots_pk_from_sig`, `fors_node`,
//! `ht_verify`, ...) so that the code can be read side by side with the
//! standard. This is a research prototype; traceability to the spec matters
//! more than idiomatic renaming.

pub mod api;
pub mod batch;
pub mod error;
pub mod fors;
pub mod hypertree;
pub mod params;
pub mod wots;

pub use api::{debug_stages, DebugStages, PublicKey, SecretKey};
pub use error::{Error, InvalidReason, Verdict};
pub use params::{Family, ParamSet, ALL};

use ky_hash::{HashCounts, TweakableHash};

/// Largest `len` (number of WOTS+ chains) across all parameter sets, at `n = 32`.
pub(crate) const MAX_LEN: usize = 67;

/// Largest `k` (number of FORS trees) across all parameter sets.
pub(crate) const MAX_K: usize = 35;

/// An SLH-DSA instance: a parameter set bound to its tweakable hash family.
///
/// Holds the instrumentation counter, so a single instance accumulates
/// statistics across every operation performed with it. Call
/// [`Slhdsa::reset_counters`] between measurements.
pub struct Slhdsa {
    params: ParamSet,
    hasher: Box<dyn TweakableHash>,
}

impl Slhdsa {
    /// Builds an instance for the given parameter set.
    pub fn new(params: ParamSet) -> Self {
        let hasher = params.hasher();
        Slhdsa { params, hasher }
    }

    /// Builds an instance specialised for one `PK.seed`.
    ///
    /// For the SHA-2 parameter sets this precomputes the compression of the
    /// constant `PK.seed || padding` prefix that begins every tweakable hash,
    /// removing one compression block from each of the roughly two thousand
    /// hash calls in a verification. Costs one compression to set up.
    ///
    /// For the SHAKE sets it is identical to [`Slhdsa::new`]. A sponge absorbs
    /// at a 136-byte rate and the prefix does not reach a rate boundary, so
    /// there is no permutation to hoist. That asymmetry is a finding in its own
    /// right, not an omission.
    ///
    /// Output is unchanged either way -- see the equivalence tests in
    /// `ky_hash::sha2_fast`.
    pub fn optimized_for(params: ParamSet, pk_seed: &[u8]) -> Self {
        let hasher: Box<dyn TweakableHash> = match params.family {
            params::Family::Sha2 => Box::new(ky_hash::Sha2FastFamily::new(
                params.n,
                params.m,
                pk_seed,
            )),
            params::Family::Shake => Box::new(ky_hash::ShakeFamily::new(params.n, params.m)),
        };
        Slhdsa { params, hasher }
    }

    /// Builds an instance by parameter set name, e.g. `"SLH-DSA-SHA2-128s"`.
    pub fn by_name(name: &str) -> Option<Self> {
        ParamSet::by_name(name).map(|p| Slhdsa::new(*p))
    }

    /// The parameter set in use.
    #[inline]
    pub fn params(&self) -> &ParamSet {
        &self.params
    }

    /// The underlying tweakable hash family.
    #[inline]
    pub fn hasher(&self) -> &dyn TweakableHash {
        self.hasher.as_ref()
    }

    /// Current instrumentation reading.
    pub fn counts(&self) -> HashCounts {
        self.hasher.counter().snapshot()
    }

    /// Zeroes the instrumentation counters.
    pub fn reset_counters(&self) {
        self.hasher.counter().reset();
    }
}

impl std::fmt::Debug for Slhdsa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Slhdsa")
            .field("params", &self.params.name)
            .finish()
    }
}
