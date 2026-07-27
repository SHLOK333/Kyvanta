//! Instrumentation for the tweakable hash layer.
//!
//! Wall-clock timings tell you that SLH-DSA verification is slow. They do not
//! tell you *where* the work goes, and they vary with machine, compiler, and
//! thermal state. Hash-operation counts are exact, deterministic, and portable
//! -- and for a hash-based signature scheme they are very nearly a complete
//! cost model.
//!
//! This module is what makes Phase 9's optimization work measurable and
//! Phase 10's gas model defensible: EVM gas is priced in discrete operations,
//! so a count of block compressions maps far more directly onto gas than a
//! microsecond figure ever could.

use std::sync::atomic::{AtomicU64, Ordering};

/// The underlying primitive that a tweakable hash was built from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Primitive {
    Sha256,
    Sha512,
    Shake256,
}

impl Primitive {
    /// Block size in bytes of the underlying compression/permutation.
    ///
    /// For SHAKE256 this is the sponge *rate* (1600 bits of state minus twice
    /// the 256-bit capacity), which is what governs how many Keccak-f
    /// permutations an absorb or squeeze of a given length costs.
    pub const fn block_size(self) -> usize {
        match self {
            Primitive::Sha256 => 64,
            Primitive::Sha512 => 128,
            Primitive::Shake256 => 136,
        }
    }

    /// Number of compression-function or permutation applications required to
    /// hash `input_len` bytes into `output_len` bytes.
    ///
    /// Merkle-Damgard constructions append a length encoding plus at least one
    /// padding byte, and produce their whole output from the final state.
    /// Sponges pad to a rate boundary on absorb and pay one permutation per
    /// rate-sized chunk of squeezed output.
    pub const fn blocks_for(self, input_len: usize, output_len: usize) -> u64 {
        match self {
            // 8-byte length field + 1 padding byte, rounded up to a block.
            Primitive::Sha256 => ((input_len + 9 + 63) / 64) as u64,
            // 16-byte length field + 1 padding byte.
            Primitive::Sha512 => ((input_len + 17 + 127) / 128) as u64,
            Primitive::Shake256 => {
                // Absorb always consumes at least one permutation, since pad10*1
                // guarantees a final partial block exists.
                let absorb = (input_len / 136 + 1) as u64;
                let squeeze = ((output_len + 135) / 136) as u64;
                // The first squeeze block comes out of the permutation that
                // closed the absorb phase.
                absorb + squeeze.saturating_sub(1)
            }
        }
    }
}

/// Which tweakable hash was invoked. These are the six functions defined in
/// FIPS 205 section 11.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tweak {
    /// Single-block chaining hash, used inside WOTS+ chains and FORS leaves.
    F,
    /// Two-block compression, used for internal Merkle nodes.
    H,
    /// Variable-length compression of `len` blocks, used for WOTS+ public key
    /// and FORS root compression.
    Tl,
    /// Secret key element derivation.
    Prf,
    /// Message randomizer derivation.
    PrfMsg,
    /// Message digest.
    HMsg,
}

/// Live counters. Uses relaxed atomics so that Phase 9's `rayon`-parallel
/// verifier can share one counter across threads; the ordering does not matter
/// because we only ever read totals after all work has joined.
#[derive(Debug, Default)]
pub struct HashCounter {
    f: AtomicU64,
    h: AtomicU64,
    t_l: AtomicU64,
    prf: AtomicU64,
    prf_msg: AtomicU64,
    h_msg: AtomicU64,
    sha256_blocks: AtomicU64,
    sha512_blocks: AtomicU64,
    keccak_perms: AtomicU64,
    input_bytes: AtomicU64,
    saved_blocks: AtomicU64,
}

impl HashCounter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one tweakable hash invocation and the primitive work it implied.
    #[inline]
    pub fn record(&self, tweak: Tweak, prim: Primitive, input_len: usize, output_len: usize) {
        let slot = match tweak {
            Tweak::F => &self.f,
            Tweak::H => &self.h,
            Tweak::Tl => &self.t_l,
            Tweak::Prf => &self.prf,
            Tweak::PrfMsg => &self.prf_msg,
            Tweak::HMsg => &self.h_msg,
        };
        slot.fetch_add(1, Ordering::Relaxed);

        let blocks = prim.blocks_for(input_len, output_len);
        let prim_slot = match prim {
            Primitive::Sha256 => &self.sha256_blocks,
            Primitive::Sha512 => &self.sha512_blocks,
            Primitive::Shake256 => &self.keccak_perms,
        };
        prim_slot.fetch_add(blocks, Ordering::Relaxed);
        self.input_bytes.fetch_add(input_len as u64, Ordering::Relaxed);
    }

    /// Records primitive work that is not itself a distinct tweakable hash
    /// call.
    ///
    /// The SHA-2 family builds `H_msg` from an inner hash plus an MGF1
    /// expansion, and `PRF_msg` from HMAC, which is two hash invocations. Those
    /// are one *tweak* each but several *primitive* applications, and the gas
    /// model in Phase 10 needs the latter.
    #[inline]
    pub fn record_extra(&self, prim: Primitive, input_len: usize, output_len: usize) {
        let blocks = prim.blocks_for(input_len, output_len);
        let prim_slot = match prim {
            Primitive::Sha256 => &self.sha256_blocks,
            Primitive::Sha512 => &self.sha512_blocks,
            Primitive::Shake256 => &self.keccak_perms,
        };
        prim_slot.fetch_add(blocks, Ordering::Relaxed);
        self.input_bytes.fetch_add(input_len as u64, Ordering::Relaxed);
    }

    /// Records compression blocks avoided by an optimisation.
    ///
    /// Optimised families still report their *reference* cost through
    /// [`HashCounter::record`], so that hash-operation figures stay comparable
    /// across implementations and the phase 10 gas model does not silently
    /// change meaning when a faster verifier is swapped in. The work actually
    /// skipped is tracked here instead, which makes the saving explicit rather
    /// than inferred from a wall-clock difference.
    #[inline]
    pub fn record_saved_blocks(&self, _prim: Primitive, blocks: u64) {
        self.saved_blocks.fetch_add(blocks, Ordering::Relaxed);
    }

    /// Resets every counter to zero.
    pub fn reset(&self) {
        for slot in [
            &self.f,
            &self.h,
            &self.t_l,
            &self.prf,
            &self.prf_msg,
            &self.h_msg,
            &self.sha256_blocks,
            &self.sha512_blocks,
            &self.keccak_perms,
            &self.input_bytes,
            &self.saved_blocks,
        ] {
            slot.store(0, Ordering::Relaxed);
        }
    }

    /// Takes a consistent-enough snapshot. Only call this once all concurrent
    /// work has been joined.
    pub fn snapshot(&self) -> HashCounts {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        HashCounts {
            f: g(&self.f),
            h: g(&self.h),
            t_l: g(&self.t_l),
            prf: g(&self.prf),
            prf_msg: g(&self.prf_msg),
            h_msg: g(&self.h_msg),
            sha256_blocks: g(&self.sha256_blocks),
            sha512_blocks: g(&self.sha512_blocks),
            keccak_perms: g(&self.keccak_perms),
            input_bytes: g(&self.input_bytes),
            saved_blocks: g(&self.saved_blocks),
        }
    }
}

/// An immutable reading of the counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HashCounts {
    pub f: u64,
    pub h: u64,
    pub t_l: u64,
    pub prf: u64,
    pub prf_msg: u64,
    pub h_msg: u64,
    pub sha256_blocks: u64,
    pub sha512_blocks: u64,
    pub keccak_perms: u64,
    pub input_bytes: u64,
    /// Compression blocks skipped by an optimisation. Zero for the reference
    /// implementations; see [`HashCounter::record_saved_blocks`].
    pub saved_blocks: u64,
}

impl HashCounts {
    /// Total tweakable hash invocations, regardless of kind.
    pub fn total_tweaks(&self) -> u64 {
        self.f + self.h + self.t_l + self.prf + self.prf_msg + self.h_msg
    }

    /// Total primitive applications across all underlying constructions.
    ///
    /// Summing SHA-256 blocks with Keccak permutations is only meaningful
    /// within a single parameter set, since a parameter set never mixes the
    /// two families. Across families, compare like with like.
    pub fn total_primitive_ops(&self) -> u64 {
        self.sha256_blocks + self.sha512_blocks + self.keccak_perms
    }

    /// Difference between two readings, for measuring a single operation
    /// against a shared counter.
    pub fn delta(&self, earlier: &HashCounts) -> HashCounts {
        HashCounts {
            f: self.f - earlier.f,
            h: self.h - earlier.h,
            t_l: self.t_l - earlier.t_l,
            prf: self.prf - earlier.prf,
            prf_msg: self.prf_msg - earlier.prf_msg,
            h_msg: self.h_msg - earlier.h_msg,
            sha256_blocks: self.sha256_blocks - earlier.sha256_blocks,
            sha512_blocks: self.sha512_blocks - earlier.sha512_blocks,
            keccak_perms: self.keccak_perms - earlier.keccak_perms,
            input_bytes: self.input_bytes - earlier.input_bytes,
            saved_blocks: self.saved_blocks - earlier.saved_blocks,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_block_accounting_matches_merkle_damgard_padding() {
        // 55 bytes leaves exactly room for the 0x80 byte and 8-byte length.
        assert_eq!(Primitive::Sha256.blocks_for(55, 32), 1);
        // 56 bytes forces the length encoding into a second block.
        assert_eq!(Primitive::Sha256.blocks_for(56, 32), 2);
        assert_eq!(Primitive::Sha256.blocks_for(0, 32), 1);
        assert_eq!(Primitive::Sha256.blocks_for(64, 32), 2);
    }

    #[test]
    fn sha512_block_accounting_matches_its_wider_length_field() {
        assert_eq!(Primitive::Sha512.blocks_for(111, 64), 1);
        assert_eq!(Primitive::Sha512.blocks_for(112, 64), 2);
    }

    #[test]
    fn shake256_accounting_follows_the_sponge_rate() {
        // Short absorb, short squeeze: one permutation covers both.
        assert_eq!(Primitive::Shake256.blocks_for(32, 32), 1);
        // pad10*1 means a full rate block still needs a second absorb block.
        assert_eq!(Primitive::Shake256.blocks_for(136, 32), 2);
        // Squeezing beyond the rate costs an extra permutation per block.
        assert_eq!(Primitive::Shake256.blocks_for(32, 137), 2);
    }

    #[test]
    fn counter_separates_tweaks_from_primitive_work() {
        let c = HashCounter::new();
        c.record(Tweak::F, Primitive::Sha256, 96, 32);
        c.record(Tweak::F, Primitive::Sha256, 96, 32);
        c.record(Tweak::H, Primitive::Sha256, 128, 32);

        let s = c.snapshot();
        assert_eq!(s.f, 2);
        assert_eq!(s.h, 1);
        assert_eq!(s.total_tweaks(), 3);
        // 96 bytes -> 2 blocks each; 128 bytes -> 3 blocks.
        assert_eq!(s.sha256_blocks, 2 + 2 + 3);
        assert_eq!(s.input_bytes, 96 + 96 + 128);
    }

    #[test]
    fn delta_isolates_a_single_operation() {
        let c = HashCounter::new();
        c.record(Tweak::F, Primitive::Sha256, 96, 32);
        let before = c.snapshot();
        c.record(Tweak::H, Primitive::Sha256, 128, 32);
        let after = c.snapshot();

        let d = after.delta(&before);
        assert_eq!(d.f, 0);
        assert_eq!(d.h, 1);
    }
}
