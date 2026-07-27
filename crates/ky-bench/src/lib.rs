//! Benchmark harness: ECDSA versus SLH-DSA.
//!
//! Four things are measured, and they are not equally trustworthy:
//!
//! - **Signature and key sizes** are exact and machine-independent. For a
//!   blockchain they are also the most important number, because calldata is
//!   paid for by the byte and replicated to every node forever.
//! - **Hash-operation counts** are exact and machine-independent. They are the
//!   honest basis for the gas model in phase 10, since EVM gas prices discrete
//!   operations rather than seconds.
//! - **Allocation volume** is exact but implementation-specific.
//! - **Wall-clock latency** is none of those things. It varies with CPU,
//!   compiler, and thermal state. It is reported because people expect it, and
//!   because relative ratios within one run are meaningful, but the counts
//!   above are the numbers to reason from.
//!
//! The distinction matters for the eventual write-up: a claim resting on
//! measured hash counts survives being run on someone else's laptop, and a
//! claim resting on microseconds does not.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde::Serialize;

// ---------------------------------------------------------------------------
// Allocation tracking
// ---------------------------------------------------------------------------

static ALLOC_CURRENT: AtomicUsize = AtomicUsize::new(0);
static ALLOC_PEAK: AtomicUsize = AtomicUsize::new(0);
static ALLOC_TOTAL: AtomicUsize = AtomicUsize::new(0);
static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);

/// A pass-through allocator that records volume and high-water mark.
///
/// Install with `#[global_allocator]`. The overhead is two relaxed atomic
/// updates per allocation, which is small but not free -- another reason to
/// treat the latency figures as indicative rather than definitive.
pub struct TrackingAllocator;

unsafe impl GlobalAlloc for TrackingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = System.alloc(layout);
        if !ptr.is_null() {
            let size = layout.size();
            ALLOC_TOTAL.fetch_add(size, Ordering::Relaxed);
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            let cur = ALLOC_CURRENT.fetch_add(size, Ordering::Relaxed) + size;
            ALLOC_PEAK.fetch_max(cur, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        ALLOC_CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
        System.dealloc(ptr, layout)
    }
}

/// Allocation statistics for one measured operation.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct AllocStats {
    /// High-water mark of live heap bytes during the operation.
    pub peak_bytes: usize,
    /// Total bytes requested, including memory freed again immediately.
    pub total_bytes: usize,
    /// Number of allocation calls.
    pub allocations: usize,
}

/// Runs `f` once with allocation counters reset, and reports what it used.
///
/// Single-threaded only: the counters are process-global, so a concurrent
/// allocation elsewhere would be attributed here.
pub fn measure_allocations<T, F: FnOnce() -> T>(f: F) -> (T, AllocStats) {
    ALLOC_CURRENT.store(0, Ordering::SeqCst);
    ALLOC_PEAK.store(0, Ordering::SeqCst);
    ALLOC_TOTAL.store(0, Ordering::SeqCst);
    ALLOC_COUNT.store(0, Ordering::SeqCst);

    let out = f();

    (
        out,
        AllocStats {
            peak_bytes: ALLOC_PEAK.load(Ordering::SeqCst),
            total_bytes: ALLOC_TOTAL.load(Ordering::SeqCst),
            allocations: ALLOC_COUNT.load(Ordering::SeqCst),
        },
    )
}

// ---------------------------------------------------------------------------
// Timing
// ---------------------------------------------------------------------------

/// Latency statistics, in nanoseconds per operation.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct Timing {
    pub iterations: usize,
    pub median_ns: f64,
    pub mean_ns: f64,
    pub min_ns: f64,
    /// Spread as a fraction of the median. Anything above roughly 0.2 means
    /// the machine was noisy and the number should not be quoted precisely.
    pub relative_spread: f64,
}

impl Timing {
    /// Operations per second implied by the median.
    pub fn per_second(&self) -> f64 {
        if self.median_ns > 0.0 {
            1e9 / self.median_ns
        } else {
            f64::INFINITY
        }
    }
}

/// Times `f` adaptively: enough iterations to be stable, few enough that a
/// multi-second operation does not stall the run.
///
/// Reports the median rather than the mean. Timing distributions are
/// right-skewed -- a scheduler preemption can add milliseconds, but nothing
/// can make an operation faster than its true cost -- so the median is the
/// better estimator and the minimum is the closest thing to a floor.
pub fn measure_time<F: FnMut()>(mut f: F, budget: Duration, max_iters: usize) -> Timing {
    // Warm up caches, branch predictors, and any lazy initialization.
    f();

    let mut samples: Vec<f64> = Vec::new();
    let start = Instant::now();
    while samples.len() < max_iters {
        let t0 = Instant::now();
        f();
        samples.push(t0.elapsed().as_nanos() as f64);
        if start.elapsed() >= budget && !samples.is_empty() {
            break;
        }
    }

    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = samples.len();
    let median = if n % 2 == 0 && n > 1 {
        (samples[n / 2 - 1] + samples[n / 2]) / 2.0
    } else {
        samples[n / 2]
    };
    let mean = samples.iter().sum::<f64>() / n as f64;
    let min = samples[0];
    let p95 = samples[((n as f64 * 0.95) as usize).min(n - 1)];

    Timing {
        iterations: n,
        median_ns: median,
        mean_ns: mean,
        min_ns: min,
        relative_spread: if median > 0.0 { (p95 - min) / median } else { 0.0 },
    }
}

// ---------------------------------------------------------------------------
// Report schema
// ---------------------------------------------------------------------------

/// Hash-operation counts for one verification, copied out of the instrumented
/// hash layer.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct HashProfile {
    pub f: u64,
    pub h: u64,
    pub t_l: u64,
    pub prf: u64,
    pub h_msg: u64,
    pub total_tweaks: u64,
    /// SHA-256 compression function applications.
    pub sha256_blocks: u64,
    /// SHA-512 compression function applications.
    pub sha512_blocks: u64,
    /// Keccak-f permutations.
    pub keccak_perms: u64,
    pub total_primitive_ops: u64,
}

impl From<ky_hash::HashCounts> for HashProfile {
    fn from(c: ky_hash::HashCounts) -> Self {
        HashProfile {
            f: c.f,
            h: c.h,
            t_l: c.t_l,
            prf: c.prf,
            h_msg: c.h_msg,
            total_tweaks: c.total_tweaks(),
            sha256_blocks: c.sha256_blocks,
            sha512_blocks: c.sha512_blocks,
            keccak_perms: c.keccak_perms,
            total_primitive_ops: c.total_primitive_ops(),
        }
    }
}

/// Everything measured about one signature scheme.
#[derive(Debug, Clone, Serialize)]
pub struct SchemeMetrics {
    pub name: String,
    /// `"classical"` or `"post-quantum"`.
    pub kind: String,
    /// Claimed NIST security category, where one applies.
    pub category: Option<u8>,
    pub signature_bytes: usize,
    pub public_key_bytes: usize,
    pub secret_key_bytes: usize,
    pub verify: Timing,
    pub sign: Option<Timing>,
    pub verify_allocations: AllocStats,
    pub verify_hashes: Option<HashProfile>,
}

/// The full benchmark report.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub generated_utc: String,
    pub host: HostInfo,
    pub notes: Vec<String>,
    pub schemes: Vec<SchemeMetrics>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostInfo {
    pub os: String,
    pub arch: String,
    pub profile: String,
}

impl HostInfo {
    pub fn detect() -> Self {
        HostInfo {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            profile: if cfg!(debug_assertions) {
                "debug (NOT representative -- rebuild with --release)".to_string()
            } else {
                "release".to_string()
            },
        }
    }
}
