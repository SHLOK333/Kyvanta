# Kyvanta

An Ethereum-compatible post-quantum signature verification layer.

A research prototype exploring how Ethereum could move from ECDSA to hash-based
post-quantum signatures (SPHINCS+ / SLH-DSA), and what that would actually cost.

> **Research question:** can post-quantum signatures become practical for
> blockchain systems without unacceptable increases in transaction cost?

## Status

| Phase | | |
|---|---|---|
| 0 | Workspace scaffold | done |
| 1 | Instrumented hash layer | done |
| 2 | WOTS+ | done |
| 3 | FORS | done |
| 4 | Hypertree + verification | done |
| 5 | Key generation + signing | done |
| 6 | **NIST ACVP correctness gate** | **done** |
| 7 | Baseline benchmarking | done |
| 8 | Ethereum transaction simulator | done |
| 9 | Optimization experiments | done |
| 10 | Precompile simulation + gas model | done |
| 11 | Dashboard, report, migration proposal | pending |
| 12 | Zero-knowledge feasibility (stretch) | pending |

See [`docs/PLAN.md`](docs/PLAN.md) for the full breakdown.

## Correctness

The verifier is validated against **NIST's official ACVP test vectors for
FIPS 205**, not merely against itself:

- `acvp_keygen` — 120 cases, all 12 parameter sets, byte-exact public *and*
  private keys
- `acvp_siggen` — 144 cases, byte-exact signatures across both signature
  interfaces and both deterministic and hedged signing
- `acvp_sigver` — 24 valid signatures accepted, 72 corrupted ones rejected,
  covering all six of NIST's corruption modes (`R`, `SIGFORS`, `SIGHT`,
  modified message, over-length, under-length)

```
cargo test --workspace --release
```

Self-consistency proves nothing here: an implementation that hashes in the
wrong order will sign and verify its own signatures forever while agreeing with
no one. Everything in phases 7 onward depends on this gate having passed.

## Early findings

From `cargo run -p ky-bench --release` (see `results/metrics.json`):

**The cost of post-quantum signing is bandwidth, not computation.**

| | ECDSA (ecrecover) | SLH-DSA-SHA2-128s |
|---|---|---|
| Signature size | 65 B | 7,856 B (**121x**) |
| Verification | 297 us | 376 us |
| Hash calls | — | ~2,159 |

Verification latency lands in the same order of magnitude as ECDSA recovery.
The 121x signature size does not — and on Ethereum, calldata is paid for by the
byte and replicated to every archive node permanently. That is where the real
cost lives, and phase 10 quantifies it in gas.

Two further observations:

- **Parameter choice inverts the usual instinct.** The `s` ("small") sets are
  the right choice for a blockchain: verification is cheaper and signatures are
  less than half the size. Signing is far slower, but signing happens once, off
  chain. The `f` sets optimize the wrong end.
- **The SHA-2 sets run ~6x faster than the SHAKE sets on this host**, almost
  entirely because SHA-NI accelerates SHA-256 while Keccak has no equivalent on
  x86. This is a hardware artifact, not a property of the schemes.

## Block capacity (phase 8)

From `cargo run -p ky-evm --release --example capacity`:

| Scheme | Gas/tx | Size/tx | Tx/block | TPS | Block size |
|---|---|---|---|---|---|
| ECDSA-secp256k1 | 21,000 | 109 B | 1,428 | 119.0 | 152 KB |
| SLH-DSA-SHA2-128s | 147,208 | 7.7 KB | 203 | 16.9 | 1.5 MB |
| SLH-DSA-SHA2-192s | 281,352 | 15.9 KB | 106 | 8.8 | 1.6 MB |
| SLH-DSA-SHA2-256f | 819,720 | 48.8 KB | 36 | 3.0 | 1.7 MB |

At a 30M gas limit, the best post-quantum parameter set gives **14% of
Ethereum's current throughput** — 17 TPS against 119 — while pushing sustained
bandwidth from 12.7 KB/s to 131 KB/s. Fewer transactions, an order of magnitude
more bytes.

Three findings that were not obvious going in:

- **There is no public key recovery.** ECDSA lets `ecrecover` reconstruct the
  sender from the signature, which is why Ethereum transactions omit the public
  key. Hash-based signatures have no such operation, so every post-quantum
  transaction must carry its key. This is structural, and it rules out any
  migration design that assumes the sender is derivable from the signature.
- **The mempool story runs the other way.** Because the key is carried, a node
  identifies the sender with one Keccak hash instead of a full curve recovery,
  so nonce and balance checks run *before* the expensive verification. The
  scheme with 7.8 KB signatures has the **cheaper reject path** for junk
  traffic.
- **Wallets must over-reserve gas.** The gas limit is a signed field, so it must
  be fixed before the signature it pays for exists. A sender has to budget the
  worst case (every byte non-zero at 16 gas); the real cost lands slightly under
  it, and varies between otherwise identical transfers.

The gas figures depend on one modelling decision: Ethereum does not charge
calldata gas for the 65-byte ECDSA signature today, and Kyvanta *does* charge
for post-quantum authentication data. Leaving it free would make a 49 KB
signature cost the same 21,000 gas as a 65-byte one, which is a denial-of-service
vector. `Transaction::auth_data_gas` is exposed separately so phase 10 can price
it both ways rather than burying the assumption.

## Optimization results (phase 9)

From `cargo run -p ky-bench --release --example optimize`:

| Technique | Speedup | Notes |
|---|---|---|
| SHA-2 midstate precomputation | **1.52x** | Removes 49% of compression blocks |
| Parallel, one task per signature | **11–13x** | 16 threads |
| Parallel, one task per *key group* | 5.1x | A pessimisation — see below |
| Algebraic batch verification | — | **Impossible** |
| Hash-input memoisation | — | **Provably useless** |
| Cross-layer parallelism | — | **Unavailable** |

**Midstate precomputation.** Every SHA-2 tweakable hash begins with
`PK.seed || padding`, which is exactly one compression block and constant for
the lifetime of a key. Caching its compressed state removes one of the two
blocks in every `F` call — 1,948 blocks per verification, 49% of the total.
FIPS 205 pads to a block boundary deliberately so implementations can do this.
Output is byte-identical to the reference, which is asserted by test.

It buys 1.52x, not the 1.96x a pure-compression model predicts. Working back
from that, compression is ~70% of verification time; the rest is address
construction, output copying, and call overhead.

**Parallelism is the big win**, and it is unglamorous. Signatures are
independent, so 16 threads give 11–13x.

**Two optimizations that each help can combine into one that hurts.** Grouping
a batch by public key to share one hasher caps the number of parallel tasks at
the number of distinct keys — 64 signatures from 4 senders becomes 4 tasks on a
16-thread machine, and runs 2.6x *slower* than one task per signature. The setup
it was saving is a single compression. `verify_batch_parallel_grouped` is kept
in the codebase to document the mistake.

### The negative results

These matter more for a migration proposal than the wins do:

- **Algebraic batch verification is impossible.** ECDSA and BLS batch because
  their signatures live in a group and can be combined with random coefficients.
  SLH-DSA verification is a chain of hash evaluations with strict data
  dependencies; there is no algebraic structure to exploit. This is a property
  of hash-based signatures, not of this implementation. A chain that today
  amortizes signature checking across a block cannot expect to keep doing so.
- **Hash-input memoization is provably useless.** Every tweakable hash call
  includes its `ADRS`, which is unique per call by construction — that is
  exactly what the address mechanism guarantees. A cache would never hit.
- **Hypertree layers cannot be parallelized.** Each layer's recomputed root is
  the message the layer above signs. Parallelism exists within a layer and
  across signatures, never between layers.

## Gas on Ethereum (phase 10)

There is a **working SLH-DSA verifier written in Solidity**
(`contracts/src/SlhDsaSha2128s.sol`). It runs the real FIPS 205 algorithm in the
EVM and is tested against a signature produced by the Rust implementation, which
is itself validated against NIST's vectors — so a Solidity bug cannot hide
behind a matching Rust bug. The execution figure below is **measured with
`gasleft()`, not modelled**.

| Path | Gas | vs ECDSA | Tx/block |
|---|---|---|---|
| ECDSA (`ecrecover`, today) | 21,000 | 1x | 1,428 |
| Post-quantum, in EVM | **2,303,968** | 109x | 13 |
| Post-quantum, precompile | **253,252** | 12x | 118 |

Run it: `cd contracts && forge test -vv`, then
`cargo run -p ky-bench --release --example gas_model`.

### What the numbers say

**In-EVM verification is 89% overhead.** It costs 978 gas per hash call against
a nominal 108 for the SHA-256 precompile at that input size. The difference is
memory writes, `staticcall` framing, and loop control — not hashing. A native
precompile removes essentially all of it, and is **9.1x cheaper**.

**Calldata is the floor.** Of the 253k gas a precompile would cost, 126k is
calldata for the signature. Price verification at *zero* and a post-quantum
transfer still costs 147,208 gas — 7x an ECDSA transfer, 203 per block. No
amount of verification cleverness gets past that, because the signature still
has to be transmitted and stored by every node forever. **Reducing it needs a
smaller signature or a different place to put it, not a faster verifier.**

**The EVM forces the parameter set.** There is a SHA-256 precompile at `0x02`
but none for SHAKE256, so the SHAKE sets would need Keccak-f implemented in
Solidity — thousands of gas per permutation against ~100 for a precompiled
SHA-256 call. The choice is made by what the EVM already provides.

**Phase 9's best optimization is unavailable on-chain.** Midstate precomputation
needs access to SHA-256's intermediate state, and the precompile exposes none.
An implementation wanting that saving in the EVM would have to implement the
compression function itself and lose far more than it gained.

### Precompile cost by parameter set

| Parameter set | Blocks | Execution | Calldata | Total | Tx/block |
|---|---|---|---|---|---|
| SLH-DSA-SHA2-128s | 4,416 | 106k | 126k | **253k** | 118 |
| SLH-DSA-SHA2-192s | 6,481 | 156k | 260k | 437k | 68 |
| SLH-DSA-SHA2-256s | 9,021 | 217k | 478k | 715k | 41 |
| SLH-DSA-SHA2-128f | 12,282 | 295k | 274k | 590k | 50 |
| SLH-DSA-SHA2-256f | 18,214 | 437k | 799k | 1.26M | 23 |

Modelled by pricing each SHA-256 compression at Ethereum's own published rate
for the `0x02` precompile: 12 gas per 32-byte word, so 24 per 64-byte block.

### Reading the numbers honestly

- **Signature sizes and hash-operation counts are exact** and identical on any
  machine. Reason from these.
- **Latencies are indicative only.** The ECDSA baseline uses the pure-Rust
  `k256` crate; production Ethereum clients use `libsecp256k1`, which is
  substantially faster. The ECDSA column is therefore *pessimistic*, and the
  latency ratios above **understate** the real gap.

## Layout

```
crates/
  ky-hash      Tweakable hashes, ADRS encoding, instrumentation counters
  ky-slhdsa    WOTS+, FORS, XMSS, hypertree, keygen/sign/verify
  ky-evm       Ethereum-like transactions and state machine  (phase 8)
  ky-bench     Benchmark harness and metrics collection
  ky-cli       Developer command line
contracts/     Foundry project for on-chain gas measurement   (phase 10)
vectors/       NIST ACVP test vectors (subset)
scripts/       Vector extraction
docs/          Plan, research report, migration proposal
```

## Design decisions

**Rust, implemented from scratch rather than bound to liboqs.** Instrumentation
is the deliverable: the project needs exact hash-invocation counts, tree
traversal traces, and swappable caching and batching strategies. None of that
is reachable through an FFI boundary into a reference implementation.
Correctness is established against NIST's vectors instead.

**FIPS 205 (SLH-DSA), not SPHINCS+ v3.1.** SPHINCS+ was standardized as
FIPS 205 in August 2024. Targeting the standard gives access to official test
vectors, and a migration proposal citing a superseded draft would be a weaker
artifact.

## Reproducing

```bash
cargo test --workspace --release          # includes the NIST vectors
cargo run -p ky-bench --release           # writes results/metrics.json
cargo run -p ky-bench --release -- --quick  # skips slow `s`-set signing
```

Vectors were extracted from
[usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server) with
`scripts/extract_vectors.py`. The upstream files total 68 MB; the committed
subset keeps every parameter set and interface while storing expected
signatures as SHA-256 digests, since they are outputs rather than inputs.

## License

MIT OR Apache-2.0
