# Kyvanta — Implementation Plan

> An Ethereum-compatible post-quantum signature verification layer.
> Research prototype. Rust core, Foundry for on-chain gas measurement.

## Framing decisions

| Decision | Choice | Rationale |
|---|---|---|
| Language | Rust | Memory safety, `criterion` benchmarking, `rayon` for the parallelism experiments, first-class WASM target for the dashboard. |
| Crypto source | From-scratch implementation | Instrumentation is a deliverable. We need exact hash-call counts, tree-traversal traces, and swappable strategies. liboqs is opaque behind FFI and needs CMake/MSVC on Windows. |
| Spec target | **FIPS 205 (SLH-DSA)** | SPHINCS+ was standardized as FIPS 205 in Aug 2024. Gives us official NIST KAT vectors as a correctness anchor. A migration proposal citing a superseded draft is a weaker artifact. |
| Correctness gate | KAT vectors before any optimization | Optimizing an incorrect verifier is worthless. Phase 6 blocks phases 7+. |

Throughout, "SPHINCS+" and "SLH-DSA" refer to the same construction; we use the
FIPS 205 names for parameters and functions.

## Crate layout

```
crates/
  ky-hash      Tweakable hash functions, ADRS encoding, instrumentation counters
  ky-slhdsa    WOTS+, FORS, XMSS, hypertree, keygen/sign/verify
  ky-evm       Ethereum-like transaction format, state machine, mempool
  ky-bench     Criterion benchmarks + metrics harness emitting JSON
  ky-cli       Developer entry point: keygen, sign, verify, bench, report
contracts/     Foundry project: on-chain verifier + gas measurement
vectors/       NIST ACVP / KAT test vectors
web/           Generated performance dashboard
docs/          Plan, research report, migration proposal
```

## Phases

Each phase has an explicit exit criterion. A phase is not "done" until its
criterion is demonstrated, not merely until code compiles.

### Phase 0 — Scaffold
- [x] Cargo workspace, git repo, directory structure
- [x] Shared dependency baseline, lint configuration
- **Exit:** `cargo build --workspace` succeeds.

### Phase 1 — Hash layer (`ky-hash`)
- [x] `Adrs` address struct: 32-byte form + 22-byte compressed form for SHA-2
- [x] Address type tags: `WotsHash`, `WotsPk`, `Tree`, `ForsTree`, `ForsRoots`, `WotsPrf`, `ForsPrf`
- [x] `HashFamily` trait: `f`, `h`, `t_l`, `prf`, `prf_msg`, `h_msg`
- [x] SHAKE256 family (all security categories)
- [x] SHA-2 family (SHA-256 for cat 1; SHA-512 for cat 3/5 in `H`/`T_l`/`H_msg`)
- [x] MGF1 and HMAC helpers
- [x] `HashCounter`: per-primitive invocation counts + bytes compressed
- **Exit:** Counter observes a non-zero, plausible call profile on a smoke test.

### Phase 2 — WOTS+ (`ky-slhdsa`)
- [x] Parameter sets: all 12 (SHA2/SHAKE x 128/192/256 x s/f)
- [x] `chain()` — the base hash chain
- [x] `base_w()` — message to base-w digits
- [x] Checksum computation
- [x] `wots_pk_from_sig()` — the verification-side primitive
- **Exit:** Round-trip `wots_sign` -> `wots_pk_from_sig` reproduces the public key.

### Phase 3 — FORS
- [x] `fors_sk_gen`, `fors_node`
- [x] `fors_pk_from_sig()`
- [x] Index extraction: `md` -> k indices of a bits each
- **Exit:** Round-trip sign -> pk_from_sig reproduces the FORS root.

### Phase 4 — Hypertree + full verify
- [x] `xmss_pk_from_sig()` — auth path walk
- [x] `ht_verify()` — d-layer traversal
- [x] Digest split: `md`, `idx_tree`, `idx_leaf`
- [x] `verify(msg, pk, sig) -> Valid | Invalid(reason)`
- [x] Structural signature parsing with length validation
- **Exit:** A signature produced by Phase 5 verifies; a mutated one does not.

### Phase 5 — Keygen + sign
- [x] `slh_keygen`, `xmss_sign`, `ht_sign`, `slh_sign` (hedged + deterministic)
- **Exit:** Self-consistent sign/verify round-trip across all parameter sets.

### Phase 6 — Correctness gate  **[blocks all later phases]**
- [x] Import NIST ACVP KAT vectors into `vectors/`
- [x] KAT runner: every parameter set, sign + verify
- [x] Negative tests: bit-flip in each signature region, truncation, over-length,
      wrong public key, message substitution — supplied by NIST's own sigVer
      vectors, which corrupt a *named* region (`R`, `SIGFORS`, `SIGHT`) and so
      catch a verifier that skips a stage
- [ ] Property tests: randomized message/key round-trips (currently fixed-seed
      round-trips only)
- [ ] Fuzz targets for the signature parser
- **Exit:** All KAT vectors pass. Every negative test returns `Invalid`.
  **Met** for the KAT and negative criteria; the two unchecked items are
  hardening beyond the gate, deferred rather than done.

### Phase 7 — Baseline benchmarking (`ky-bench`)
- [x] ECDSA secp256k1 baseline (`k256`): verify latency, sig size, recovery cost
- [x] SLH-DSA: verify latency per parameter set
- [x] Hash-operation counts (from Phase 1 instrumentation)
- [x] Per-verification memory: heap allocation volume and high-water mark via a
      tracking global allocator. Note this is *heap* usage, not process RSS —
      the verifier keeps its working set in stack buffers, so the two differ.
- [x] Structured JSON output for the dashboard
- **Exit:** A reproducible `metrics.json` comparing ECDSA against 12 SLH-DSA sets.

### Phase 8 — Ethereum transaction simulator (`ky-evm`)
- [x] PQ transaction type. Built as `{receiver, amount, nonce, param_set,
      public_key, sig}`: the sender is *derived* from the carried public key
      rather than stated, as Ethereum derives it from the recovered key. Stating
      it would add 20 bytes and a consistency check that can only ever fail.
      The public key must be carried because hash-based signatures have no
      recovery operation.
- [x] Keccak-256 signing hash over canonical encoding
- [x] Account state: balances, nonces
- [x] State transition with nonce/balance/signature validation
- [x] Mempool that rejects invalid signatures
- [x] Block builder + throughput measurement
- **Exit:** A block of PQ transactions applies correctly; tampered transactions
  are rejected with a specific reason. **Met** -- 43 tests in `ky-evm`, plus
  `cargo run -p ky-evm --release --example capacity` for the capacity table.
- Note: the mempool validates against committed state, so it does not queue a
  sender's second nonce. Deliberate: pending-nonce tracking changes which
  transactions are admitted, not what admitting one costs.

### Phase 9 — Optimization experiments
Each experiment measured against the Phase 7 baseline, correctness re-verified.
- [x] **Batch verification** — measured. Algebraic batching is *impossible* for
      hash-based signatures: no group structure to combine. Only per-key
      midstate sharing and cross-signature parallelism are available.
- [x] **Hash-input caching** — analysed and rejected. `ADRS` is unique per call
      by construction, so a memoisation cache provably never hits.
- [x] **WOTS chain precomputation** — the SHA-2 midstate after the
      `PK.seed || padding` prefix. **1.52x**, removing 49% of compression blocks.
      Byte-identical output, asserted by test.
- [x] **Parallel verification** — `rayon` across signatures: **11-13x** on 16
      threads. Cross-layer parallelism is unavailable (layers are sequential).
- [x] **Memory-access restructuring** — found by measurement rather than by
      design: the first optimised family heap-allocated a slice list per hash
      call, ~2,000 allocations per verification, holding the gain to 1.11x.
      Moving it to the stack recovered 1.52x.
- **Exit:** A table of speedup vs. baseline per technique, with an honest account
  of which ones did not help. **Met** — see the README table and
  `cargo run -p ky-bench --release --example optimize`. Three techniques are
  reported as not working, two of them provably so.
- Finding worth carrying into phase 10: grouping a batch by public key to share
  a hasher is a *pessimisation*, since it caps parallel tasks at the number of
  distinct keys while saving only a single compression.

### Phase 10 — Precompile simulation + gas model
- [x] Solidity SLH-DSA verifier in Foundry, measuring **real** EVM gas.
      `contracts/src/SlhDsaSha2128s.sol` runs the full FIPS 205 algorithm and is
      tested against a Rust-produced signature, so a Solidity bug cannot hide
      behind a matching Rust bug. Measured: 2,156,760 execution gas.
- [x] Gas model for a hypothetical native `SPHINCS_VERIFY` precompile, priced
      from the measured hash-op count against the 0x02 precompile's own rate of
      12 gas per word. Modelled: 253,252 gas all-in, 9.1x cheaper than in-EVM.
- [x] Calldata cost analysis — 126k gas at 128s, which is 50% of the precompile
      path and the irreducible floor.
- [x] Comparison: in-EVM vs. precompile vs. current ECDSA `ecrecover`.
- **Exit:** A defensible gas figure for each path and a block-capacity estimate.
  **Met** — 21,000 / 2,303,968 / 253,252 gas, giving 1,428 / 13 / 118
  transactions per 30M block.

Findings worth carrying into the migration proposal:
- **In-EVM verification is 89% overhead**: 978 gas per hash call against a
  nominal 108 for the precompile at that size. The cost is memory writes,
  staticcall framing, and loop control, not hashing.
- **Calldata is the floor.** Priced at zero execution, a post-quantum transfer
  still costs 147,208 gas (7x ECDSA, 203 per block). Reducing it needs a smaller
  signature or somewhere else to put it, not a faster verifier.
- **The EVM forces the parameter set**: there is a SHA-256 precompile but no
  SHAKE256 one, so the SHAKE sets would need Keccak-f in Solidity.
- **Phase 9's midstate optimisation is unavailable on-chain**, because the
  precompile exposes no intermediate state.

### Phase 11 — Reporting
- [x] Performance dashboard — self-contained HTML, generated by
      `scripts/build_dashboard.py`, deployed to GitHub Pages. Every section carries a
      provenance chip (MEASURED / MODELLED / EXACT / INDICATIVE) so a reader can see
      how far to trust each figure without reading the method.
- [x] Research report — [`RESEARCH.md`](RESEARCH.md): method, results, the findings
      that were not obvious in advance, and eight stated limitations.
- [x] EIP-style migration proposal — [`MIGRATION.md`](MIGRATION.md): a precompile at
      `0x0b`, ERC-4337 account integration so adoption is voluntary rather than a flag
      day, and a four-step transition.
- **Exit:** A reader can answer the research question from the documents alone.
  **Met.**

### Phase 12 — Zero-knowledge verification
**Dropped.** Scope was closed at phase 11. The feasibility question is recorded in
`MIGRATION.md` as an open question rather than left as an unfinished phase: since
algebraic batching is provably unavailable for hash-based signatures, proof-based
compression is the only route to amortising signature cost across a block, and that
is a research direction rather than a deployment plan.

## Research question

> Can post-quantum signatures become practical for blockchain systems without
> unacceptable increases in transaction cost?

The answer will be quantitative, and it is allowed to be "no". A negative result
with defensible numbers is a legitimate outcome for this prototype.
