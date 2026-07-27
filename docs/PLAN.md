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
- [ ] Cargo workspace, git repo, directory structure
- [ ] Shared dependency baseline, lint configuration
- **Exit:** `cargo build --workspace` succeeds.

### Phase 1 — Hash layer (`ky-hash`)
- [ ] `Adrs` address struct: 32-byte form + 22-byte compressed form for SHA-2
- [ ] Address type tags: `WotsHash`, `WotsPk`, `Tree`, `ForsTree`, `ForsRoots`, `WotsPrf`, `ForsPrf`
- [ ] `HashFamily` trait: `f`, `h`, `t_l`, `prf`, `prf_msg`, `h_msg`
- [ ] SHAKE256 family (all security categories)
- [ ] SHA-2 family (SHA-256 for cat 1; SHA-512 for cat 3/5 in `H`/`T_l`/`H_msg`)
- [ ] MGF1 and HMAC helpers
- [ ] `HashCounter`: per-primitive invocation counts + bytes compressed
- **Exit:** Counter observes a non-zero, plausible call profile on a smoke test.

### Phase 2 — WOTS+ (`ky-slhdsa`)
- [ ] Parameter sets: all 12 (SHA2/SHAKE x 128/192/256 x s/f)
- [ ] `chain()` — the base hash chain
- [ ] `base_w()` — message to base-w digits
- [ ] Checksum computation
- [ ] `wots_pk_from_sig()` — the verification-side primitive
- **Exit:** Round-trip `wots_sign` -> `wots_pk_from_sig` reproduces the public key.

### Phase 3 — FORS
- [ ] `fors_sk_gen`, `fors_node`
- [ ] `fors_pk_from_sig()`
- [ ] Index extraction: `md` -> k indices of a bits each
- **Exit:** Round-trip sign -> pk_from_sig reproduces the FORS root.

### Phase 4 — Hypertree + full verify
- [ ] `xmss_pk_from_sig()` — auth path walk
- [ ] `ht_verify()` — d-layer traversal
- [ ] Digest split: `md`, `idx_tree`, `idx_leaf`
- [ ] `verify(msg, pk, sig) -> Valid | Invalid(reason)`
- [ ] Structural signature parsing with length validation
- **Exit:** A signature produced by Phase 5 verifies; a mutated one does not.

### Phase 5 — Keygen + sign
- [ ] `slh_keygen`, `xmss_sign`, `ht_sign`, `slh_sign` (hedged + deterministic)
- **Exit:** Self-consistent sign/verify round-trip across all parameter sets.

### Phase 6 — Correctness gate  **[blocks all later phases]**
- [ ] Import NIST ACVP KAT vectors into `vectors/`
- [ ] KAT runner: every parameter set, sign + verify
- [ ] Property tests: random message/key round-trips
- [ ] Negative tests: bit-flip in each signature region, truncation, over-length,
      wrong public key, message substitution
- [ ] Fuzz targets for the signature parser
- **Exit:** All KAT vectors pass. Every negative test returns `Invalid`.

### Phase 7 — Baseline benchmarking (`ky-bench`)
- [ ] ECDSA secp256k1 baseline (`k256`): verify latency, sig size, recovery cost
- [ ] SLH-DSA: verify latency per parameter set
- [ ] Hash-operation counts (from Phase 1 instrumentation)
- [ ] Peak resident memory per verification
- [ ] Structured JSON output for the dashboard
- **Exit:** A reproducible `metrics.json` comparing ECDSA against 12 SLH-DSA sets.

### Phase 8 — Ethereum transaction simulator (`ky-evm`)
- [ ] PQ transaction type: `{sender, receiver, amount, nonce, sig}`
- [ ] Keccak-256 signing hash over canonical encoding
- [ ] Account state: balances, nonces
- [ ] State transition with nonce/balance/signature validation
- [ ] Mempool that rejects invalid signatures
- [ ] Block builder + throughput measurement
- **Exit:** A block of PQ transactions applies correctly; tampered transactions
  are rejected with a specific reason.

### Phase 9 — Optimization experiments
Each experiment measured against the Phase 7 baseline, correctness re-verified.
- [ ] **Batch verification** — amortize shared work across signatures
- [ ] **Hash-input caching** — dedup repeated compressions
- [ ] **WOTS chain precomputation** — reuse of the SHA-2 midstate after the
      `PK.seed || padding` prefix, which is constant across every call
- [ ] **Parallel verification** — `rayon` across FORS trees and hypertree layers
- [ ] **Memory-access restructuring** — tree traversal locality
- **Exit:** A table of speedup vs. baseline per technique, with an honest account
  of which ones did not help.

### Phase 10 — Precompile simulation + gas model
- [ ] Solidity SLH-DSA verifier in Foundry, measuring **real** EVM gas
- [ ] Gas model for a hypothetical native `SPHINCS_VERIFY` precompile, priced
      from the measured hash-op count against existing precompile pricing
- [ ] Calldata cost analysis (signatures are 7.8-50 KB; this dominates)
- [ ] Comparison: in-EVM vs. precompile vs. current ECDSA `ecrecover`
- **Exit:** A defensible gas figure for each path and a block-capacity estimate.

### Phase 11 — Reporting
- [ ] Performance dashboard (self-contained HTML from `metrics.json`)
- [ ] Research report: findings, limitations, what surprised us
- [ ] EIP-style migration proposal with a realistic transition path
- **Exit:** A reader can answer the research question from the documents alone.

### Phase 12 — Stretch: zero-knowledge verification
- [ ] Feasibility analysis: constraint count for SLH-DSA verification
- [ ] Circuit sketch for the hash-chain-dominated portion
- **Exit:** A reasoned verdict on whether zk-wrapping beats direct verification.

## Research question

> Can post-quantum signatures become practical for blockchain systems without
> unacceptable increases in transaction cost?

The answer will be quantitative, and it is allowed to be "no". A negative result
with defensible numbers is a legitimate outcome for this prototype.
