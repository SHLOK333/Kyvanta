<div align="center">

# Kyvanta

### An Ethereum-compatible post-quantum signature verification layer

**What post-quantum signatures would actually cost Ethereum — measured, not estimated.**

[![FIPS 205](https://img.shields.io/badge/FIPS%20205-SLH--DSA-2a78d6?style=flat-square)](https://csrc.nist.gov/pubs/fips/205/final)
[![NIST ACVP](https://img.shields.io/badge/NIST%20ACVP-360%20vectors%20passing-0ca30c?style=flat-square)](#correctness-comes-first)
[![Tests](https://img.shields.io/badge/tests-104%20Rust%20%2B%2010%20Solidity-0ca30c?style=flat-square)](#reproducing-every-number)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-7d8694?style=flat-square)](#license)

[**Live dashboard**](https://claude.ai/code/artifact/ab0af242-6810-49db-ae99-6afa6405061f) ·
[Research report](docs/RESEARCH.md) ·
[Migration proposal](docs/MIGRATION.md) ·
[Implementation plan](docs/PLAN.md)

</div>

---

## The research question

> **Can post-quantum signatures become practical for blockchain systems without
> unacceptable increases in transaction cost?**

## The answer

**Not on Ethereum L1 as it stands — but the obstacle is not the one people expect,
and it is not the one most work optimises for.**

Verification cost is solved. A native precompile brings SLH-DSA verification to
~106,000 gas of execution, the same order as precompiles Ethereum already ships.

The obstacle is **bandwidth**. A 7,856-byte signature costs 126,208 gas in calldata,
and that charge is untouchable by any cryptographic or implementation cleverness
because the signature must still reach every node and be stored forever.

> **Price verification at literally zero, and a post-quantum transfer still costs
> 147,208 gas — 7× an ECDSA transfer, capping a 30M-gas block at 203 transactions
> against today's 1,428.**

| | Compute | Bandwidth |
|---|---|---|
| **Verdict** | Solvable with a precompile | Not solvable by better cryptography |
| **Evidence** | 9.1× cheaper than in-EVM | 7× floor with free verification |

Reducing the floor needs a smaller signature or somewhere else to put it — **not a
faster verifier**. That reframing is this project's main contribution.

---

## Headline numbers

| Path | Gas | vs ECDSA | Tx / block |
|---|---:|---:|---:|
| ECDSA (`ecrecover`, today) | 21,000 | 1× | 1,428 |
| Post-quantum — precompile | **253,252** | 12× | 118 |
| Post-quantum — in EVM | **2,303,968** | 109× | 13 |
| Post-quantum — *free verification* | **147,208** | **7×** | **203** |

<sub>In-EVM execution measured under Foundry with `gasleft()` around a working
Solidity verifier. Precompile figure modelled from Ethereum's own SHA-256 pricing.</sub>

| | ECDSA | SLH-DSA-SHA2-128s |
|---|---:|---:|
| Signature size | 65 B | 7,856 B (**121×**) |
| Native verification | 297 µs | 376 µs (**1.3×**) |
| Hash calls per verification | — | 2,204 |

---

## Correctness comes first

Everything here rests on a verifier validated against **NIST's official ACVP test
vectors for FIPS 205** — not against itself.

| Suite | Cases | Result |
|---|---:|---|
| Key generation | 120 | Byte-exact public **and** private keys |
| Signature generation | 144 | Byte-exact signatures, both interfaces, deterministic + hedged |
| Signature verification | 96 | 24 accepted, 72 rejected — all six NIST corruption modes |

All twelve parameter sets. This was a **hard gate**: no benchmarking, optimisation,
or gas work began until it passed.

The reason is not procedural fussiness. A hash-based signature implementation that
hashes in the wrong order will sign and verify its own signatures indefinitely while
agreeing with no other implementation on earth — and every performance number taken
from it would be measuring the cost of computing a wrong answer.

The Solidity verifier is then validated against the Rust one, so a Solidity bug
cannot hide behind a matching Rust bug.

```
NIST ACVP vectors  →  Rust implementation  →  Solidity implementation
```

---

## Findings that were not obvious in advance

### There is no public key recovery — and that is structural

Ethereum transactions omit the sender's public key because ECDSA supports recovery;
that is what `ecrecover` and the `v` byte are for. **Hash-based signatures have no
recovery operation.** Every post-quantum transaction must carry its key explicitly.

This rules out any migration design assuming the sender is derivable from the
signature — including naive "just swap the curve" proposals.

### The mempool story runs opposite to expectation

Because the key is carried, a node determines the sender with **one Keccak hash**
instead of a full curve recovery. Nonce and balance checks therefore run *before*
verification. With ECDSA, determining the sender **is** the expensive work.

The scheme with 7.8 KB signatures has the **cheaper reject path** for junk traffic.
Denial-of-service resistance — the property one would most expect post-quantum
signatures to damage — improves.

### Two optimisations that each help can combine into one that hurts

Grouping a batch by public key to share a hasher seemed obviously right. It is
**2.6× slower**: grouping caps parallel tasks at the number of distinct keys, while
the setup it saves is a single compression against ~2,000 hashes. The code is kept
in the repository specifically to document this.

### The EVM forces the parameter set

There is a SHA-256 precompile at `0x02`; there is no SHAKE256 precompile. The SHAKE
sets would need Keccak-f in Solidity at thousands of gas per permutation. The choice
is made by what the EVM already provides, not by cryptographic preference.

### The best native optimisation is unavailable on-chain

Midstate precomputation — the 1.52× win — needs SHA-256's intermediate state, and
the precompile exposes none. **Native benchmark figures do not transfer to gas
estimates.**

### Parameter choice inverts the usual instinct

The `s` ("small") sets are correct for a blockchain: they verify *faster* **and**
halve the signature. Signing is dramatically slower — but signing happens once, off
chain, where seconds are tolerable. Verification happens on every node forever, and
the signature is calldata. The `f` sets optimise the axis that does not matter here.

---

## Optimisation results — including the failures

| Technique | Result | |
|---|---:|---|
| Parallel — one task per signature | **12.4×** | 16 threads |
| Parallel — one task per key group | 5.1× | a pessimisation |
| SHA-2 midstate precomputation | **1.52×** | removes 49% of compression blocks |
| Algebraic batch verification | — | **impossible** |
| Hash-input memoisation | — | **provably useless** |
| Cross-layer parallelism | — | **unavailable** |

The three negatives carry more weight for a migration proposal than the wins:

- **Algebraic batching is impossible.** ECDSA and BLS batch because their signatures
  live in a group. SLH-DSA verification is a chain of hash evaluations with strict
  data dependencies — nothing to combine. This holds for hash-based signatures
  generally. *A chain that today amortises signature checking across a block cannot
  expect to keep doing so.*
- **Memoisation cannot help.** Every tweakable hash call includes its `ADRS`, unique
  per call by construction. A cache would never hit.
- **Hypertree layers cannot be parallelised** — each layer's recomputed root is the
  message the layer above signs.

---

## What's in here

```
crates/
  ky-hash      Tweakable hashes, ADRS encoding, instrumentation counters
  ky-slhdsa    WOTS+, FORS, XMSS, hypertree, keygen/sign/verify, batch API
  ky-evm       Ethereum-like transactions, state machine, mempool, blocks
  ky-bench     Benchmark harness, optimisation experiments, gas model
  ky-cli       Developer command line
contracts/     Foundry: a working on-chain SLH-DSA verifier + gas measurement
vectors/       NIST ACVP test vectors (committed subset)
web/           Generated results dashboard
docs/          Research report, migration proposal, implementation plan
```

A complete **SLH-DSA implementation from scratch** — all twelve FIPS 205 parameter
sets, both hash families — plus a **working Solidity verifier**, an Ethereum
transaction simulator with real RLP and EIP-2718 typed transactions, and an
instrumented hash layer that counts every operation.

---

## Reproducing every number

```bash
cargo test --workspace --release                       # 104 tests, incl. NIST vectors
cargo run -p ky-bench --release                        # ECDSA vs SLH-DSA
cargo run -p ky-evm   --release --example capacity     # block capacity
cargo run -p ky-bench --release --example optimize     # optimisation experiments
cargo run -p ky-bench --release --example gas_model    # gas model
python scripts/build_dashboard.py                      # rebuild the dashboard

cd contracts
forge install foundry-rs/forge-std
forge test -vv                                         # real EVM gas
```

---

## Design decisions

**Rust, implemented from scratch rather than bound to liboqs.** Instrumentation is
the deliverable: exact hash-invocation counts, tree-traversal traces, and swappable
caching and batching strategies are not reachable through an FFI boundary into a
reference implementation. Correctness is established against NIST's vectors instead.

**FIPS 205 (SLH-DSA), not SPHINCS+ v3.1.** SPHINCS+ was standardised as FIPS 205 in
August 2024. Targeting the standard gives access to official test vectors, and a
migration proposal citing a superseded draft would be a weaker artifact.

**Hash-based rather than lattice-based.** SLH-DSA rests on nothing but hash function
security — no assumption Ethereum does not already make. ML-DSA would give ~3.3 KB
signatures instead of 7.9 KB, at the cost of a structured algebraic assumption with
a shorter cryptanalytic history. For a system whose failure mode is irreversible,
the conservative choice is defensible; the design accommodates adding ML-DSA later.

---

## Reading the numbers honestly

- **Exact and machine-independent:** signature sizes, hash-operation counts. Reason
  from these.
- **Measured:** EVM execution gas, via `gasleft()` around a real Solidity verifier.
- **Modelled:** the precompile figure. Derivation stated, not asserted — each SHA-256
  compression priced at Ethereum's own published rate for the `0x02` precompile.
- **Indicative only:** wall-clock latency. The ECDSA baseline uses the pure-Rust
  `k256` crate where production clients use `libsecp256k1`, which is substantially
  faster — so the latency ratios **understate** the real gap.

**The gas figures rest on one judgement call**, stated plainly because it should be
argued with: Ethereum charges no calldata gas for ECDSA's 65-byte signature today,
and this work *does* charge for post-quantum authentication data. Left unpriced, a
49 KB signature would cost the same 21,000 gas as a 65-byte one — a denial-of-service
vector. `auth_data_gas` is exposed separately so both models can be priced.

Full limitations in [`docs/RESEARCH.md`](docs/RESEARCH.md).

> **Research prototype.** Not audited, not constant-time, not for deployment. The
> Solidity verifier in particular should not be deployed.

---

## Status

| Phase | | |
|---:|---|---|
| 0 | Workspace scaffold | ✅ |
| 1 | Instrumented hash layer | ✅ |
| 2 | WOTS+ | ✅ |
| 3 | FORS | ✅ |
| 4 | Hypertree + verification | ✅ |
| 5 | Key generation + signing | ✅ |
| 6 | **NIST ACVP correctness gate** | ✅ |
| 7 | Baseline benchmarking | ✅ |
| 8 | Ethereum transaction simulator | ✅ |
| 9 | Optimisation experiments | ✅ |
| 10 | Precompile simulation + gas model | ✅ |
| 11 | Dashboard, research report, migration proposal | ✅ |

Outstanding, and marked as such rather than quietly checked off: randomised property
tests and fuzz targets for the signature parser — hardening beyond the phase 6 gate.

---

## License

MIT OR Apache-2.0

<div align="center">
<sub>Test vectors from <a href="https://github.com/usnistgov/ACVP-Server">usnistgov/ACVP-Server</a>.</sub>
</div>
