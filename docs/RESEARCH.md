# Kyvanta: what post-quantum signatures would cost Ethereum

A research report on integrating SLH-DSA (FIPS 205, the standardised form of
SPHINCS+) into an Ethereum-compatible transaction layer.

---

## The question

> Can post-quantum signatures become practical for blockchain systems without
> unacceptable increases in transaction cost?

## The answer

**Not on Ethereum L1 as it stands — but the obstacle is not the one people
expect, and it is not the one most of the literature optimises for.**

Verification cost is a solved problem. A native precompile brings SLH-DSA
verification to roughly 106,000 gas of execution, which is the same order as
existing precompiles and entirely affordable.

The obstacle is **bandwidth**. A 7,856-byte signature costs 125,696 gas in
calldata at current prices. That charge is untouchable by any amount of
cryptographic or implementation cleverness, because the signature must still be
transmitted to every node and stored forever. Price verification at literally
zero and a post-quantum transfer still costs **147,208 gas — seven times an
ECDSA transfer, capping a 30M-gas block at 203 transactions against today's
1,428.**

So the honest answer has a shape rather than a yes or no:

- **Compute: yes.** Solvable with a precompile, using techniques that already
  exist.
- **Bandwidth: no**, not without either accepting a ~7x throughput reduction on
  L1, or moving signature data off the calldata path entirely.

The second is a protocol design problem, not a cryptography problem. That
reframing is the main contribution of this work.

---

## Method

Everything below rests on a verifier validated against **NIST's official ACVP
test vectors for FIPS 205** — 120 key generation cases, 144 signature generation
cases, and 96 verification cases spanning all twelve parameter sets, both
signature interfaces, and both deterministic and hedged signing.

This was made a hard gate: no benchmarking, optimisation, or gas work began
until it passed. The reason is not procedural fussiness. A hash-based signature
implementation that hashes in the wrong order will sign and verify its own
signatures indefinitely while agreeing with no other implementation on earth,
and every performance number taken from it would be measuring the cost of
computing a wrong answer.

Measurements come from four places, and they are not equally trustworthy:

| Source | Status |
|---|---|
| Signature and key sizes | Exact, machine-independent |
| Hash-operation counts | Exact, machine-independent, from instrumentation built into the hash layer |
| EVM gas | **Measured** by running a real Solidity verifier under Foundry and reading `gasleft()` |
| Wall-clock latency | Indicative only — varies by machine, compiler, and thermal state |

The EVM figure deserves emphasis. It is not an estimate derived from hash counts
and assumed overhead; a complete SLH-DSA-SHA2-128s verifier was written in
Solidity, tested against a signature produced by the Rust implementation, and
measured. The Rust implementation was in turn tested against NIST. That chain
means a Solidity bug cannot hide behind a matching Rust bug.

---

## Results

### 1. Verification is not the problem

| | ECDSA (`ecrecover`) | SLH-DSA-SHA2-128s |
|---|---|---|
| Native verification | 297 µs | 376 µs |
| Signature | 65 B | 7,856 B (**121x**) |
| Hash calls | — | 2,204 |

Native verification lands in the same order of magnitude as ECDSA recovery. This
is genuinely surprising if one's mental model of post-quantum cryptography is
"much slower" — for *verification* of hash-based signatures, it is not.

*Caveat:* the ECDSA baseline uses the pure-Rust `k256` crate. Production
Ethereum clients use `libsecp256k1`, which is substantially faster, so this
comparison is pessimistic toward ECDSA and the real gap is wider than shown.
Sizes and hash counts are unaffected.

### 2. Gas: measured, not modelled

| Path | Gas | vs ECDSA | Tx per 30M block |
|---|---|---|---|
| ECDSA (`ecrecover`, today) | 21,000 | 1x | 1,428 |
| Post-quantum, in EVM | 2,303,968 | 109x | 13 |
| Post-quantum, precompile | 253,252 | 12x | 118 |
| **Post-quantum, free verification** | **147,208** | **7x** | **203** |

The last row is the important one. It is the cost with execution priced at
zero — the floor that no implementation improvement can go below.

### 3. In-EVM verification is 89% overhead

A hash call inside the Solidity verifier costs **978 gas** against a nominal
**108** for the SHA-256 precompile at that input size. The difference is memory
writes, `staticcall` framing, and loop control — not hashing.

This is why a precompile is worth 9.1x. It is also a caution against reading
in-EVM benchmarks of *any* cryptographic scheme as a statement about the
scheme's cost.

### 4. Optimisation results, including the failures

| Technique | Result |
|---|---|
| SHA-2 midstate precomputation | **1.52x** — removes 49% of compression blocks |
| Parallel verification across signatures | **11–13x** on 16 threads |
| Grouping batches by public key | **2.6x slower** — a pessimisation |
| Algebraic batch verification | **Impossible** |
| Hash-input memoisation | **Provably useless** |
| Cross-layer parallelism | **Unavailable** |

Three of these are negative, and for a migration proposal they carry more weight
than the positive ones:

- **Algebraic batch verification is impossible.** ECDSA and BLS batch because
  their signatures live in a group and can be combined with random coefficients.
  SLH-DSA verification is a chain of hash evaluations with strict data
  dependencies. There is no structure to exploit. This holds for hash-based
  signatures generally, not just this implementation. **A chain that today
  amortises signature checking across a block cannot expect to keep doing so.**
- **Hash-input memoisation cannot help.** Every tweakable hash call includes its
  `ADRS`, which is unique per call by construction — that is precisely what the
  address mechanism guarantees. A cache would never register a hit.
- **Hypertree layers cannot be parallelised**, because each layer's recomputed
  root is the message the layer above signs.

### 5. Block capacity

At a 30M gas limit, with the pricing model described below:

| Scheme | Gas/tx | Tx/block | TPS | Block size |
|---|---|---|---|---|
| ECDSA | 21,000 | 1,428 | 119 | 152 KB |
| SLH-DSA-SHA2-128s | 147,208 | 203 | 16.9 | 1.5 MB |
| SLH-DSA-SHA2-256f | 819,720 | 36 | 3.0 | 1.7 MB |

Fewer transactions, an order of magnitude more bytes. Sustained bandwidth rises
from 12.7 KB/s to 131 KB/s.

---

## Findings that were not obvious in advance

### There is no public key recovery, and that is structural

Ethereum transactions do not carry the sender's public key. They do not need to:
ECDSA supports recovery, so `ecrecover` reconstructs the key from the signature.
The `v` byte exists precisely to make that unambiguous.

**Hash-based signatures have no recovery operation.** There is no computation
that turns an SLH-DSA signature back into the public key that produced it. Every
post-quantum transaction must therefore carry its key explicitly.

This rules out any migration design that assumes the sender is derivable from
the signature — including naive "just swap the curve" proposals.

### The mempool story runs opposite to expectation

Because the public key is carried, a node can determine the sender with **one
Keccak hash** rather than a full elliptic-curve recovery. Nonce and balance
checks can therefore run *before* the expensive signature verification.

With ECDSA, determining the sender *is* the expensive work.

The result is that the scheme with 7.8 KB signatures has the **cheaper reject
path** for junk traffic. In the simulator, a flood of stale-nonce transactions is
discarded with zero verification work. Denial-of-service resistance, the property
one would most expect post-quantum signatures to damage, improves.

### Two optimisations that each help can combine into one that hurts

Grouping a batch of signatures by public key, so one specialised hasher serves
each key, seemed obviously right: it shares the midstate precomputation. It is
2.6x *slower*.

Grouping caps the number of parallel tasks at the number of distinct keys — 64
signatures from 4 senders becomes 4 tasks on a 16-thread machine — while the
setup it saves is a single compression against roughly two thousand hashes. The
code is retained in the repository specifically to document this.

### The EVM forces the parameter set

There is a SHA-256 precompile at address `0x02`. There is no SHAKE256
precompile. The SHAKE parameter sets would have to implement Keccak-f in
Solidity, at thousands of gas per permutation against roughly 100 for a
precompiled SHA-256 call.

The choice of parameter set is therefore made by what the EVM already provides,
not by cryptographic preference.

### The best native optimisation is unavailable on-chain

Midstate precomputation — the 1.52x win — requires access to SHA-256's
intermediate state. The precompile exposes none. An implementation wanting that
saving inside the EVM would have to implement the compression function itself
and lose far more than it gained.

An optimisation available natively but structurally impossible on-chain is worth
naming, because it means native benchmark figures do not transfer to gas
estimates.

### Parameter choice inverts the usual instinct

The `s` ("small") parameter sets are correct for a blockchain. They verify
faster *and* produce signatures less than half the size. Signing is
dramatically slower — but signing happens once, off chain, on a user's machine
where seconds are tolerable. Verification happens on every node forever, and the
signature is calldata.

The `f` ("fast") sets optimise the axis that does not matter here.

---

## The pricing decision

Every gas figure above depends on one modelling choice, and it should be argued
with rather than accepted.

**Ethereum does not charge calldata gas for the 65-byte ECDSA signature today.**
It sits in the transaction envelope and the flat 21,000 gas base cost is assumed
to cover it. This work charges post-quantum authentication data at the EIP-2028
calldata rate.

The justification: leaving it unpriced would make oversized authentication data
free. An attacker could select SLH-DSA-SHAKE-256f, at 49 KB per signature, and
pay the same 21,000 gas as a 65-byte ECDSA transfer, while every node downloads,
validates, and permanently stores the result. That is a denial-of-service
vector, and no serious protocol would ship it.

The alternative view — that authentication data belongs in the envelope and
should stay unpriced — is coherent but requires some other mechanism to bound
signature size. Either way the bandwidth cost is real; the question is only
whether the fee market sees it.

The implementation exposes `auth_data_gas` separately from `intrinsic_gas` so
both models can be priced without rebuilding anything.

---

## Limitations

Stated plainly, because a research prototype that oversells itself is worth
less than one that does not.

1. **The ECDSA latency baseline is pessimistic.** Pure-Rust `k256` against
   production `libsecp256k1`. Latency ratios understate the real gap. Sizes and
   hash counts are unaffected.

2. **Hardware skews the family comparison.** The SHA-2 sets beat the SHAKE sets
   by roughly 6x on the test machine, almost entirely because SHA-NI accelerates
   SHA-256 while Keccak has no x86 equivalent. On hardware with Keccak
   acceleration, or without SHA extensions, the ordering could differ.

3. **The precompile figure is modelled, not measured.** It prices each SHA-256
   compression at Ethereum's own published rate for the `0x02` precompile. That
   is a defensible anchor, but a real precompile's cost would be set by
   governance, not arithmetic.

4. **The transaction simulator is not the EVM.** No contract execution, no
   receipts trie, no state root, no fee market. None of these affect the cost of
   authenticating a transfer, but the model is not a client.

5. **The mempool validates against committed state**, so it will not queue a
   sender's second nonce. Real implementations track pending nonces. This
   changes which transactions are admitted, not what admitting one costs.

6. **Only SLH-DSA-SHA2-128s has an on-chain implementation.** It is the most
   favourable parameter set, chosen deliberately: if the numbers do not work
   there, they work nowhere.

7. **Two hardening items remain outstanding**: randomised property tests and
   fuzz targets for the signature parser. The NIST vectors provide strong
   correctness evidence, including negative cases, but fuzzing would probe the
   parser more adversarially than fixed vectors can.

8. **Nothing here is production code.** Not audited, not constant-time, and the
   Solidity verifier should not be deployed.

---

## What this implies

The migration path that follows from these numbers is set out in
[`MIGRATION.md`](MIGRATION.md). In summary:

1. **A precompile is necessary but not sufficient.** It removes 89% of the
   execution cost and still leaves a 7x transaction cost increase.

2. **The binding constraint is calldata**, so the productive research direction
   is data availability, not faster verification. Signature data that does not
   have to live in permanent calldata is the only thing that moves the floor.

3. **Account abstraction is the natural vehicle.** It allows post-quantum
   authentication to be adopted per-account rather than by network-wide
   hard fork, which matters because the transition must be voluntary and
   gradual.

4. **The `s` parameter sets, SHA-2 family**, specifically SLH-DSA-SHA2-128s.
   The choice is forced by the EVM's available precompiles and by calldata
   pricing, not by cryptographic preference.

5. **Aggregation research matters more than verification research.** Since
   algebraic batching is provably unavailable, the only route to amortising
   signature cost across a block is proof-based compression — the subject of
   phase 12.

---

## Reproducing

```bash
cargo test --workspace --release                              # NIST vectors
cargo run -p ky-bench --release                               # scheme comparison
cargo run -p ky-evm   --release --example capacity            # block capacity
cargo run -p ky-bench --release --example optimize            # optimisation table
cargo run -p ky-bench --release --example gas_model           # gas model
cd contracts && forge install foundry-rs/forge-std && forge test -vv   # EVM gas
```
