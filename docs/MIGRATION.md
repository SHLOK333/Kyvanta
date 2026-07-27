# A migration path to post-quantum authentication for Ethereum

Written in EIP style. This is a research proposal from a prototype, not a
submitted EIP — the numbers are real and reproducible, but the design has not
been through review by anyone who maintains a client.

---

## Simple summary

Add a precompile that verifies SLH-DSA-SHA2-128s signatures, and let accounts
opt in to post-quantum authentication through account abstraction rather than a
network-wide flag day.

## Abstract

Ethereum authenticates transactions with ECDSA over secp256k1, which a
sufficiently large quantum computer breaks via Shor's algorithm. This proposal
adds a precompile at `0x0b` implementing SLH-DSA-SHA2-128s (FIPS 205)
verification, and specifies how ERC-4337 accounts can use it to authenticate
without any change to the transaction format.

Measured cost: 253,252 gas for a post-quantum transfer against 21,000 for an
ECDSA one, of which 126,208 gas is calldata that no implementation improvement
can remove.

## Motivation

### Why now

The threat is not that a quantum computer exists today. It is that:

1. **Ethereum's key exposure is already permanent.** Every account that has ever
   sent a transaction has published a signature, from which its public key is
   recoverable. Those keys are exposed the moment a capable machine exists. This
   is worse than for systems where public keys stay hidden until spend time.

2. **Migration takes years.** Wallets, hardware signers, libraries, exchanges,
   and every contract with a signature check must move. Beginning after the
   threat materialises means beginning too late.

3. **The standard is settled.** FIPS 205 was finalised in August 2024. Building
   against a moving draft is no longer necessary.

### Why hash-based

SLH-DSA rests on nothing but hash function security. It requires no new
assumption Ethereum does not already make — the chain's integrity depends on
Keccak-256 preimage resistance already. Lattice schemes offer far smaller
signatures but introduce structured algebraic assumptions with a shorter
cryptanalytic history.

For a system whose failure mode is irreversible and whose upgrade cycle is
measured in years, the conservative choice is defensible even at a large size
cost. Should confidence in lattice assumptions consolidate, ML-DSA would be a
much cheaper option; nothing in this proposal prevents adding it later, and the
`param_set` field is designed to accommodate it.

## Specification

### Parameter set

Only **SLH-DSA-SHA2-128s** is specified initially.

The choice is forced rather than preferred:

- **SHA-2 over SHAKE**, because the EVM has a SHA-256 precompile and no SHAKE256
  one. A SHAKE-based verifier would need Keccak-f in Solidity for any fallback
  path, at thousands of gas per permutation.
- **`s` over `f`**, because the `s` sets verify faster *and* halve the
  signature. Signing is far slower, but signing happens once, off chain. This
  inverts the usual instinct and is the single most consequential parameter
  decision.
- **128-bit over 192/256**, because signature size is the binding constraint and
  category 1 already targets 128-bit post-quantum security.

| | Value |
|---|---|
| Signature | 7,856 bytes |
| Public key | 32 bytes |
| Security category | NIST 1 |

### Precompile

Address `0x0b` (subject to allocation).

**Input** — 7,920 bytes, fixed:

| Offset | Length | Field |
|---|---|---|
| 0 | 32 | message hash |
| 32 | 32 | public key (`PK.seed \|\| PK.root`) |
| 64 | 7,856 | signature |

**Output** — 32 bytes: `0x...01` if valid, `0x...00` otherwise.

Returning a boolean rather than reverting matches `ecrecover`'s convention of
signalling failure in-band, so that callers can implement their own policy.

**Gas** — `60 + 24 * blocks`, where `blocks` is the number of SHA-256
compression function applications the verification performs. For this parameter
set that is 4,416 blocks, giving **106,044 gas**.

The 24 comes from Ethereum's own valuation: the `0x02` precompile charges 12 gas
per 32-byte word, and a compression block is two words. Using the existing
published rate rather than inventing one keeps the pricing defensible.

Note that the block count is *fixed* for a given parameter set — SLH-DSA
verification performs a data-independent number of hash operations. Gas can
therefore be charged up front with no metering, and there is no input that makes
verification unexpectedly expensive.

### Account integration

No new transaction type. Post-quantum accounts are ERC-4337 smart accounts whose
`validateUserOp` calls the precompile:

```solidity
function validateUserOp(
    UserOperation calldata userOp,
    bytes32 userOpHash,
    uint256
) external returns (uint256 validationData) {
    (bool ok, bytes memory out) = address(0x0b).staticcall(
        abi.encodePacked(userOpHash, pqPublicKey, userOp.signature)
    );
    return (ok && abi.decode(out, (uint256)) == 1) ? 0 : 1;
}
```

This choice matters more than it looks. Account abstraction makes adoption
**voluntary and incremental**: users migrate when they choose, wallets ship
support on their own schedule, and no flag day is required. A new transaction
type would force every client, indexer, and explorer to move at once.

### Address derivation

For accounts deriving an address from a post-quantum key:

```
address = keccak256(param_set_id || public_key)[12:32]
```

The parameter set identifier is hashed in deliberately. Without it, the same key
material would map to the same address under two parameter sets with different
security properties, letting a signature made under a weaker set authorise an
account its owner believed was protected by a stronger one.

### Domain separation

Signatures MUST use the FIPS 205 external interface with a context string, so
that a signature produced for one protocol cannot be replayed into another:

```
M' = 0x00 || len(ctx) || ctx || M
```

## Rationale

### Why a precompile rather than a Solidity library

Measured: **2,156,760 gas** in the EVM against **106,044** modelled for a
precompile — 9.1x.

The gap is not hashing. A hash call inside the Solidity verifier costs 978 gas
against a nominal 108 for the precompile at that input size; roughly 89% of the
cost is memory writes, `staticcall` framing, and loop control.

A working Solidity implementation exists in this repository
(`contracts/src/SlhDsaSha2128s.sol`) and passes against NIST-derived vectors. It
is what produced the 2.15M figure. It is not proposed for deployment.

### Why this does not solve the problem

It should be stated plainly rather than buried: **a precompile is necessary but
not sufficient.**

| | Gas | Tx per 30M block |
|---|---|---|
| ECDSA today | 21,000 | 1,428 |
| With precompile | 253,252 | 118 |
| With *free* verification | 147,208 | 203 |

Even at zero execution cost, a post-quantum transfer costs 7x an ECDSA one,
because 126,208 gas of calldata remains. Every node must download and
permanently store 7,856 bytes per transaction.

**The binding constraint is data availability, not computation.** Any future
work that reduces verification cost is optimising the smaller half of the
problem.

### Why signatures cannot be aggregated

BLS-based systems amortise signature checking across many signatures at once.
SLH-DSA cannot: verification is a chain of hash evaluations with strict data
dependencies and no algebraic structure to combine. This is a property of
hash-based signatures generally.

Ethereum's consensus layer relies on BLS aggregation for attestations. **That
technique does not transfer to a hash-based execution-layer signature scheme**,
and any roadmap assuming it does is mistaken.

The only available route to amortisation is proof-based: a succinct proof that
`n` signatures were verified, with the signatures themselves kept off chain.
That is a research direction, not a deployment plan.

## Backwards compatibility

Additive. Existing accounts, transactions, and contracts are unaffected. The
precompile occupies a previously undefined address; calls to it before
activation return empty as they do today.

## Security considerations

### Denial of service

Verification is expensive and unauthenticated data is free to send, so the
ordering of validation checks matters.

Post-quantum transactions are **better** placed here than ECDSA ones, which is
not the expected result. Because the public key is carried in the transaction
(hash-based signatures have no recovery operation), a node determines the sender
with one Keccak hash rather than a curve recovery. Nonce and balance checks can
therefore run *before* verification. With ECDSA, determining the sender *is* the
expensive work.

Clients SHOULD validate in this order: chain id, signature length, sender
derivation, nonce, balance, then signature.

Structural rejection is measured at ~170x cheaper than full verification.

### Parameter set confusion

The parameter set identifier is committed to in both the address derivation and
the signed message. A signature MUST NOT verify under a different parameter set
than the one it was produced for.

### Statelessness

SLH-DSA is stateless: signing requires no state to be maintained between
signatures, unlike XMSS or LMS where reusing a one-time key is catastrophic.
This is essential for a blockchain, where a user may sign from several devices
and no synchronisation can be assumed. Stateful hash-based schemes have smaller
signatures and MUST NOT be substituted for this reason.

### Not yet addressed

- **Migration of existing accounts.** An account whose ECDSA key is already
  exposed cannot be secured by adding a post-quantum key, because the old key
  still authorises transactions. Retiring ECDSA authority is a separate and
  harder problem than adding a new scheme.
- **Contracts with embedded signature checks.** Any contract calling `ecrecover`
  keeps a classical dependency regardless of this proposal.

## Transition

**Phase A — availability.** Ship the precompile. Ship reference accounts and
wallet libraries. Nothing is required of anyone.

**Phase B — adoption.** High-value accounts migrate voluntarily: treasuries,
bridges, long-lived contracts. Cost is tolerable precisely because volume is
low. Measure real usage.

**Phase C — data availability work.** Address the calldata floor. Without this,
post-quantum authentication stays a premium option rather than the default,
and 7x is the permanent price.

**Phase D — deprecation.** Only once the above holds does retiring ECDSA
authority become discussable. It is out of scope here.

The ordering is deliberate. Steps A and B are useful on their own and can begin
now. Step C is a research problem. Step D is a governance problem, and
attempting it before C would force a throughput reduction the network has not
agreed to.

## Open questions

1. **Should authentication data be priced as calldata?** This proposal says yes.
   Ethereum charges nothing for ECDSA's 65 bytes today, and carrying that rule
   forward would make a 49 KB signature free — a denial-of-service vector. The
   alternative requires some other bound on signature size.

2. **Can signature data live outside permanent calldata?** This is the question
   that determines whether post-quantum authentication is a premium option or a
   default. Blob-style data availability is the obvious direction; blobs are not
   currently EVM-accessible, which is precisely the difficulty.

3. **Should ML-DSA be offered alongside?** Signatures are roughly 3.3 KB against
   7.9 KB, at the cost of a structured lattice assumption. The `param_set` field
   accommodates it; whether to accept the assumption is a judgement call this
   work does not attempt to make.

4. **What is the real precompile gas price?** The 106,044 figure follows from
   Ethereum's own SHA-256 pricing. Actual precompile pricing is set by
   governance and has historically been revised after deployment.

---

## Supporting data

Every number here is reproducible from this repository. See
[`RESEARCH.md`](RESEARCH.md) for method, full results, and limitations.
