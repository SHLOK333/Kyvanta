//! Transaction types, signing hashes, and intrinsic gas.
//!
//! Two authentication schemes share one envelope, so the state machine above
//! can treat them uniformly and the block builder can measure them against each
//! other on equal terms.
//!
//! ## Typed transactions
//!
//! Both forms follow EIP-2718: a one-byte type tag, then an RLP payload, with
//! the signing hash taken over `type || rlp(fields)`. The tag prevents a
//! signature made for one transaction type from being reinterpreted as another.
//! `0x50` is used for the post-quantum type as an unassigned research
//! placeholder; a real proposal would have one allocated.
//!
//! ## Gas: a decision, not an observation
//!
//! Ethereum today does **not** charge calldata gas for the 65-byte ECDSA
//! signature. It sits in the transaction envelope, and the flat 21,000 gas base
//! cost is assumed to cover it.
//!
//! Carrying that rule forward unchanged to a 7.8 KB signature would be a
//! mistake. The signature must be downloaded by every node, validated, and
//! stored in history permanently. Leaving it unpriced would make oversized
//! authentication data free, which is a denial-of-service vector: an attacker
//! could pick SLH-DSA-SHAKE-256f, at 49 KB per signature, and pay the same
//! 21,000 gas as a 65-byte ECDSA transfer.
//!
//! Kyvanta therefore prices authentication data at the EIP-2028 calldata rate.
//! This is a *proposal*, and it is the single most consequential modelling
//! choice in the project, so [`Transaction::intrinsic_gas`] and
//! [`Transaction::auth_data_gas`] are exposed separately: phase 10 can price
//! both ways and report the difference rather than burying the assumption.

use ky_slhdsa::{ParamSet, PublicKey, SecretKey, Slhdsa, Verdict};
use sha3::{Digest, Keccak256};

use crate::address::Address;
use crate::rlp::RlpList;

/// EIP-2718 type tag for the ECDSA transaction.
pub const TX_TYPE_ECDSA: u8 = 0x00;

/// EIP-2718 type tag for the post-quantum transaction. Unassigned; a research
/// placeholder.
pub const TX_TYPE_PQ: u8 = 0x50;

/// Flat cost of a transaction, before data pricing.
pub const GAS_TX_BASE: u64 = 21_000;

/// EIP-2028 cost per non-zero data byte.
pub const GAS_PER_NONZERO_BYTE: u64 = 16;

/// EIP-2028 cost per zero data byte.
pub const GAS_PER_ZERO_BYTE: u64 = 4;

/// Domain separator bound into every post-quantum signature, via the FIPS 205
/// external interface. Stops a signature produced for a Kyvanta transaction
/// from being replayed into any other protocol that happens to sign the same
/// 32 bytes.
pub const SIG_CONTEXT: &[u8] = b"kyvanta-tx-v1";

// ---------------------------------------------------------------------------
// Parameter set registry
// ---------------------------------------------------------------------------

/// On-chain identifiers for the twelve SLH-DSA parameter sets.
///
/// These are consensus-critical: the identifier is hashed into the sender's
/// address and committed to in the signing hash, so the mapping can never be
/// reordered once deployed. Explicit numbering rather than array position makes
/// that constraint visible.
pub const PARAM_SET_IDS: [(u8, &str); 12] = [
    (0x01, "SLH-DSA-SHA2-128s"),
    (0x02, "SLH-DSA-SHAKE-128s"),
    (0x03, "SLH-DSA-SHA2-128f"),
    (0x04, "SLH-DSA-SHAKE-128f"),
    (0x05, "SLH-DSA-SHA2-192s"),
    (0x06, "SLH-DSA-SHAKE-192s"),
    (0x07, "SLH-DSA-SHA2-192f"),
    (0x08, "SLH-DSA-SHAKE-192f"),
    (0x09, "SLH-DSA-SHA2-256s"),
    (0x0A, "SLH-DSA-SHAKE-256s"),
    (0x0B, "SLH-DSA-SHA2-256f"),
    (0x0C, "SLH-DSA-SHAKE-256f"),
];

/// Resolves an on-chain parameter set identifier.
pub fn param_set_by_id(id: u8) -> Option<ParamSet> {
    PARAM_SET_IDS
        .iter()
        .find(|(i, _)| *i == id)
        .and_then(|(_, name)| ParamSet::by_name(name).copied())
}

/// Reverse lookup, for constructing transactions.
pub fn id_for_param_set(name: &str) -> Option<u8> {
    PARAM_SET_IDS
        .iter()
        .find(|(_, n)| n.eq_ignore_ascii_case(name))
        .map(|(i, _)| *i)
}

// ---------------------------------------------------------------------------
// Common fields
// ---------------------------------------------------------------------------

/// The transaction fields shared by both authentication schemes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxFields {
    pub chain_id: u64,
    pub nonce: u64,
    pub to: Address,
    /// Value in wei. `u128` because ether amounts exceed 64 bits.
    pub value: u128,
    pub gas_limit: u64,
    pub max_fee_per_gas: u128,
}

/// Worst-case intrinsic gas for a post-quantum transfer under `params`.
///
/// Assumes every authentication byte is non-zero, which is the expensive case.
/// A wallet has no choice but to budget for it: the gas limit is one of the
/// fields being signed, so it must be fixed *before* the signature it is paying
/// for exists. There is no way to measure the real cost first and then commit
/// to it.
///
/// The practical consequence is that post-quantum senders systematically
/// over-reserve. Roughly one byte in 256 of a signature is zero and costs 4 gas
/// instead of 16, so the reservation runs a little above the true cost every
/// time -- harmless in itself, since unused gas is not taken, but it does mean
/// a sender needs a larger balance than the transfer strictly requires.
pub fn max_intrinsic_gas(params: &ParamSet) -> u64 {
    let auth_bytes = (params.sig_bytes() + params.pk_bytes()) as u64;
    GAS_TX_BASE + auth_bytes * GAS_PER_NONZERO_BYTE
}

impl TxFields {
    /// A simple ECDSA value transfer.
    ///
    /// Uses the 21,000 gas base cost, which is exactly what an Ethereum
    /// transfer needs today, since ECDSA authentication data is not charged.
    pub fn transfer(chain_id: u64, nonce: u64, to: Address, value: u128) -> Self {
        TxFields {
            chain_id,
            nonce,
            to,
            value,
            gas_limit: GAS_TX_BASE,
            max_fee_per_gas: 20_000_000_000, // 20 gwei
        }
    }

    /// A post-quantum value transfer, with the gas limit set to the worst-case
    /// intrinsic cost for the chosen parameter set.
    ///
    /// This is what a wallet would have to do. Using [`TxFields::transfer`] for
    /// a post-quantum transaction produces one that can never be included,
    /// because its gas limit cannot cover its own authentication data.
    pub fn pq_transfer(
        chain_id: u64,
        nonce: u64,
        to: Address,
        value: u128,
        params: &ParamSet,
    ) -> Self {
        TxFields {
            gas_limit: max_intrinsic_gas(params),
            ..TxFields::transfer(chain_id, nonce, to, value)
        }
    }

    fn rlp_common(&self, list: &mut RlpList) {
        list.append_u64(self.chain_id)
            .append_u64(self.nonce)
            .append_bytes(self.to.as_bytes())
            .append_u128(self.value)
            .append_u64(self.gas_limit)
            .append_u128(self.max_fee_per_gas);
    }
}

/// EIP-2028 data cost for a byte string.
fn data_gas(data: &[u8]) -> u64 {
    data.iter().fold(0u64, |acc, b| {
        acc + if *b == 0 {
            GAS_PER_ZERO_BYTE
        } else {
            GAS_PER_NONZERO_BYTE
        }
    })
}

// ---------------------------------------------------------------------------
// Post-quantum transaction
// ---------------------------------------------------------------------------

/// A transaction authenticated by SLH-DSA.
///
/// Carries its public key, because hash-based signatures have no recovery
/// operation. See [`crate::address`] for why that is structural.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqTransaction {
    pub fields: TxFields,
    pub param_set_id: u8,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

impl PqTransaction {
    /// The 32 bytes actually signed.
    ///
    /// Commits to the parameter set identifier and the public key as well as
    /// the transfer fields. Without the parameter set in the hash, a signature
    /// could be presented under a different set; without the public key, the
    /// binding between key and transaction would rest only on the verifier
    /// happening to be handed the right one.
    pub fn signing_hash(
        fields: &TxFields,
        param_set_id: u8,
        public_key: &[u8],
    ) -> [u8; 32] {
        let mut list = RlpList::new();
        fields.rlp_common(&mut list);
        list.append_u64(param_set_id as u64)
            .append_bytes(public_key);

        let mut h = Keccak256::new();
        h.update([TX_TYPE_PQ]);
        h.update(list.finish());
        h.finalize().into()
    }

    /// Signs a transaction.
    ///
    /// `opt_rand` selects hedged signing; `None` gives the deterministic
    /// variant, which is what the tests use so failures reproduce.
    pub fn sign(
        slh: &Slhdsa,
        fields: TxFields,
        sk: &SecretKey,
        opt_rand: Option<&[u8]>,
    ) -> Option<Self> {
        let param_set_id = id_for_param_set(slh.params().name)?;
        let public_key = sk.public_key().as_bytes().to_vec();
        let hash = Self::signing_hash(&fields, param_set_id, &public_key);
        let signature = slh.sign(&hash, SIG_CONTEXT, sk, opt_rand)?;

        Some(PqTransaction {
            fields,
            param_set_id,
            public_key,
            signature,
        })
    }

    /// The sender, derived from the carried public key.
    ///
    /// One Keccak hash. Contrast with ECDSA, where determining the sender means
    /// a full elliptic-curve recovery.
    pub fn sender(&self) -> Address {
        Address::from_pq_public_key(self.param_set_id, &self.public_key)
    }

    /// The parameter set this transaction claims, if the identifier is known.
    pub fn param_set(&self) -> Option<ParamSet> {
        param_set_by_id(self.param_set_id)
    }

    /// Verifies the signature. The expensive operation; run it last.
    pub fn verify_signature(&self) -> Verdict {
        let Some(params) = self.param_set() else {
            return Verdict::Invalid(ky_slhdsa::InvalidReason::PublicKeyLength {
                expected: 0,
                actual: self.public_key.len(),
            });
        };
        let Ok(pk) = PublicKey::from_bytes(params, &self.public_key) else {
            return Verdict::Invalid(ky_slhdsa::InvalidReason::PublicKeyLength {
                expected: params.pk_bytes(),
                actual: self.public_key.len(),
            });
        };

        let slh = Slhdsa::new(params);
        let hash = Self::signing_hash(&self.fields, self.param_set_id, &self.public_key);
        slh.verify(&hash, SIG_CONTEXT, &self.signature, &pk)
    }

    /// Gas charged for the authentication payload: signature plus public key.
    pub fn auth_data_gas(&self) -> u64 {
        data_gas(&self.signature) + data_gas(&self.public_key)
    }

    /// Full RLP encoding, for size accounting.
    pub fn encode(&self) -> Vec<u8> {
        let mut list = RlpList::new();
        self.fields.rlp_common(&mut list);
        list.append_u64(self.param_set_id as u64)
            .append_bytes(&self.public_key)
            .append_bytes(&self.signature);

        let mut out = vec![TX_TYPE_PQ];
        out.extend_from_slice(&list.finish());
        out
    }
}

// ---------------------------------------------------------------------------
// ECDSA transaction
// ---------------------------------------------------------------------------

/// A transaction authenticated by secp256k1 ECDSA, as Ethereum does today.
///
/// Present as the comparison baseline. Does not carry a public key: the sender
/// is recovered from the signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcdsaTransaction {
    pub fields: TxFields,
    /// Compact `r || s`.
    pub signature: [u8; 64],
    /// The `v` byte, which disambiguates recovery.
    pub recovery_id: u8,
}

impl EcdsaTransaction {
    pub fn signing_hash(fields: &TxFields) -> [u8; 32] {
        let mut list = RlpList::new();
        fields.rlp_common(&mut list);

        let mut h = Keccak256::new();
        h.update([TX_TYPE_ECDSA]);
        h.update(list.finish());
        h.finalize().into()
    }

    /// Recovers the sender. Costs a full elliptic-curve recovery, so callers
    /// should cache the result rather than calling it per validation step.
    pub fn sender(&self) -> Option<Address> {
        use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};

        let sig = Signature::from_slice(&self.signature).ok()?;
        let recid = RecoveryId::from_byte(self.recovery_id)?;
        let hash = Self::signing_hash(&self.fields);
        let vk = VerifyingKey::recover_from_prehash(&hash, &sig, recid).ok()?;
        Address::from_ecdsa_public_key(&vk.to_encoded_point(false).as_bytes()[..])
    }

    /// Signature bytes only; Ethereum charges no data gas for these today.
    pub fn auth_data_gas(&self) -> u64 {
        data_gas(&self.signature)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut list = RlpList::new();
        self.fields.rlp_common(&mut list);
        list.append_bytes(&self.signature)
            .append_u64(self.recovery_id as u64);

        let mut out = vec![TX_TYPE_ECDSA];
        out.extend_from_slice(&list.finish());
        out
    }
}

// ---------------------------------------------------------------------------
// Unified transaction
// ---------------------------------------------------------------------------

/// Either authentication scheme.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transaction {
    Ecdsa(EcdsaTransaction),
    PostQuantum(PqTransaction),
}

impl Transaction {
    pub fn fields(&self) -> &TxFields {
        match self {
            Transaction::Ecdsa(t) => &t.fields,
            Transaction::PostQuantum(t) => &t.fields,
        }
    }

    /// Gas charged for authentication data under Kyvanta's proposed pricing.
    pub fn auth_data_gas(&self) -> u64 {
        match self {
            // Priced at zero to match Ethereum today, so the comparison is
            // against real behaviour rather than a strawman.
            Transaction::Ecdsa(_) => 0,
            Transaction::PostQuantum(t) => t.auth_data_gas(),
        }
    }

    /// Total gas a transaction costs before execution.
    pub fn intrinsic_gas(&self) -> u64 {
        GAS_TX_BASE + self.auth_data_gas()
    }

    /// Serialised size in bytes -- what every node downloads and stores forever.
    pub fn encoded_size(&self) -> usize {
        match self {
            Transaction::Ecdsa(t) => t.encode().len(),
            Transaction::PostQuantum(t) => t.encode().len(),
        }
    }

    /// A short label for reports.
    pub fn scheme(&self) -> String {
        match self {
            Transaction::Ecdsa(_) => "ECDSA-secp256k1".to_string(),
            Transaction::PostQuantum(t) => t
                .param_set()
                .map(|p| p.name.to_string())
                .unwrap_or_else(|| format!("unknown-pq-{:#04x}", t.param_set_id)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ky_slhdsa::params::SHAKE_128F;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    fn signed_pq() -> (Slhdsa, SecretKey, PqTransaction) {
        let slh = Slhdsa::new(SHAKE_128F);
        let mut rng = StdRng::seed_from_u64(1);
        let (sk, _pk) = slh.keygen(&mut rng);
        let fields = TxFields::pq_transfer(1, 0, Address([0x11; 20]), 1_000, &SHAKE_128F);
        let tx = PqTransaction::sign(&slh, fields, &sk, None).unwrap();
        (slh, sk, tx)
    }

    #[test]
    fn a_signed_transaction_verifies_and_reports_its_sender() {
        let (_slh, sk, tx) = signed_pq();
        assert!(tx.verify_signature().is_valid());
        assert_eq!(
            tx.sender(),
            Address::from_pq_public_key(tx.param_set_id, sk.public_key().as_bytes())
        );
    }

    /// Every signed field must be bound. If any of these could be changed with
    /// the signature still verifying, the transaction would be malleable and an
    /// attacker could redirect funds.
    #[test]
    fn tampering_with_any_signed_field_invalidates_the_signature() {
        let (_slh, _sk, base) = signed_pq();

        let mut t = base.clone();
        t.fields.value += 1;
        assert!(!t.verify_signature().is_valid(), "value not bound");

        let mut t = base.clone();
        t.fields.to = Address([0x99; 20]);
        assert!(!t.verify_signature().is_valid(), "recipient not bound");

        let mut t = base.clone();
        t.fields.nonce += 1;
        assert!(!t.verify_signature().is_valid(), "nonce not bound");

        let mut t = base.clone();
        t.fields.chain_id += 1;
        assert!(!t.verify_signature().is_valid(), "chain id not bound");

        let mut t = base.clone();
        t.fields.gas_limit += 1;
        assert!(!t.verify_signature().is_valid(), "gas limit not bound");

        let mut t = base.clone();
        t.signature[0] ^= 0x01;
        assert!(!t.verify_signature().is_valid(), "signature not checked");
    }

    /// Swapping the public key changes the sender, so the transaction now
    /// claims to come from an account the attacker cannot sign for. It must not
    /// verify under the substituted key either.
    #[test]
    fn substituting_the_public_key_does_not_verify() {
        let (slh, _sk, base) = signed_pq();
        let mut rng = StdRng::seed_from_u64(2);
        let (_sk2, pk2) = slh.keygen(&mut rng);

        let mut t = base.clone();
        t.public_key = pk2.as_bytes().to_vec();
        assert_ne!(t.sender(), base.sender());
        assert!(!t.verify_signature().is_valid());
    }

    /// The parameter set identifier is committed to in the signing hash, so
    /// relabelling a signature under a different set must fail.
    #[test]
    fn relabelling_the_parameter_set_does_not_verify() {
        let (_slh, _sk, base) = signed_pq();
        let mut t = base.clone();
        t.param_set_id = id_for_param_set("SLH-DSA-SHAKE-128s").unwrap();
        assert!(!t.verify_signature().is_valid());
    }

    #[test]
    fn ecdsa_transactions_round_trip_through_recovery() {
        use k256::ecdsa::{SigningKey, VerifyingKey};

        let mut rng = StdRng::seed_from_u64(3);
        let sk = SigningKey::random(&mut rng);
        let vk = VerifyingKey::from(&sk);
        let expected = Address::from_ecdsa_public_key(vk.to_encoded_point(false).as_bytes()).unwrap();

        let fields = TxFields::transfer(1, 7, Address([0x22; 20]), 500);
        let hash = EcdsaTransaction::signing_hash(&fields);
        let (sig, recid) = sk.sign_prehash_recoverable(&hash).unwrap();

        let tx = EcdsaTransaction {
            fields,
            signature: sig.to_bytes().into(),
            recovery_id: recid.to_byte(),
        };
        assert_eq!(tx.sender(), Some(expected));
    }

    /// The headline gas consequence, asserted rather than asserted-in-prose.
    #[test]
    fn post_quantum_authentication_dominates_intrinsic_gas() {
        let (_slh, _sk, tx) = signed_pq();
        let tx = Transaction::PostQuantum(tx);

        let auth = tx.auth_data_gas();
        assert!(
            auth > GAS_TX_BASE * 5,
            "expected authentication data to dwarf the 21k base cost, got {auth}"
        );
        assert_eq!(tx.intrinsic_gas(), GAS_TX_BASE + auth);
    }

    #[test]
    fn parameter_set_registry_is_a_bijection_over_all_twelve_sets() {
        assert_eq!(PARAM_SET_IDS.len(), ky_slhdsa::ALL.len());
        for p in ky_slhdsa::ALL {
            let id = id_for_param_set(p.name).expect(p.name);
            assert_eq!(param_set_by_id(id).expect(p.name).name, p.name);
        }
        // Identifiers must be unique, or two sets would share an address space.
        let mut ids: Vec<u8> = PARAM_SET_IDS.iter().map(|(i, _)| *i).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), 12);
        assert!(param_set_by_id(0x00).is_none(), "zero must stay unassigned");
    }

    #[test]
    fn signing_hash_changes_with_every_committed_input() {
        let f = TxFields::transfer(1, 0, Address([0x11; 20]), 1);
        let base = PqTransaction::signing_hash(&f, 1, &[0xAA; 32]);
        assert_ne!(base, PqTransaction::signing_hash(&f, 2, &[0xAA; 32]));
        assert_ne!(base, PqTransaction::signing_hash(&f, 1, &[0xAB; 32]));

        let mut f2 = f.clone();
        f2.nonce = 1;
        assert_ne!(base, PqTransaction::signing_hash(&f2, 1, &[0xAA; 32]));
    }

    /// The two transaction types must never produce the same signing hash for
    /// the same fields, or a signature could cross between them.
    #[test]
    fn transaction_types_are_domain_separated() {
        let f = TxFields::transfer(1, 0, Address([0x11; 20]), 1);
        assert_ne!(
            EcdsaTransaction::signing_hash(&f).to_vec(),
            PqTransaction::signing_hash(&f, 1, &[]).to_vec()
        );
    }
}
