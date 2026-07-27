//! Account addresses.
//!
//! Ethereum derives an address as the low 20 bytes of the Keccak-256 hash of a
//! public key. Kyvanta keeps that rule for post-quantum keys, so addresses stay
//! the same shape and existing tooling still displays them.
//!
//! ## The consequence that shapes everything downstream
//!
//! Ethereum transactions do not carry the sender's public key. They do not
//! need to: ECDSA supports *public key recovery*, so `ecrecover` reconstructs
//! the key from the signature and the message, and the address falls out of
//! that. This is why an Ethereum transaction has a `v` byte -- it is the extra
//! bit that makes recovery unambiguous.
//!
//! **Hash-based signatures have no recovery operation.** There is no
//! computation that turns an SLH-DSA signature back into the public key that
//! made it. The verifier must be handed the key.
//!
//! So a post-quantum transaction has to carry its public key explicitly, adding
//! 32 to 64 bytes of calldata on top of an already large signature. That is a
//! structural difference, not an implementation detail, and it rules out any
//! migration design that assumes the sender can be derived from the signature
//! alone.
//!
//! There is a compensating advantage, and it is not obvious. Because the key is
//! carried, a node can determine the sender with **one Keccak hash** instead of
//! a full elliptic-curve recovery. Cheap sender identification means nonce and
//! balance checks can run before the expensive signature verification, which
//! makes the mempool's denial-of-service posture *better* than ECDSA's, not
//! worse. [`crate::mempool`] relies on this.

use sha3::{Digest, Keccak256};

/// A 20-byte account address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Address(pub [u8; 20]);

impl Address {
    /// The zero address, conventionally used as the burn / contract-creation
    /// target.
    pub const ZERO: Address = Address([0u8; 20]);

    /// Takes the low 20 bytes of a Keccak-256 digest, as Ethereum does.
    fn from_digest(digest: &[u8]) -> Self {
        let mut out = [0u8; 20];
        out.copy_from_slice(&digest[12..32]);
        Address(out)
    }

    /// Derives an address from an uncompressed secp256k1 public key.
    ///
    /// Accepts the 65-byte SEC1 form and strips the leading `0x04` tag, since
    /// Ethereum hashes only the 64 coordinate bytes. A 64-byte input is taken
    /// as already stripped.
    pub fn from_ecdsa_public_key(key: &[u8]) -> Option<Self> {
        let coords = match key.len() {
            65 if key[0] == 0x04 => &key[1..],
            64 => key,
            _ => return None,
        };
        Some(Self::from_digest(&Keccak256::digest(coords)))
    }

    /// Derives an address from a post-quantum public key.
    ///
    /// The parameter set identifier is hashed in alongside the key bytes. Two
    /// different parameter sets have different security properties, and without
    /// this separation the same key material would map to the same address
    /// under both -- letting a signature made under a weaker set authorise an
    /// account its owner believed was protected by a stronger one.
    pub fn from_pq_public_key(param_set_id: u8, key: &[u8]) -> Self {
        let mut h = Keccak256::new();
        h.update([param_set_id]);
        h.update(key);
        Self::from_digest(&h.finalize())
    }

    /// Lowercase hex with the `0x` prefix.
    pub fn to_hex(self) -> String {
        format!("0x{}", hex::encode(self.0))
    }

    pub fn as_bytes(&self) -> &[u8; 20] {
        &self.0
    }
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Abbreviated, as block explorers show them.
        write!(
            f,
            "0x{}...{}",
            hex::encode(&self.0[..4]),
            hex::encode(&self.0[18..])
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A known secp256k1 key and its Ethereum address. Anchors the derivation
    /// against a value produced outside this codebase.
    #[test]
    fn ecdsa_derivation_matches_a_known_ethereum_address() {
        // Public key for private key 0x0000...0001, uncompressed and untagged.
        let key = hex::decode(
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798\
             483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
        )
        .unwrap();
        let addr = Address::from_ecdsa_public_key(&key).unwrap();
        assert_eq!(addr.to_hex(), "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf");
    }

    #[test]
    fn ecdsa_derivation_accepts_the_tagged_sec1_form() {
        let untagged = hex::decode(
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798\
             483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
        )
        .unwrap();
        let mut tagged = vec![0x04];
        tagged.extend_from_slice(&untagged);

        assert_eq!(
            Address::from_ecdsa_public_key(&untagged),
            Address::from_ecdsa_public_key(&tagged)
        );
        assert!(Address::from_ecdsa_public_key(&[0u8; 33]).is_none());
    }

    /// The separation that stops a weaker parameter set from authorising an
    /// account the owner believes is stronger.
    #[test]
    fn parameter_set_separates_addresses_for_identical_key_bytes() {
        let key = [0xAB; 32];
        let a = Address::from_pq_public_key(0, &key);
        let b = Address::from_pq_public_key(1, &key);
        assert_ne!(a, b, "same key under two parameter sets must not collide");
    }

    #[test]
    fn distinct_keys_give_distinct_addresses() {
        let a = Address::from_pq_public_key(0, &[0x01; 32]);
        let b = Address::from_pq_public_key(0, &[0x02; 32]);
        assert_ne!(a, b);
    }

    #[test]
    fn derivation_is_deterministic() {
        let key = [0x5C; 64];
        assert_eq!(
            Address::from_pq_public_key(3, &key),
            Address::from_pq_public_key(3, &key)
        );
    }

    #[test]
    fn addresses_are_twenty_bytes_and_hex_round_trips() {
        let a = Address::from_pq_public_key(0, &[0xFF; 32]);
        assert_eq!(a.as_bytes().len(), 20);
        let hex_form = a.to_hex();
        assert_eq!(hex_form.len(), 42, "0x plus 40 hex characters");
        assert_eq!(hex::decode(&hex_form[2..]).unwrap(), a.0);
    }
}
