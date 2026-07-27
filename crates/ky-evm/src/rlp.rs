//! Minimal RLP encoding (Ethereum Yellow Paper, Appendix B).
//!
//! Only the encoder is implemented, and only for the two cases a transaction
//! needs: byte strings and lists of them. Decoding is not required here --
//! Kyvanta constructs transactions, it does not parse them off a wire.
//!
//! Using real RLP rather than an ad-hoc serialisation is deliberate. The claim
//! being tested is that a post-quantum transaction could work *on Ethereum*,
//! and that claim is worth very little if the transaction is encoded in a
//! format Ethereum has never heard of. Signing hashes computed here are
//! byte-compatible with what a real client would produce for the same fields.
//!
//! ## The one rule that catches people out
//!
//! Integers are encoded big-endian with **no leading zeros**, and zero encodes
//! as the *empty string* (`0x80`), not as `0x00`. Getting this wrong produces
//! an encoding that looks plausible, hashes to something different, and fails
//! only when compared against another implementation.

/// Encodes a byte string into `out`.
pub fn encode_bytes(out: &mut Vec<u8>, data: &[u8]) {
    if data.len() == 1 && data[0] < 0x80 {
        // A single low byte is its own encoding; adding a header would be
        // non-canonical.
        out.push(data[0]);
    } else {
        encode_header(out, data.len(), 0x80, 0xb7);
        out.extend_from_slice(data);
    }
}

/// Encodes an already-encoded list payload into `out`.
pub fn encode_list_payload(out: &mut Vec<u8>, payload: &[u8]) {
    encode_header(out, payload.len(), 0xc0, 0xf7);
    out.extend_from_slice(payload);
}

/// Writes an RLP length header.
///
/// `short_base` is the offset for payloads of 55 bytes or fewer; `long_base`
/// is the offset for longer ones, where the header instead carries the length
/// of the length.
fn encode_header(out: &mut Vec<u8>, len: usize, short_base: u8, long_base: u8) {
    if len <= 55 {
        out.push(short_base + len as u8);
    } else {
        let len_bytes = (len as u64).to_be_bytes();
        let len_be = trim_leading_zeros(&len_bytes);
        out.push(long_base + len_be.len() as u8);
        out.extend_from_slice(len_be);
    }
}

/// Strips leading zero bytes, leaving an empty slice for zero.
fn trim_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    &bytes[first..]
}

/// Builds an RLP list, one item at a time.
///
/// Items accumulate into a payload buffer; [`RlpList::finish`] wraps the whole
/// thing in the appropriate list header. Nesting works by finishing an inner
/// list and appending the result with [`RlpList::append_raw`].
#[derive(Debug, Default, Clone)]
pub struct RlpList {
    payload: Vec<u8>,
}

impl RlpList {
    pub fn new() -> Self {
        RlpList::default()
    }

    /// Appends a byte string.
    pub fn append_bytes(&mut self, data: &[u8]) -> &mut Self {
        encode_bytes(&mut self.payload, data);
        self
    }

    /// Appends an unsigned integer, canonically: big-endian, minimal length,
    /// with zero encoding as the empty string.
    pub fn append_u64(&mut self, value: u64) -> &mut Self {
        encode_bytes(&mut self.payload, trim_leading_zeros(&value.to_be_bytes()));
        self
    }

    /// Appends a 128-bit unsigned integer. Ether values exceed 64 bits: the
    /// total supply is around 1.2e26 wei, and `u64` tops out near 1.8e19.
    pub fn append_u128(&mut self, value: u128) -> &mut Self {
        encode_bytes(&mut self.payload, trim_leading_zeros(&value.to_be_bytes()));
        self
    }

    /// Appends already-encoded RLP, for nesting a finished list.
    pub fn append_raw(&mut self, encoded: &[u8]) -> &mut Self {
        self.payload.extend_from_slice(encoded);
        self
    }

    /// Wraps the accumulated items in a list header.
    pub fn finish(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.payload.len() + 9);
        encode_list_payload(&mut out, &self.payload);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_bytes(&mut out, data);
        out
    }

    /// The canonical examples from the Ethereum Yellow Paper and wiki. These
    /// are the reference points every RLP implementation is checked against.
    #[test]
    fn matches_the_published_reference_encodings() {
        assert_eq!(bytes(b"dog"), vec![0x83, b'd', b'o', b'g']);
        assert_eq!(bytes(b""), vec![0x80]);
        assert_eq!(bytes(&[0x00]), vec![0x00], "a single zero byte is itself");
        assert_eq!(bytes(&[0x0f]), vec![0x0f], "single low byte needs no header");
        assert_eq!(bytes(&[0x04, 0x00]), vec![0x82, 0x04, 0x00]);

        // 56 bytes crosses the short/long boundary.
        let long = vec![b'a'; 56];
        let encoded = bytes(&long);
        assert_eq!(encoded[0], 0xb8, "long string header");
        assert_eq!(encoded[1], 56, "length of length is one byte, value 56");
        assert_eq!(encoded.len(), 58);
    }

    #[test]
    fn empty_list_is_a_bare_header() {
        assert_eq!(RlpList::new().finish(), vec![0xc0]);
    }

    #[test]
    fn list_of_strings_matches_the_reference() {
        let mut l = RlpList::new();
        l.append_bytes(b"cat").append_bytes(b"dog");
        assert_eq!(
            l.finish(),
            vec![0xc8, 0x83, b'c', b'a', b't', 0x83, b'd', b'o', b'g']
        );
    }

    /// Zero must encode as the empty string, not as a zero byte. This is the
    /// single most common RLP bug and it silently changes every signing hash
    /// in which a zero field appears -- which, for a first transaction from a
    /// fresh account, means the nonce.
    #[test]
    fn integers_are_canonical_with_zero_as_empty_string() {
        let mut l = RlpList::new();
        l.append_u64(0);
        assert_eq!(l.finish(), vec![0xc1, 0x80]);

        let mut l = RlpList::new();
        l.append_u64(15);
        assert_eq!(l.finish(), vec![0xc1, 0x0f]);

        let mut l = RlpList::new();
        l.append_u64(1024);
        assert_eq!(l.finish(), vec![0xc3, 0x82, 0x04, 0x00]);
    }

    #[test]
    fn u128_carries_values_beyond_the_range_of_u64() {
        // 1e26 wei, above u64::MAX and within the scale of total ether supply.
        let big: u128 = 100_000_000_000_000_000_000_000_000;
        let mut l = RlpList::new();
        l.append_u128(big);
        let encoded = l.finish();
        // 1e26 needs 11 bytes big-endian.
        assert_eq!(encoded[1], 0x80 + 11);
    }

    /// A signature is ~7.8 KB, far past the 55-byte boundary, so the long-form
    /// header path is exercised by every post-quantum transaction.
    #[test]
    fn signature_sized_payloads_use_a_two_byte_length() {
        let sig = vec![0xAB; 7856];
        let encoded = bytes(&sig);
        assert_eq!(encoded[0], 0xb9, "0xb7 + 2 length bytes");
        assert_eq!(&encoded[1..3], &[0x1e, 0xb0], "7856 big-endian");
        assert_eq!(encoded.len(), 3 + 7856);
    }

    /// Distinct field values must not collide into the same encoding, or two
    /// different transactions would share a signing hash.
    #[test]
    fn distinct_field_values_encode_distinctly() {
        let mut a = RlpList::new();
        a.append_u64(1).append_u64(2);
        let mut b = RlpList::new();
        b.append_u64(2).append_u64(1);
        assert_ne!(a.finish(), b.finish());

        // Length prefixes must keep concatenation unambiguous.
        let mut c = RlpList::new();
        c.append_bytes(b"ab").append_bytes(b"c");
        let mut d = RlpList::new();
        d.append_bytes(b"a").append_bytes(b"bc");
        assert_ne!(c.finish(), d.finish());
    }
}
