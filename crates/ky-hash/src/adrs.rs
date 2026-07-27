//! Hash addresses (`ADRS`) as specified in FIPS 205 section 4.2.
//!
//! An address identifies the exact position in the SLH-DSA hypertree at which a
//! tweakable hash is being evaluated. It is what makes each hash call domain
//! separated from every other one: the same input hashed at two different
//! addresses yields unrelated outputs.
//!
//! Two encodings exist. The full 32-byte form is used by the SHAKE parameter
//! sets. The SHA-2 sets use a 22-byte compressed form so that the
//! `PK.seed || padding || ADRS^c` prefix fits neatly into SHA-256's block
//! structure -- a detail that Phase 9 exploits for midstate precomputation.

/// Address type tags. The tag selects which of the trailing words are
/// meaningful, and provides domain separation between the WOTS+, FORS, and
/// hypertree layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum AdrsType {
    /// Hashes within a WOTS+ chain.
    WotsHash = 0,
    /// Compression of a WOTS+ public key.
    WotsPk = 1,
    /// Nodes of a hypertree (XMSS) tree.
    Tree = 2,
    /// Nodes of a FORS tree.
    ForsTree = 3,
    /// Compression of the FORS tree roots.
    ForsRoots = 4,
    /// Generation of a WOTS+ secret key element.
    WotsPrf = 5,
    /// Generation of a FORS secret key element.
    ForsPrf = 6,
}

/// Byte offsets into the 32-byte address.
mod off {
    pub const LAYER: usize = 0;
    pub const TREE: usize = 4;
    pub const TYPE: usize = 16;
    /// Key pair address for WOTS+/FORS types.
    pub const WORD1: usize = 20;
    /// Chain address, or tree height.
    pub const WORD2: usize = 24;
    /// Hash address, or tree index.
    pub const WORD3: usize = 28;
}

/// A 32-byte SLH-DSA hash address.
///
/// All multi-byte fields are big-endian. The tree address is nominally 12 bytes
/// wide; since the total hypertree height never exceeds 68 bits, we only ever
/// populate the low 8 bytes and leave the upper 4 as zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Adrs {
    bytes: [u8; 32],
}

impl Default for Adrs {
    fn default() -> Self {
        Self::new()
    }
}

impl Adrs {
    /// A zeroed address.
    pub const fn new() -> Self {
        Adrs { bytes: [0u8; 32] }
    }

    /// The full 32-byte encoding, used by the SHAKE parameter sets.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// The 22-byte compressed encoding, used by the SHA-2 parameter sets.
    ///
    /// Retains only the least significant byte of the layer address, the low
    /// 8 bytes of the tree address, the least significant byte of the type,
    /// and all three trailing words.
    #[inline]
    pub fn compressed(&self) -> [u8; 22] {
        let mut out = [0u8; 22];
        out[0] = self.bytes[off::LAYER + 3];
        out[1..9].copy_from_slice(&self.bytes[off::TREE + 4..off::TREE + 12]);
        out[9] = self.bytes[off::TYPE + 3];
        out[10..22].copy_from_slice(&self.bytes[off::WORD1..32]);
        out
    }

    #[inline]
    fn set_u32(&mut self, offset: usize, value: u32) {
        self.bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }

    #[inline]
    fn get_u32(&self, offset: usize) -> u32 {
        u32::from_be_bytes(self.bytes[offset..offset + 4].try_into().unwrap())
    }

    /// Sets the hypertree layer. Layer 0 is the bottom (the layer whose WOTS+
    /// keys sign FORS roots); layer `d-1` holds the public root.
    #[inline]
    pub fn set_layer(&mut self, layer: u32) -> &mut Self {
        self.set_u32(off::LAYER, layer);
        self
    }

    /// Sets the tree address within the current layer.
    #[inline]
    pub fn set_tree(&mut self, tree: u64) -> &mut Self {
        // Upper 4 bytes of the 12-byte field stay zero.
        self.bytes[off::TREE..off::TREE + 4].fill(0);
        self.bytes[off::TREE + 4..off::TREE + 12].copy_from_slice(&tree.to_be_bytes());
        self
    }

    /// Sets the address type and clears the three trailing words.
    ///
    /// FIPS 205 specifies this as a single operation (`ADRS.setTypeAndClear`)
    /// precisely so that stale word values from a previous type cannot leak
    /// into the next hash and silently break domain separation.
    #[inline]
    pub fn set_type(&mut self, ty: AdrsType) -> &mut Self {
        self.set_u32(off::TYPE, ty as u32);
        self.bytes[off::WORD1..32].fill(0);
        self
    }

    /// Sets the key pair address (which WOTS+/FORS key within this tree).
    #[inline]
    pub fn set_key_pair(&mut self, kp: u32) -> &mut Self {
        self.set_u32(off::WORD1, kp);
        self
    }

    /// Reads back the key pair address.
    #[inline]
    pub fn key_pair(&self) -> u32 {
        self.get_u32(off::WORD1)
    }

    /// Sets the WOTS+ chain index.
    #[inline]
    pub fn set_chain(&mut self, chain: u32) -> &mut Self {
        self.set_u32(off::WORD2, chain);
        self
    }

    /// Sets the position within a WOTS+ chain.
    #[inline]
    pub fn set_hash(&mut self, hash: u32) -> &mut Self {
        self.set_u32(off::WORD3, hash);
        self
    }

    /// Sets the height of the node being computed within a tree.
    #[inline]
    pub fn set_tree_height(&mut self, height: u32) -> &mut Self {
        self.set_u32(off::WORD2, height);
        self
    }

    /// Sets the horizontal index of the node being computed within a tree.
    #[inline]
    pub fn set_tree_index(&mut self, index: u32) -> &mut Self {
        self.set_u32(off::WORD3, index);
        self
    }

    /// Reads back the tree index.
    #[inline]
    pub fn tree_index(&self) -> u32 {
        self.get_u32(off::WORD3)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compressed_form_selects_the_expected_bytes() {
        let mut a = Adrs::new();
        a.set_layer(0x01020304)
            .set_tree(0x0A0B0C0D0E0F1011)
            .set_type(AdrsType::ForsTree)
            .set_key_pair(0x11223344)
            .set_tree_height(0x55667788)
            .set_tree_index(0x99AABBCC);

        let c = a.compressed();
        assert_eq!(c[0], 0x04, "layer keeps only its least significant byte");
        assert_eq!(&c[1..9], &[0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11]);
        assert_eq!(c[9], AdrsType::ForsTree as u8);
        assert_eq!(&c[10..14], &[0x11, 0x22, 0x33, 0x44]);
        assert_eq!(&c[14..18], &[0x55, 0x66, 0x77, 0x88]);
        assert_eq!(&c[18..22], &[0x99, 0xAA, 0xBB, 0xCC]);
    }

    #[test]
    fn set_type_clears_trailing_words() {
        let mut a = Adrs::new();
        a.set_type(AdrsType::WotsHash)
            .set_key_pair(0xFFFF_FFFF)
            .set_chain(0xFFFF_FFFF)
            .set_hash(0xFFFF_FFFF);

        // Switching type must not carry the old words forward.
        a.set_type(AdrsType::WotsPk);
        assert_eq!(&a.as_bytes()[20..32], &[0u8; 12]);
    }

    #[test]
    fn tree_address_occupies_the_low_eight_bytes() {
        let mut a = Adrs::new();
        a.set_tree(0xDEAD_BEEF_CAFE_F00D);
        assert_eq!(&a.as_bytes()[4..8], &[0, 0, 0, 0]);
        assert_eq!(
            &a.as_bytes()[8..16],
            &[0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xF0, 0x0D]
        );
    }
}
