//! HKDF-SHA256, for deriving one key from another.

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

/// `info` is the concatenation of `parts`. Begin it with a label that is used
/// for one purpose only.
pub fn hkdf32(ikm: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, ikm).expand_multi_info(parts, &mut out[..]).expect("32 bytes is a valid HKDF length");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_answer() {
        // "hkdf" in tools/kat.py.
        let hex: String = hkdf32(&[0; 32], &[b"la", b"bel"]).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "63787e3b0f7507950a3e4f321edb63b92978770da0d2b70d2a8ce1ca5b7b2413");
    }
}
