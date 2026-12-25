//! The phone or PC side of a DV300. This is the only place the PIN and the
//! usable private key ever exist.
//!
//! See `dv300_vault::record` for what is derived from what.

#![forbid(unsafe_code)]

pub mod connection;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce, Tag};
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

use dv300_vault::kdf::hkdf32;
use dv300_vault::record::{Auth, Hello, Record, SALT_LEN, SEALED_LEN};

/// Longest private key that fits. An `age` post-quantum identity is 77 bytes.
pub const MAX_SECRET_LEN: usize = PLAIN_LEN - 1;
/// The Argon2id cost for new records.
pub const KDF_VERSION: u8 = 1;

const TAG_LEN: usize = 16;
const PLAIN_LEN: usize = SEALED_LEN - TAG_LEN;

const SEAL: &[u8] = b"dv300/v1/seal";
const AUTH: &[u8] = b"dv300/v1/auth";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    EmptyPin,
    /// Empty, or longer than [`MAX_SECRET_LEN`].
    SecretLength,
    /// The box asked for a cost this version doesn't know. Costs are a fixed
    /// list, so that a fake box can't ask for a cheap one.
    KdfVersion,
    /// Not enough memory for Argon2id.
    Memory,
    /// The record doesn't open with this PIN, or was altered.
    Unsealable,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Error::EmptyPin => "the PIN is empty",
            Error::SecretLength => "the key is empty or too long",
            Error::KdfVersion => "the box uses a newer format than this program knows",
            Error::Memory => "not enough free memory",
            Error::Unsealable => "the key could not be decrypted",
        })
    }
}

impl std::error::Error for Error {}

struct Cost {
    kib: u32,
    passes: u32,
}

fn cost(version: u8) -> Result<Cost, Error> {
    match version {
        1 => Ok(Cost { kib: 256 * 1024, passes: 3 }),
        _ => Err(Error::KdfVersion),
    }
}

/// The same PIN typed on another keyboard must give the same bytes, since
/// there are only three tries. Composes accents ("й" can be one character or
/// two), drops spaces at the ends, and makes any run of spaces a single one.
/// Upper and lower case stay different.
fn normalise(pin: &str) -> Zeroizing<String> {
    // Big enough up front that the string never moves and leaves a copy.
    let mut out = Zeroizing::new(String::with_capacity(pin.len() * 3 + 4));
    for c in pin.split_whitespace().flat_map(|word| std::iter::once(' ').chain(word.chars())).skip(1).nfc() {
        out.push(c);
    }
    out
}

/// What the PIN turns into. Slow to make; keep it for as long as the
/// connection lasts and no longer.
pub struct PinKeys {
    hello: Hello,
    k_pin: Zeroizing<[u8; 32]>,
    auth: Auth,
}

impl PinKeys {
    /// Runs Argon2id: takes 256 MiB of memory and a noticeable moment.
    pub fn derive(pin: &str, hello: Hello) -> Result<Self, Error> {
        Self::derive_at(pin, hello, cost(hello.kdf_version)?)
    }

    fn derive_at(pin: &str, hello: Hello, cost: Cost) -> Result<Self, Error> {
        let pin = normalise(pin);
        if pin.is_empty() {
            return Err(Error::EmptyPin);
        }
        let params = Params::new(cost.kib, cost.passes, 1, Some(32)).expect("costs are fixed and valid");
        let mut memory: Vec<Block> = Vec::new();
        memory.try_reserve_exact(params.block_count()).map_err(|_| Error::Memory)?;
        memory.resize(params.block_count(), Block::default());
        let mut root = Zeroizing::new([0u8; 32]);
        let result = Argon2::new(Algorithm::Argon2id, Version::V0x13, params).hash_password_into_with_memory(
            pin.as_bytes(),
            &hello.salt,
            &mut root[..],
            &mut memory,
        );
        memory.iter_mut().for_each(Zeroize::zeroize);
        result.expect("lengths are fixed and valid");
        Ok(Self { hello, k_pin: hkdf32(&root[..], &[SEAL]), auth: Auth(*hkdf32(&root[..], &[AUTH])) })
    }

    /// What to send to the box.
    pub fn auth(&self) -> &Auth {
        &self.auth
    }

    fn aad(&self) -> [u8; 1 + SALT_LEN] {
        let mut aad = [self.hello.kdf_version; 1 + SALT_LEN];
        aad[1..].copy_from_slice(&self.hello.salt);
        aad
    }

    /// Encrypt `secret` for the box. Private: these keys may seal only once,
    /// because the nonce is fixed. [`seal`] makes new ones every time.
    fn seal(self, secret: &[u8]) -> Result<Record, Error> {
        if secret.is_empty() || secret.len() > MAX_SECRET_LEN {
            return Err(Error::SecretLength);
        }
        let mut plain = Zeroizing::new([0u8; PLAIN_LEN]);
        plain[0] = secret.len() as u8;
        plain[1..=secret.len()].copy_from_slice(secret);
        let tag = ChaCha20Poly1305::new(Key::from_slice(&self.k_pin[..]))
            .encrypt_in_place_detached(&Nonce::default(), &self.aad(), &mut plain[..])
            .expect("buffer within ChaCha20-Poly1305 limits");
        let mut sealed = [0u8; SEALED_LEN];
        sealed[..PLAIN_LEN].copy_from_slice(&plain[..]);
        sealed[PLAIN_LEN..].copy_from_slice(&tag);
        Ok(Record { hello: self.hello, verifier: self.auth.verifier(), sealed })
    }

    /// Decrypt what the box handed back.
    pub fn open(&self, record: &Record) -> Result<Zeroizing<Vec<u8>>, Error> {
        let (ciphertext, tag) = record.sealed.split_at(PLAIN_LEN);
        let mut plain = Zeroizing::new([0u8; PLAIN_LEN]);
        plain.copy_from_slice(ciphertext);
        ChaCha20Poly1305::new(Key::from_slice(&self.k_pin[..]))
            .decrypt_in_place_detached(&Nonce::default(), &self.aad(), &mut plain[..], Tag::from_slice(tag))
            .map_err(|_| Error::Unsealable)?;
        let secret = plain[1..].get(..plain[0] as usize).ok_or(Error::Unsealable)?;
        Ok(Zeroizing::new(secret.to_vec()))
    }
}

/// Encrypt `secret` under `pin`, ready to load into a box. `salt` must be new
/// random bytes every time, for every box.
pub fn seal(pin: &str, secret: &[u8], salt: [u8; SALT_LEN]) -> Result<Record, Error> {
    PinKeys::derive(pin, Hello { kdf_version: KDF_VERSION, salt })?.seal(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cheap(pin: &str, salt: u8) -> PinKeys {
        let hello = Hello { kdf_version: 1, salt: [salt; SALT_LEN] };
        PinKeys::derive_at(pin, hello, Cost { kib: 8, passes: 1 }).unwrap()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn opens_with_the_right_pin_only() {
        let longest = [9; MAX_SECRET_LEN];
        for secret in [&b"k"[..], b"AGE-SECRET-KEY-PQ-1EXAMPLE", &longest] {
            let r = cheap("correct horse", 1).seal(secret).unwrap();
            assert_eq!(&cheap("correct horse", 1).open(&r).unwrap()[..], secret);
            assert_eq!(cheap("Correct horse", 1).open(&r), Err(Error::Unsealable));
            assert_eq!(cheap("correct horse", 2).open(&r), Err(Error::Unsealable));
        }
    }

    #[test]
    fn altered_records_do_not_open() {
        let r = cheap("1234", 1).seal(b"secret").unwrap();
        for i in 0..SEALED_LEN {
            let mut bad = r.clone();
            bad.sealed[i] ^= 1;
            assert_eq!(cheap("1234", 1).open(&bad), Err(Error::Unsealable));
        }
    }

    #[test]
    fn keyboards_do_not_matter() {
        let auth = |pin| cheap(pin, 1).auth().0;
        assert_eq!(auth(" two  words\n"), auth("two words"));
        assert_eq!(auth("мо\u{0438}\u{0306}"), auth("мо\u{0439}"));
        assert_eq!(auth("a\u{00a0}b"), auth("a b"));
        assert_ne!(auth("twowords"), auth("two words"));
        assert_ne!(auth("Two words"), auth("two words"));
    }

    #[test]
    fn refuses_bad_input() {
        let hello = Hello { kdf_version: 1, salt: [0; SALT_LEN] };
        assert_eq!(PinKeys::derive(" \n", hello).err(), Some(Error::EmptyPin));
        for v in [0, 2, 255] {
            assert_eq!(PinKeys::derive("1", Hello { kdf_version: v, ..hello }).err(), Some(Error::KdfVersion));
        }
        assert_eq!(cheap("1", 1).seal(b"").err(), Some(Error::SecretLength));
        assert_eq!(cheap("1", 1).seal(&[1; MAX_SECRET_LEN + 1]).err(), Some(Error::SecretLength));
    }

    /// Computed separately by tools/kat.py, at the real Argon2id cost. Pins
    /// down that `auth` and the sealing key both come from the expensive root.
    #[test]
    fn known_answers() {
        let keys = PinKeys::derive("мой PIN 1234", Hello { kdf_version: 1, salt: [2; SALT_LEN] }).unwrap();
        assert_eq!(hex(&keys.auth().0), KAT_AUTH);
        let r = keys.seal(b"AGE-SECRET-KEY-PQ-1EXAMPLE").unwrap();
        assert_eq!(hex(&r.verifier), KAT_VERIFIER);
        assert_eq!(hex(&r.sealed), KAT_SEALED);
    }

    const KAT_AUTH: &str = "14e70e6b41de343651a87a1f14d1ae81f72631c482ec266936e0b7333e160e9f";
    const KAT_VERIFIER: &str = "2ae0a970ac7e51e732c683787f3966de9811f8bb0eb00b29073675e309d3dc41";
    const KAT_SEALED: &str = "0d28335dc763ce49088db463686d98bff3c03f48f7d7b244d29f5451a67fb702b28e66dde9f64bfa106a449cb562050aedec4f342e19cde0ea195cbd9afa6ca95052ed131540c9743004e935d13acd32a1413fbc096f123b88be96e228fd8fcab15f7f3aab7d9f9f4e6bacd903693953c757fc7ef7097c0d402a8c6e406a81b67a0520327db43e93f7843a9cb5a9a8ae";
}
