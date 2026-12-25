//! What the phone gives the box, and gets back for a correct PIN.
//!
//! ```text
//! root     = Argon2id(PIN, salt)              on the phone, expensive
//! k_pin    = HKDF(root, "seal")               never leaves the phone
//! auth     = HKDF(root, "auth")               sent to the box to prove the PIN
//! verifier = HKDF(auth, "verifier")           stored by the box
//! sealed   = AEAD(k_pin, private key)         stored by the box
//! ```
//!
//! Someone who dumps the box can test guesses against `sealed` or `verifier`.
//! Both cost a full Argon2id per guess, so having the verifier is no shortcut.

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::kdf::hkdf32;

pub const SALT_LEN: usize = 16;
pub const AUTH_LEN: usize = 32;
/// Padded private key and its tag. One size for all, so it reveals nothing.
pub const SEALED_LEN: usize = 128 + 16;

const VERIFIER: &[u8] = b"dv300/v1/verifier";

/// Proof that the sender knows the PIN.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Auth(pub [u8; AUTH_LEN]);

impl Auth {
    pub fn verifier(&self) -> [u8; 32] {
        *hkdf32(&self.0, &[VERIFIER])
    }
}

/// The part a phone needs before it can use the PIN. Not secret: anyone who
/// completes the dance may read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hello {
    /// Which Argon2id cost was used. Meaningful to the phone only.
    pub kdf_version: u8,
    pub salt: [u8; SALT_LEN],
}

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Record {
    #[zeroize(skip)]
    pub hello: Hello,
    pub verifier: [u8; 32],
    pub sealed: [u8; SEALED_LEN],
}

/// Never prints the contents.
impl core::fmt::Debug for Record {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Record(..)")
    }
}
