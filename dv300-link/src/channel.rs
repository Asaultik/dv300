//! `Noise_NK_25519_ChaChaPoly_SHA256`, by the `snow` library.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use snow::params::{CipherChoice, DHChoice, HashChoice, NoiseParams};
use snow::resolvers::{CryptoResolver, DefaultResolver};
use snow::types::{Cipher, Dh, Hash, Random};
use snow::{Builder, HandshakeState, TransportState};
use zeroize::Zeroizing;

use crate::message::{Plain, LEN};
use crate::MAX_FRAME;

const PATTERN: &str = "Noise_NK_25519_ChaChaPoly_SHA256";
const PROLOGUE: &[u8] = b"dv300/v1/link";
const TAG_LEN: usize = 16;

/// The other side has the wrong key, or something was changed on the way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Broken;

/// Hands `snow` the 32 random bytes one handshake needs, once. On the box
/// there is no operating system for it to ask.
struct Resolver(Zeroizing<[u8; 32]>);
struct OneSeed(Option<Zeroizing<[u8; 32]>>);

impl Random for OneSeed {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), snow::Error> {
        match self.0.take() {
            Some(seed) if dest.len() == seed.len() => {
                dest.copy_from_slice(&seed[..]);
                Ok(())
            }
            _ => Err(snow::Error::Rng),
        }
    }
}

impl CryptoResolver for Resolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        Some(Box::new(OneSeed(Some(self.0.clone()))))
    }
    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        DefaultResolver.resolve_dh(choice)
    }
    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
        DefaultResolver.resolve_hash(choice)
    }
    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        DefaultResolver.resolve_cipher(choice)
    }
}

fn builder<'a>(seed: [u8; 32]) -> Builder<'a> {
    let params: NoiseParams = PATTERN.parse().expect("a valid pattern");
    Builder::with_resolver(params, Box::new(Resolver(Zeroizing::new(seed))))
        .prologue(PROLOGUE)
        .expect("the prologue is set once")
}

/// The public half of a box key.
pub fn public_key(secret: &[u8; 32]) -> [u8; 32] {
    let mut dh = DefaultResolver.resolve_dh(&DHChoice::Curve25519).expect("compiled in");
    dh.set(secret);
    dh.pubkey().try_into().expect("32 bytes")
}

/// The phone's half-finished handshake.
pub struct Initiator(HandshakeState);

impl Initiator {
    /// `seed` must be fresh random bytes. Returns the first message.
    pub fn new(box_key: &[u8; 32], seed: [u8; 32]) -> Result<(Self, Vec<u8>), Broken> {
        let mut state =
            builder(seed).remote_public_key(box_key).and_then(|b| b.build_initiator()).map_err(|_| Broken)?;
        let mut out = vec![0; MAX_FRAME];
        let n = state.write_message(&[], &mut out).map_err(|_| Broken)?;
        out.truncate(n);
        Ok((Self(state), out))
    }

    /// Fails unless the box holds the secret for the key we expected.
    pub fn finish(mut self, reply: &[u8]) -> Result<Channel, Broken> {
        let n = self.0.read_message(reply, &mut [0; MAX_FRAME]).map_err(|_| Broken)?;
        if n != 0 {
            return Err(Broken);
        }
        Ok(Channel(self.0.into_transport_mode().map_err(|_| Broken)?))
    }
}

/// The box's side in one step. Returns the reply too.
pub fn respond(box_secret: &[u8; 32], seed: [u8; 32], first: &[u8]) -> Result<(Channel, Vec<u8>), Broken> {
    let mut state =
        builder(seed).local_private_key(box_secret).and_then(|b| b.build_responder()).map_err(|_| Broken)?;
    if state.read_message(first, &mut [0; MAX_FRAME]).map_err(|_| Broken)? != 0 {
        return Err(Broken);
    }
    let mut out = vec![0; MAX_FRAME];
    let n = state.write_message(&[], &mut out).map_err(|_| Broken)?;
    out.truncate(n);
    Ok((Channel(state.into_transport_mode().map_err(|_| Broken)?), out))
}

/// An open, encrypted connection.
pub struct Channel(TransportState);

impl Channel {
    pub fn seal(&mut self, plain: &Plain) -> Result<Vec<u8>, Broken> {
        let mut out = vec![0; LEN + TAG_LEN];
        self.0.write_message(&plain[..], &mut out).map_err(|_| Broken)?;
        Ok(out)
    }

    pub fn open(&mut self, frame: &[u8]) -> Result<Plain, Broken> {
        if frame.len() != LEN + TAG_LEN {
            return Err(Broken);
        }
        let mut plain = Zeroizing::new([0; LEN]);
        self.0.read_message(frame, &mut plain[..]).map_err(|_| Broken)?;
        Ok(plain)
    }
}
