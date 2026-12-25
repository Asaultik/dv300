//! The conversation between a phone and the box.
//!
//! Frames, each preceded by its length as two bytes, big end first:
//!
//! ```text
//! phone                                     box
//! [0]                                  -->                only when setting up
//!                                      <--  [0] box public key, or hangs up if
//!                                           it already holds something
//!
//! [1] Noise message 1                  -->
//!                                      <--  Noise message 2
//! encrypted request                    -->
//!                                      <--  encrypted response, and so on
//! ```
//!
//! The encryption is `Noise_NK`: the phone knows the box's public key
//! beforehand, from where the owner published it. Only the box with the
//! matching secret can answer, and that secret dies when the box is opened.
//!
//! * [`message`]: requests and responses.
//! * [`channel`]: the encryption.
//! * [`server`]: the box's side, as a state machine that eats frames.
//!
//! `no_std` with an allocator, which the Noise library needs.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod channel;
pub mod message;
pub mod server;

/// No frame is longer than this, in either direction.
pub const MAX_FRAME: usize = 256;

/// First byte of the first frame.
pub const ASK_KEY: u8 = 0;
pub const HANDSHAKE: u8 = 1;
