//! What the box keeps in RAM, and the rules for handing it out.
//!
//! The box holds the private key encrypted under the PIN and never sees the
//! PIN or the usable key: the phone does that part (`dv300-client`). What the
//! box adds is a limit on guesses, and forgetting everything at the right
//! moment.
//!
//! * [`record`]: what the phone hands over for safekeeping.
//! * [`vault`]: that record in RAM under a rotating master key, with the
//!   attempt counter and the wipe.
//!
//! `no_std`, no allocation, no unsafe, no hardware access. The firmware owns
//! the [`vault::Vault`] and passes in randomness.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod kdf;
pub mod record;
pub mod vault;
