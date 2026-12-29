//! What a DV300 notices about the outside world: its owner asking for the
//! hotspot ([`dance`]), and somebody getting at the shell ([`guard`], fed by a
//! capacitance chip such as the [`pcap04`]).
//!
//! No pins or clocks in here, so all of it runs in tests on a PC.

#![no_std]
#![forbid(unsafe_code)]

pub mod dance;
pub mod guard;
pub mod pcap04;
