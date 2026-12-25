//! What is left in RAM after a reset?
//!
//! The design counts on two things: pulling EN low destroys everything, and a
//! software reset destroys nothing. This fills some RAM with a known pattern
//! and, after the next reset, counts the bits that still match. Half of them
//! matching is what noise looks like; anything clearly above that means the
//! chip remembers.
//!
//! The usual ways to keep a variable across a reset don't work here: esp-hal
//! zeroes those after a power-on reset, and a reset through EN looks like one.
//! That would hide exactly what an attacker, who runs other code, could read.
//! So this uses memory that nothing else touches.

use core::mem::MaybeUninit;
use core::ptr::addr_of_mut;

use esp_println::println;

const WORDS: usize = 256;

#[link_section = ".uninit.RAM_TEST"]
static mut MAIN_RAM: MaybeUninit<[u32; WORDS]> = MaybeUninit::uninit();

/// The middle of both RTC memories. The vault is at the start of the fast one,
/// and the bootloader may use the end.
const RTC_FAST: *mut u32 = 0x600F_F000 as *mut u32;
const RTC_SLOW: *mut u32 = 0x5000_1000 as *mut u32;

fn regions() -> [(&'static str, *mut u32); 3] {
    [("main RAM", addr_of_mut!(MAIN_RAM).cast()), ("RTC fast RAM", RTC_FAST), ("RTC slow RAM", RTC_SLOW)]
}

/// Looks random, always the same (xorshift).
fn pattern() -> impl Iterator<Item = u32> {
    let mut x = 0x2545_F491u32;
    core::iter::repeat_with(move || {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x
    })
    .take(WORDS)
}

/// Print what survived, then lay down the pattern for the next reset. Call
/// once, early.
pub fn report_and_refill() {
    println!("RAM left over from before the reset (50% = noise, 100% = all of it):");
    for (name, start) in regions() {
        let mut same = 0;
        for (i, want) in pattern().enumerate() {
            // SAFETY: inside memory reserved for this, always readable.
            // Volatile, because the compiler considers it uninitialised.
            same += (unsafe { start.add(i).read_volatile() } ^ want).count_zeros();
        }
        let permille = same * 1000 / (WORDS as u32 * 32);
        println!("  {name:<13} {}.{}%", permille / 10, permille % 10);
        for (i, value) in pattern().enumerate() {
            // SAFETY: as above.
            unsafe { start.add(i).write_volatile(value) };
        }
    }
}
