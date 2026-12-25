//! DV300 development firmware for the ESP32-S3.
//!
//! **For the bench, not for hiding anywhere.** It runs the real vault and the
//! real server, but the hotspot opens at a key press, its password is public,
//! there is no tamper sensing, and the debug ports are open.
//!
//! ```sh
//! cd fw && cargo run --release      # use the board's UART port, not "USB"
//! ```
//!
//! Keys in the serial console:
//!
//! | Key | Does |
//! | --- | --- |
//! | `h` | hotspot on for five minutes, then a reset turns it off |
//! | `r` | rotate now, and say how long it took |
//! | `s` | software reset: the vault should survive |
//!
//! And the board's RESET button pulls EN low: everything should be gone.
//!
//! There is deliberately no code here that can burn an eFuse. That is done once
//! per box from a PC, with Espressif's own tool.

#![no_std]
#![no_main]

mod hotspot;
mod ram_test;

use core::ptr::addr_of_mut;

use dv300_link::channel::public_key;
use dv300_vault::vault::Vault;
use embassy_executor::Spawner;
use embassy_futures::select::{select, Either};
use embassy_time::{Duration, Instant, Timer};
use esp_hal::clock::CpuClock;
use esp_hal::rng::{Trng, TrngSource};
use esp_hal::system::{reset_reason, software_reset};
use esp_hal::timer::timg::TimerGroup;
use esp_hal::uart::{Config, UartRx};
use esp_println::println;

esp_bootloader_esp_idf::esp_app_desc!();

const ROTATE_EVERY: Duration = Duration::from_secs(5 * 60);
const HOTSPOT_FOR: Duration = Duration::from_secs(5 * 60);

#[repr(transparent)]
struct Kept(Vault);

// SAFETY: a `Vault` is integers and byte arrays only, valid whatever they hold.
unsafe impl esp_hal::Persistable for Kept {}

/// RTC memory survives every reset except those that cut its power, and
/// esp-hal zeroes it after those.
#[esp_hal::ram(unstable(rtc_fast, persistent))]
static mut VAULT: Kept = Kept(Vault::new());

fn describe(vault: &Vault) -> &'static str {
    match (vault.is_live(), vault.hello()) {
        (false, _) => "vault: blank",
        (true, None) => "vault: live, no key loaded",
        (true, Some(_)) => "vault: holding a key",
    }
}

#[esp_hal::main]
async fn main(spawner: Spawner) -> ! {
    let p = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));
    println!("\nDV300 development firmware. Last reset: {:?}", reset_reason());
    ram_test::report_and_refill();

    // SAFETY: the only reference ever made to it.
    let vault = unsafe { &mut (*addr_of_mut!(VAULT)).0 };
    let survived = vault.on_boot();
    println!("the vault {}", if survived { "survived" } else { "is blank" });

    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: esp_bootloader_esp_idf::RECLAIMED_MEMORY_SIZE);
    esp_alloc::heap_allocator!(size: 64 * 1024);
    esp_rtos::start(TimerGroup::new(p.TIMG0).timer0);

    let mut console = UartRx::new(p.UART0, Config::default()).expect("valid settings").with_rx(p.GPIO44).into_async();
    // The generator is only truly random with the ADC or the radio running.
    let noise = TrngSource::new(p.RNG, p.ADC1);
    let trng = Trng::try_new().expect("just enabled");

    if !survived {
        let mut fresh = [0; 32];
        trng.read(&mut fresh);
        vault.init(&fresh).expect("enough randomness");
    }
    // Public. The same after a reset means the same box.
    let key = vault.box_key().map(|secret| public_key(&secret)).unwrap_or_default();
    println!("box key {:02x?}...; {}", &key[..4], describe(vault));
    println!("h = hotspot, r = rotate, s = software reset");
    loop {
        let mut key = [0];
        let rotate = match select(console.read_async(&mut key), Timer::after(ROTATE_EVERY)).await {
            Either::First(Ok(_)) => match key[0] {
                b'h' => break,
                b's' => software_reset(),
                b'r' => true,
                _ => false,
            },
            Either::First(Err(_)) => false,
            Either::Second(()) => true,
        };
        if rotate && vault.is_live() {
            let mut fresh = [0; 32];
            trng.read(&mut fresh);
            let start = Instant::now();
            let ok = vault.rotate(&fresh);
            println!("rotated in {} us; {}", start.elapsed().as_micros(), if ok { describe(vault) } else { "WIPED" });
        }
    }

    // The radio needs the ADC, and is a noise source of its own.
    drop(trng);
    if noise.try_disable().is_err() {
        println!("the noise source is still in use");
    }
    select(hotspot::run(spawner, p.WIFI, vault), Timer::after(HOTSPOT_FOR)).await;
    println!("hotspot off");
    software_reset()
}

/// Don't sit there with an open session in RAM. The vault survives this.
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    println!("{info}");
    software_reset()
}
