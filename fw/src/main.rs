//! DV300 development firmware for the ESP32-S3.
//!
//! **For the bench, not for hiding anywhere.** It runs the real vault and the
//! real server, but the hotspot also opens at a key press, its password is
//! public, and the debug ports are open. Pins and behaviour are in `board.rs`.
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
//! | `o` | pretend somebody opened the box |
//! | `c` | show the capacitance readings, or stop showing them |
//! | `r` | rotate now, and say how long it took |
//! | `w` | hang on purpose: with a sensor connected, the watchdog restarts the chip within two seconds and the vault should survive |
//! | `s` | software reset: the vault should survive |
//!
//! The dance opens the hotspot too.
//!
//! And the board's RESET button pulls EN low: everything should be gone.
//!
//! There is deliberately no code here that can burn an eFuse. That is done once
//! per box from a PC, with Espressif's own tool.

#![no_std]
#![no_main]

mod board;
mod hotspot;
mod ram_test;
mod tamper;

use core::cell::RefCell;
use core::ptr::addr_of_mut;

use dv300_link::channel::public_key;
use dv300_sense::dance::Dance;
use dv300_vault::vault::Vault;
use embassy_executor::Spawner;
use embassy_futures::select::{select, select3, Either3};
use embassy_time::{Duration, Instant, Timer};
use esp_hal::clock::CpuClock;
use esp_hal::gpio::{Input, InputConfig};
use esp_hal::rng::{Trng, TrngSource};
use esp_hal::system::{reset_reason, software_reset};
use esp_hal::timer::timg::TimerGroup;
use esp_hal::uart::{Config, UartRx};
use esp_println::println;
use static_cell::StaticCell;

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
    let p = board::Board::new(p);
    println!("\nDV300 development firmware. Last reset: {:?}", reset_reason());
    ram_test::report_and_refill();

    // SAFETY: the only reference ever made to it.
    let vault = unsafe { &mut (*addr_of_mut!(VAULT)).0 };
    let survived = vault.on_boot();
    println!("the vault {}", if survived { "survived" } else { "is blank" });

    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: esp_bootloader_esp_idf::RECLAIMED_MEMORY_SIZE);
    esp_alloc::heap_allocator!(size: 64 * 1024);
    esp_rtos::start(TimerGroup::new(p.scheduler_timer).timer0);

    let mut console =
        UartRx::new(p.console, Config::default()).expect("valid settings").with_rx(p.console_rx).into_async();
    // The generator is only truly random with the ADC or the radio running.
    let noise = TrngSource::new(p.rng, p.adc);
    let trng = Trng::try_new().expect("just enabled");

    if !survived {
        let mut fresh = [0; 32];
        trng.read(&mut fresh);
        vault.init(&fresh).expect("enough randomness");
    }
    // Public. The same after a reset means the same box.
    let key = vault.box_key().map(|secret| public_key(&secret)).unwrap_or_default();
    println!("box key {:02x?}...; {}", &key[..4], describe(vault));

    // Everything below runs on one executor and never holds a borrow across an
    // await, so there is always exactly one user at a time.
    static SHARED: StaticCell<RefCell<&'static mut Vault>> = StaticCell::new();
    let vault: &'static RefCell<_> = SHARED.init(RefCell::new(vault));
    spawner.spawn(tamper::watch(p.shell, vault).expect("spawned once"));

    let pin = Input::new(p.dance, InputConfig::default().with_pull(board::DANCE_PULL));
    let mut dance = Dance::new(board::DANCE);
    println!("h = hotspot, o = opened, c = readings, r = rotate, w = hang, s = software reset");
    let mut rotate_at = Instant::now() + ROTATE_EVERY;
    loop {
        let mut key = [0];
        let event = select3(console.read_async(&mut key), danced(&pin, &mut dance), Timer::at(rotate_at)).await;
        let rotate = match event {
            Either3::First(Ok(_)) => match key[0] {
                b'h' if tamper::may_open() => break,
                b'h' => {
                    println!("not while the shell is unwatched");
                    false
                }
                b'o' => tamper::opened(vault),
                b'c' => {
                    tamper::toggle_readings();
                    false
                }
                b's' => software_reset(),
                b'w' => hang(),
                b'r' => true,
                _ => false,
            },
            Either3::First(Err(_)) => false,
            Either3::Second(()) if tamper::may_open() => break,
            Either3::Second(()) => false,
            Either3::Third(()) => true,
        };
        if rotate {
            rotate_at = Instant::now() + ROTATE_EVERY;
        }
        let mut vault = vault.borrow_mut();
        if rotate && vault.is_live() {
            let mut fresh = [0; 32];
            trng.read(&mut fresh);
            let start = Instant::now();
            let ok = vault.rotate(&fresh);
            println!("rotated in {} us; {}", start.elapsed().as_micros(), if ok { describe(&vault) } else { "WIPED" });
        }
    }

    // The radio needs the ADC, and is a noise source of its own.
    drop(trng);
    if noise.try_disable().is_err() {
        println!("the noise source is still in use");
    }
    select(hotspot::run(spawner, p.wifi, vault), Timer::after(HOTSPOT_FOR)).await;
    println!("hotspot off");
    software_reset()
}

fn hang() -> ! {
    println!("hanging");
    loop {
        core::hint::spin_loop();
    }
}

/// Returns once the owner has done the dance.
async fn danced(pin: &Input<'_>, dance: &mut Dance) {
    while !dance.poll(pin.level() == board::DANCE_PRESSED, Instant::now().as_millis() as u32) {
        Timer::after(Duration::from_millis(5)).await;
    }
}

/// Don't sit there with an open session in RAM. The vault survives this.
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    println!("{info}");
    software_reset()
}
