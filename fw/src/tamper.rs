//! Watches the shell for as long as the box runs, hotspot or not.
//!
//! For another chip, replace [`Sensor`]; nothing else knows about the PCap04.

use core::cell::RefCell;
use core::ptr::addr_of_mut;
use core::sync::atomic::{AtomicBool, Ordering::Relaxed};

use dv300_sense::guard::{Guard, Verdict};
use dv300_sense::pcap04::Pcap04;
use dv300_vault::vault::Vault;
use embassy_time::{with_timeout, Duration, Ticker, Timer};
use embedded_hal_bus::spi::ExclusiveDevice;
use esp_hal::delay::Delay;
use esp_hal::gpio::{Input, InputConfig, Level, Output, OutputConfig, Pull};
use esp_hal::spi::master::{Config, Spi};
use esp_hal::spi::Mode;
use esp_hal::system::software_reset;
use esp_hal::time::Rate;
use esp_hal::timer::timg::{MwdtStage, TimerGroup};
use esp_hal::Blocking;
use esp_println::println;

use crate::board::{OnTamper, Shell, LIMITS, MEASURE_EVERY, ON_TAMPER, PCAP04, WATCHED};

const CHANNELS: usize = WATCHED.len();
/// If the shell goes unwatched for this long, the chip restarts.
const WATCHDOG: esp_hal::time::Duration = esp_hal::time::Duration::from_secs(2);
const MEASURE_TIMEOUT: Duration = Duration::from_millis(200);

#[repr(transparent)]
struct Kept(Guard<CHANNELS>);

// SAFETY: a `Guard` is integers only, valid whatever they hold.
unsafe impl esp_hal::Persistable for Kept {}

/// Stays with the vault through every reset the vault survives, so that a
/// reset is not the moment to open the box.
#[esp_hal::ram(unstable(rtc_fast, persistent))]
static mut GUARD: Kept = Kept(Guard::new());

static ARMED: AtomicBool = AtomicBool::new(false);
static SHOW: AtomicBool = AtomicBool::new(false);

/// May the hotspot open? A box that is meant to wipe has to be on guard first.
pub fn may_open() -> bool {
    ON_TAMPER == OnTamper::Report || ARMED.load(Relaxed)
}

pub fn toggle_readings() {
    SHOW.fetch_xor(true, Relaxed);
}

/// The box was opened. No grace period and no questions.
pub fn opened(vault: &RefCell<&mut Vault>) -> ! {
    vault.borrow_mut().wipe();
    println!("WIPED");
    // Also ends any conversation with a phone.
    software_reset()
}

struct Sensor {
    chip: Pcap04<ExclusiveDevice<Spi<'static, Blocking>, Output<'static>, Delay>>,
    ready: Input<'static>,
}

impl Sensor {
    async fn read(&mut self) -> Option<[u32; CHANNELS]> {
        self.chip.measure().ok()?;
        with_timeout(MEASURE_TIMEOUT, self.ready.wait_for_low()).await.ok()?;
        self.chip.results(&WATCHED).ok()
    }
}

#[embassy_executor::task]
pub async fn watch(shell: Shell, vault: &'static RefCell<&'static mut Vault>) {
    let config = Config::default().with_frequency(Rate::from_mhz(1)).with_mode(Mode::_1);
    let bus = Spi::new(shell.spi, config)
        .expect("valid settings")
        .with_sck(shell.sck)
        .with_mosi(shell.mosi)
        .with_miso(shell.miso);
    let select = Output::new(shell.select, Level::High, OutputConfig::default());
    let Ok(device) = ExclusiveDevice::new(bus, select, Delay::new());
    // Pulled up: a cut wire never reads as "ready".
    let ready = Input::new(shell.ready, InputConfig::default().with_pull(Pull::Up));

    // SAFETY: the only reference ever made to it, in a task that is spawned once.
    let guard = unsafe { &mut (*addr_of_mut!(GUARD)).0 };
    let mut sensor = match Pcap04::start(device, &PCAP04, &mut Delay::new()) {
        Ok(chip) => Sensor { chip, ready },
        Err((_, e)) => {
            println!("no capacitance chip: {e:?}");
            if ON_TAMPER == OnTamper::Report {
                return println!("carrying on WITHOUT tamper sensing");
            }
            vault.borrow_mut().wipe();
            Timer::after(Duration::from_secs(5)).await;
            software_reset()
        }
    };
    println!("{}", if guard.is_armed() { "still watching the shell" } else { "learning the shell" });

    let mut watchdog = TimerGroup::new(shell.watchdog).wdt;
    watchdog.set_timeout(MwdtStage::Stage0, WATCHDOG);
    watchdog.enable();
    let mut ticker = Ticker::every(MEASURE_EVERY);
    loop {
        let reading = sensor.read().await;
        let verdict = guard.check(reading, &LIMITS);
        watchdog.feed();
        if guard.is_armed() && !ARMED.swap(true, Relaxed) {
            println!("watching the shell");
        }
        if SHOW.load(Relaxed) {
            println!("{reading:?}, {:?} ppm from the start, {verdict:?}", guard.drift());
        }
        if let Verdict::Tampered(cause) = verdict {
            println!("TAMPERED: {cause:?}");
            // Learn afresh, whatever the shell looks like now.
            *guard = Guard::new();
            if ON_TAMPER == OnTamper::Wipe {
                opened(vault);
            }
        }
        ticker.next().await;
    }
}
