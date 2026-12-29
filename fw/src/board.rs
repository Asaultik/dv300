//! Everything a builder may want to change: pins, the dance, the tamper sensor
//! and how touchy it is.

use dv300_sense::dance::{self, Press};
use dv300_sense::{guard, pcap04};
use embassy_time::Duration;
use esp_hal::gpio::{AnyPin, Level, Pull};
use esp_hal::peripherals::{Peripherals, ADC1, RNG, SPI2, TIMG0, TIMG1, UART0, WIFI};

// ---- The dance ----

/// A button to ground, or a Hall switch: those usually have an open-drain
/// output that a magnet pulls low, so both look the same. Low means pressed.
pub const DANCE_PRESSED: Level = Level::Low;
pub const DANCE_PULL: Pull = Pull::Up;

pub const DANCE: dance::Settings = dance::Settings {
    dance: &[Press::Short, Press::Short, Press::Long],
    debounce: 30,
    long: 800,
    pause: 1_500,
    stuck: 5_000,
};

// ---- The shell ----

#[derive(Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // Whichever one isn't chosen.
pub enum OnTamper {
    /// Say so on the console and carry on. For the bench, and for finding the
    /// right limits. **Protects nothing.**
    Report,
    /// Wipe and restart. Without a working sensor the hotspot stays closed.
    Wipe,
}

pub const ON_TAMPER: OnTamper = OnTamper::Report;

/// How the chip measures. This is the manufacturer's default; it has to match
/// the electrodes.
pub const PCAP04: pcap04::Config = pcap04::vendor::CONFIG;

/// The result registers to watch.
pub const WATCHED: [u8; 2] = [0, 1];

pub const MEASURE_EVERY: Duration = Duration::from_millis(50);

/// Guesses until measured on a real shell, with the radio on as well.
pub const LIMITS: guard::Settings = guard::Settings {
    learn: 200,
    max_jump: 2_000,
    max_drift: 50_000,
    follow: 10,
    strikes: 2,
    max_faults: 3,
    max_repeats: 100,
};

// ---- Pins ----

pub struct Board {
    pub scheduler_timer: TIMG0<'static>,
    pub console: UART0<'static>,
    pub console_rx: AnyPin<'static>,
    pub dance: AnyPin<'static>,
    pub shell: Shell,
    pub rng: RNG<'static>,
    pub adc: ADC1<'static>,
    pub wifi: WIFI<'static>,
}

/// The capacitance chip (its IIC_EN pin goes to ground, for SPI) and the
/// watchdog that makes sure it is being read.
pub struct Shell {
    pub watchdog: TIMG1<'static>,
    pub spi: SPI2<'static>,
    pub sck: AnyPin<'static>,
    pub mosi: AnyPin<'static>,
    pub miso: AnyPin<'static>,
    pub select: AnyPin<'static>,
    pub ready: AnyPin<'static>,
}

impl Board {
    pub fn new(p: Peripherals) -> Self {
        Self {
            scheduler_timer: p.TIMG0,
            console: p.UART0,
            console_rx: p.GPIO44.into(),
            dance: p.GPIO4.into(),
            shell: Shell {
                watchdog: p.TIMG1,
                spi: p.SPI2,
                sck: p.GPIO12.into(),
                mosi: p.GPIO11.into(),
                miso: p.GPIO13.into(),
                select: p.GPIO10.into(),
                ready: p.GPIO9.into(), // INTN
            },
            rng: p.RNG,
            adc: p.ADC1,
            wifi: p.WIFI,
        }
    }
}
