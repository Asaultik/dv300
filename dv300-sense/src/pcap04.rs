//! The ScioSense PCap04 capacitance chip, over SPI.
//!
//! Commands, start-up order, byte order and timing follow the manufacturer's
//! sample code (see [`vendor`]). They have not been checked against a chip yet.
//!
//! SPI mode 1, most significant bit first. The sample code runs it at 2.5 MHz.

pub mod vendor;

use embedded_hal::delay::DelayNs;
use embedded_hal::spi::{Operation, SpiDevice};

const POWER_ON_RESET: u8 = 0x88;
const INITIALISE: u8 = 0x8A;
const START: u8 = 0x8C;
const TEST: u8 = 0x7E;
const TEST_ANSWER: u8 = 0x11;
const READ_RESULT: u8 = 0x40;
const WRITE_FIRMWARE: [u8; 2] = [0xA0, 0x00];
const READ_FIRMWARE: [u8; 2] = [0x20, 0x00];
const WRITE_CONFIG: [u8; 2] = [0xA3, 0xC0];
const READ_CONFIG: [u8; 2] = [0x23, 0xC0];

/// The chip wants a moment between chip select and clock, on both ends.
const SELECT_NS: u32 = 3_000;
const DESELECT_NS: u32 = 4_000;

pub const CONFIG_LEN: usize = 52;
/// Result registers.
pub const RESULTS: usize = 8;

/// How the chip measures: which ports are used, against which reference, how
/// often it averages. Make one for your electrodes with ScioSense's evaluation
/// software, or start from [`vendor::CONFIG`].
pub type Config = [u8; CONFIG_LEN];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error<E> {
    Spi(E),
    /// Not a PCap04, or the wiring is wrong. What came instead of 0x11: 0x88
    /// is reversed bit order, 0xEE inverted levels, 0x77 both.
    WrongAnswer(u8),
    /// The chip did not keep what was written to it.
    Verify,
}

impl<E> From<E> for Error<E> {
    fn from(e: E) -> Self {
        Self::Spi(e)
    }
}

pub struct Pcap04<S> {
    spi: S,
}

impl<S: SpiDevice> Pcap04<S> {
    /// Reset the chip and load its firmware and `config`, reading back both.
    /// Takes over half a second.
    pub fn start(mut spi: S, config: &Config, delay: &mut impl DelayNs) -> Result<Self, (S, Error<S::Error>)> {
        match Self::prepare(&mut spi, config, delay) {
            Ok(()) => Ok(Self { spi }),
            Err(e) => Err((spi, e)),
        }
    }

    fn prepare(spi: &mut S, config: &Config, delay: &mut impl DelayNs) -> Result<(), Error<S::Error>> {
        let mut answer = [0];
        read(spi, &[TEST], &mut answer)?;
        if answer[0] != TEST_ANSWER {
            return Err(Error::WrongAnswer(answer[0]));
        }
        write(spi, &[POWER_ON_RESET], &[])?;
        delay.delay_ms(500);
        write(spi, &[INITIALISE], &[])?;
        delay.delay_ms(10);

        write(spi, &WRITE_FIRMWARE, &vendor::FIRMWARE)?;
        let mut check = [0; vendor::FIRMWARE.len()];
        read(spi, &READ_FIRMWARE, &mut check)?;
        if check != vendor::FIRMWARE {
            return Err(Error::Verify);
        }
        write(spi, &WRITE_CONFIG, config)?;
        let mut check = [0; CONFIG_LEN];
        read(spi, &READ_CONFIG, &mut check)?;
        if check != *config {
            return Err(Error::Verify);
        }
        write(spi, &[INITIALISE], &[])
    }

    /// Start a measurement. The chip pulls INTN low when it is done.
    pub fn measure(&mut self) -> Result<(), Error<S::Error>> {
        write(&mut self.spi, &[START], &[])
    }

    /// The finished measurement: some of the result registers (0 to 7). With
    /// the standard firmware they are ratios to the reference, 2^27 being 1.
    pub fn results<const N: usize>(&mut self, which: &[u8; N]) -> Result<[u32; N], Error<S::Error>> {
        let mut out = [0; N];
        for (value, &register) in out.iter_mut().zip(which) {
            assert!((register as usize) < RESULTS);
            let mut bytes = [0; 4];
            read(&mut self.spi, &[READ_RESULT | (register * 4)], &mut bytes)?;
            *value = u32::from_le_bytes(bytes);
        }
        Ok(out)
    }
}

fn write<S: SpiDevice>(spi: &mut S, command: &[u8], data: &[u8]) -> Result<(), Error<S::Error>> {
    Ok(spi.transaction(&mut [
        Operation::DelayNs(SELECT_NS),
        Operation::Write(command),
        Operation::Write(data),
        Operation::DelayNs(DESELECT_NS),
    ])?)
}

fn read<S: SpiDevice>(spi: &mut S, command: &[u8], data: &mut [u8]) -> Result<(), Error<S::Error>> {
    Ok(spi.transaction(&mut [
        Operation::DelayNs(SELECT_NS),
        Operation::Write(command),
        Operation::Read(data),
        Operation::DelayNs(DESELECT_NS),
    ])?)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use core::convert::Infallible;
    use std::vec::Vec;

    /// Behaves the way the sample code expects. So this tests the driver
    /// against the sample code, not against the real thing.
    struct FakeChip {
        answer: u8,
        memory: [u8; 1024],
        /// A memory cell that doesn't keep what is written to it.
        broken: Option<usize>,
        opcodes: Vec<u8>,
    }

    impl FakeChip {
        fn new() -> Self {
            Self { answer: TEST_ANSWER, memory: [0; 1024], broken: None, opcodes: Vec::new() }
        }
    }

    impl embedded_hal::spi::ErrorType for FakeChip {
        type Error = Infallible;
    }

    impl SpiDevice for FakeChip {
        fn transaction(&mut self, ops: &mut [Operation<'_, u8>]) -> Result<(), Infallible> {
            let mut sent = Vec::new();
            for op in ops.iter_mut() {
                match op {
                    Operation::Write(bytes) => sent.extend_from_slice(bytes),
                    Operation::Read(out) => match sent[..] {
                        [TEST] => out.copy_from_slice(&[self.answer]),
                        [high @ 0x20..=0x23, low] => {
                            let start = usize::from(high & 3) << 8 | usize::from(low);
                            out.copy_from_slice(&self.memory[start..][..out.len()]);
                        }
                        // Register n reads as n+1 in its lowest byte, 0xA0 in its highest.
                        [op @ 0x40..=0x5F] => out.copy_from_slice(&[(op & 0x1F) / 4 + 1, 0, 0, 0xA0]),
                        _ => panic!("read after {sent:02x?}"),
                    },
                    Operation::DelayNs(_) => {}
                    _ => panic!("unexpected"),
                }
            }
            match sent[..] {
                [high @ 0xA0..=0xA3, low, ref data @ ..] => {
                    let start = usize::from(high & 3) << 8 | usize::from(low);
                    self.memory[start..][..data.len()].copy_from_slice(data);
                    if let Some(cell) = self.broken {
                        self.memory[cell] = !self.memory[cell];
                    }
                }
                [opcode] => self.opcodes.push(opcode),
                _ => {}
            }
            Ok(())
        }
    }

    struct NoDelay;
    impl DelayNs for NoDelay {
        fn delay_ns(&mut self, _: u32) {}
    }

    #[test]
    fn it_starts_and_measures() {
        let mut chip = Pcap04::start(FakeChip::new(), &vendor::CONFIG, &mut NoDelay).ok().expect("starts");
        assert_eq!(chip.spi.memory[..548], vendor::FIRMWARE);
        assert_eq!(chip.spi.memory[0x3C0..][..52], vendor::CONFIG);
        chip.measure().unwrap();
        assert_eq!(chip.spi.opcodes, [TEST, POWER_ON_RESET, INITIALISE, INITIALISE, START]);
        assert_eq!(chip.results(&[0, 1, 7]).unwrap(), [0xA000_0001, 0xA000_0002, 0xA000_0008]);
    }

    #[test]
    fn a_missing_chip_is_an_error() {
        for answer in [0x00, 0xFF, 0x88] {
            let chip = FakeChip { answer, ..FakeChip::new() };
            let (chip, e) = Pcap04::start(chip, &vendor::CONFIG, &mut NoDelay).err().expect("fails");
            assert_eq!(e, Error::WrongAnswer(answer));
            assert_eq!(chip.opcodes, [TEST], "left alone");
        }
    }

    #[test]
    fn a_chip_that_forgets_is_an_error() {
        // The last byte of the firmware, and of the configuration.
        for cell in [547, 0x3C0 + 51] {
            let chip = FakeChip { broken: Some(cell), ..FakeChip::new() };
            let (chip, e) = Pcap04::start(chip, &vendor::CONFIG, &mut NoDelay).err().expect("fails");
            assert_eq!(e, Error::Verify);
            assert_eq!(chip.opcodes.iter().filter(|&&op| op == INITIALISE).count(), 1, "not started");
        }
    }
}
