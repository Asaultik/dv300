//! Has somebody been at the shell?
//!
//! After power-on the guard learns what the closed shell reads like. From then
//! on two things count as tampering:
//!
//! - a **jump** away from the last minute or so: opening, cutting, touching;
//! - a **drift** away from what was learned, however slow. Temperature and
//!   ageing move the readings too, so the short-term reference follows them.
//!   Without this second limit it would also follow a patient attacker.
//!
//! A chip that stops answering, reads nothing or repeats itself is tampering as
//! well: that is what cut or bridged wires look like.
//!
//! What it learned has to survive a software reset along with the vault.
//! Otherwise a reset would be the moment to open the box. So this is plain
//! integers, all zeros means "nothing learned yet", and any content is valid.

/// Limits are in parts per million of the reading.
#[derive(Clone, Copy, Debug)]
pub struct Settings {
    /// Readings to average for the starting point.
    pub learn: u32,
    pub max_jump: u32,
    pub max_drift: u32,
    /// How slowly the short-term reference follows: by 1/2^follow of the
    /// difference per reading.
    pub follow: u32,
    /// This many bad readings in a row are tampering. One alone may be noise.
    pub strikes: u32,
    /// The same for failures to get a reading.
    pub max_faults: u32,
    /// Exactly the same readings this many times in a row: not a live chip,
    /// which always has some noise.
    pub max_repeats: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    Jump,
    Drift,
    /// No answer, or nonsense.
    Fault,
    /// The same answer over and over.
    Frozen,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Not guarding yet.
    Learning,
    Quiet,
    Tampered(Cause),
}

/// Watches `N` readings at once. Any of them can raise the alarm.
#[repr(C)]
#[derive(Clone, Debug)]
pub struct Guard<const N: usize> {
    /// Sums while learning, then the learned readings.
    learned: [u64; N],
    /// The short-term reference, with 16 extra bits below the point.
    recent: [u64; N],
    last: [u32; N],
    count: u32,
    /// Equal to `count` once learning is over (it stops there).
    armed: u32,
    strikes: u32,
    faults: u32,
    repeats: u32,
}

impl<const N: usize> Default for Guard<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Guard<N> {
    pub const fn new() -> Self {
        Self { learned: [0; N], recent: [0; N], last: [0; N], count: 0, armed: 0, strikes: 0, faults: 0, repeats: 0 }
    }

    pub fn is_armed(&self) -> bool {
        self.armed != 0
    }

    /// How far each reading was from what was learned, in ppm. For choosing
    /// the limits. Zeros while learning.
    pub fn drift(&self) -> [u32; N] {
        core::array::from_fn(|i| if self.is_armed() { off(self.last[i].into(), self.learned[i]) } else { 0 })
    }

    /// Feed in the next readings, or `None` if there was no answer.
    pub fn check(&mut self, reading: Option<[u32; N]>, settings: &Settings) -> Verdict {
        // Nothing connected and everything shorted read as all zeros or ones.
        let Some(reading) = reading.filter(|r| r.iter().all(|&v| v != 0 && v != u32::MAX)) else {
            self.faults = self.faults.saturating_add(1);
            return self.verdict((self.faults >= settings.max_faults).then_some(Cause::Fault));
        };
        self.faults = 0;

        self.repeats = if reading == self.last { self.repeats.saturating_add(1) } else { 0 };
        self.last = reading;
        if self.repeats >= settings.max_repeats {
            return Verdict::Tampered(Cause::Frozen);
        }

        if !self.is_armed() {
            self.learn(&reading, settings);
            return self.verdict(None);
        }

        let mut bad = None;
        for (i, &value) in reading.iter().enumerate() {
            if off(value.into(), self.learned[i]) > settings.max_drift {
                bad = Some(Cause::Drift);
            }
            if off(u64::from(value) << 16, self.recent[i]) > settings.max_jump {
                bad = Some(Cause::Jump);
                break;
            }
        }
        if bad.is_some() {
            self.strikes = self.strikes.saturating_add(1);
            return self.verdict(bad.filter(|_| self.strikes >= settings.strikes));
        }
        self.strikes = 0;
        for (recent, &value) in self.recent.iter_mut().zip(&reading) {
            let value = u64::from(value) << 16;
            *recent = if value >= *recent {
                *recent + ((value - *recent) >> settings.follow)
            } else {
                *recent - ((*recent - value) >> settings.follow)
            };
        }
        Verdict::Quiet
    }

    fn learn(&mut self, reading: &[u32; N], settings: &Settings) {
        // Still moving, for example warming up: start over.
        let unsteady = (0..N).any(|i| {
            self.count > 0 && off(reading[i].into(), self.learned[i] / u64::from(self.count)) > settings.max_jump
        });
        if unsteady {
            self.count = 0;
            self.learned = [0; N];
        }
        for (sum, &value) in self.learned.iter_mut().zip(reading) {
            *sum = sum.saturating_add(value.into());
        }
        self.count = self.count.saturating_add(1);
        if self.count >= settings.learn {
            for (learned, recent) in self.learned.iter_mut().zip(&mut self.recent) {
                *learned /= u64::from(self.count);
                *recent = *learned << 16;
            }
            self.armed = self.count;
        }
    }

    fn verdict(&self, cause: Option<Cause>) -> Verdict {
        match cause {
            Some(cause) => Verdict::Tampered(cause),
            None if self.is_armed() => Verdict::Quiet,
            None => Verdict::Learning,
        }
    }
}

/// Difference in ppm of `from`. No reference counts as infinitely far.
fn off(value: u64, from: u64) -> u32 {
    let ppm = u128::from(value.abs_diff(from)) * 1_000_000;
    u32::try_from(ppm.checked_div(from.into()).unwrap_or(u128::MAX)).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    const SETTINGS: Settings = Settings {
        learn: 32,
        max_jump: 2_000,
        max_drift: 50_000,
        follow: 8,
        strikes: 2,
        max_faults: 3,
        max_repeats: 20,
    };
    const CLOSED: [f64; 2] = [140e6, 90e6];

    struct Shell {
        guard: Guard<2>,
        noise: u32,
    }

    impl Shell {
        /// A closed shell that has been learned.
        fn armed() -> Self {
            let mut shell = Self { guard: Guard::new(), noise: 1 };
            for _ in 1..SETTINGS.learn {
                assert_eq!(shell.read(CLOSED), Verdict::Learning);
            }
            assert_eq!(shell.read(CLOSED), Verdict::Quiet);
            shell
        }

        /// One reading with up to 200 ppm of noise.
        fn read(&mut self, at: [f64; 2]) -> Verdict {
            let reading = at.map(|v| {
                self.noise = self.noise.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (v * (1.0 + 200e-6 * (f64::from(self.noise) / f64::from(u32::MAX) * 2.0 - 1.0))) as u32
            });
            self.guard.check(Some(reading), &SETTINGS)
        }

        /// The readings until the alarm, moving by `per_reading` each time.
        fn creep(&mut self, per_reading: f64, readings: usize) -> Option<(usize, Cause)> {
            (0..readings).find_map(|n| {
                let factor = 1.0 + per_reading * n as f64;
                match self.read(CLOSED.map(|v| v * factor)) {
                    Verdict::Tampered(cause) => Some((n, cause)),
                    _ => None,
                }
            })
        }
    }

    #[test]
    fn a_closed_box_stays_quiet() {
        let mut shell = Shell::armed();
        assert!((0..100_000).all(|_| shell.read(CLOSED) == Verdict::Quiet));
        assert!(shell.guard.drift().iter().all(|&d| d < 400));
    }

    #[test]
    fn opening_it_is_noticed_at_once_on_any_reading() {
        for open in [[0.9, 1.0], [1.0, 1.1], [1.003, 1.0], [1.0, 0.997]] {
            let mut shell = Shell::armed();
            let at = [CLOSED[0] * open[0], CLOSED[1] * open[1]];
            assert_eq!(shell.read(at), Verdict::Quiet, "one could be noise");
            assert_eq!(shell.read(at), Verdict::Tampered(Cause::Jump));
        }
    }

    #[test]
    fn a_single_spike_is_forgiven() {
        let mut shell = Shell::armed();
        for _ in 0..50 {
            assert_eq!(shell.read(CLOSED.map(|v| v * 1.5)), Verdict::Quiet);
            assert_eq!(shell.read(CLOSED), Verdict::Quiet);
        }
    }

    #[test]
    fn warming_up_and_cooling_down_is_fine() {
        // 3% over 20000 readings and back.
        let mut shell = Shell::armed();
        for n in (0..20_000).chain((0..20_000).rev()) {
            let factor = 1.0 + 0.03 * f64::from(n) / 20_000.0;
            assert_eq!(shell.read(CLOSED.map(|v| v * factor)), Verdict::Quiet);
        }
    }

    #[test]
    fn patience_does_not_help() {
        let (_, cause) = Shell::armed().creep(1e-6, 100_000).expect("noticed");
        assert_eq!(cause, Cause::Drift);
        let (_, cause) = Shell::armed().creep(-1e-6, 100_000).expect("noticed");
        assert_eq!(cause, Cause::Drift);
    }

    #[test]
    fn a_silent_chip_is_tampering() {
        for mut shell in [Shell::armed(), Shell { guard: Guard::new(), noise: 1 }] {
            for nothing in [None, Some([0, 90_000_000]), Some([140_000_000, u32::MAX])] {
                assert!(!matches!(shell.guard.check(nothing, &SETTINGS), Verdict::Tampered(_)));
                assert!(!matches!(shell.guard.check(nothing, &SETTINGS), Verdict::Tampered(_)));
                assert_eq!(shell.guard.check(nothing, &SETTINGS), Verdict::Tampered(Cause::Fault));
                shell.read(CLOSED);
            }
        }
    }

    #[test]
    fn a_replayed_reading_is_tampering() {
        let mut shell = Shell::armed();
        let same = Some(CLOSED.map(|v| v as u32));
        let quiet = (0..100).take_while(|_| shell.guard.check(same, &SETTINGS) == Verdict::Quiet).count();
        assert_eq!(quiet as u32, SETTINGS.max_repeats);
        assert_eq!(shell.guard.check(same, &SETTINGS), Verdict::Tampered(Cause::Frozen));
    }

    #[test]
    fn it_does_not_learn_a_moving_target() {
        let mut shell = Shell { guard: Guard::new(), noise: 1 };
        for n in 0..500 {
            let factor = 1.0 + 0.001 * f64::from(n);
            assert_eq!(shell.read(CLOSED.map(|v| v * factor)), Verdict::Learning);
        }
        assert!((0..SETTINGS.learn).any(|_| shell.read(CLOSED) == Verdict::Quiet));
    }

    #[test]
    fn opening_it_during_a_reset_is_noticed() {
        // A software reset keeps the memory, so the guard goes on from there.
        let mut after = Shell { guard: Shell::armed().guard.clone(), noise: 7 };
        let open = CLOSED.map(|v| v * 0.9);
        after.read(open);
        assert_eq!(after.read(open), Verdict::Tampered(Cause::Jump));
    }

    #[test]
    fn any_memory_content_is_harmless() {
        for fill in [u32::MAX, 0x8000_0000, 0x5555_5555, 1] {
            let wide = u64::from(fill) << 32 | u64::from(fill);
            let mut guard = Guard::<2> {
                learned: [wide; 2],
                recent: [wide; 2],
                last: [fill; 2],
                count: fill,
                armed: fill,
                strikes: fill,
                faults: fill,
                repeats: fill,
            };
            for value in [0, 1, 90_000_000, u32::MAX - 1, u32::MAX] {
                guard.check(Some([value; 2]), &SETTINGS);
                guard.check(None, &SETTINGS);
                guard.drift();
                guard.armed = 0;
                guard.check(Some([value; 2]), &SETTINGS);
            }
        }
    }
}
