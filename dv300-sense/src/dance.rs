//! The activation dance: short and long presses, in the right order, on one
//! digital pin. A button and a magnet at a Hall switch look the same here.
//!
//! This is not a password, and gives nothing away if someone sees it. It only
//! keeps the radio off until the owner wants it. The PIN does the guarding.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Press {
    Short,
    Long,
}

/// All times in milliseconds.
#[derive(Clone, Copy, Debug)]
pub struct Settings {
    pub dance: &'static [Press],
    /// Changes shorter than this are contact bounce.
    pub debounce: u32,
    /// A press of at least this is a long one.
    pub long: u32,
    /// This long without a press ends the dance, right or wrong.
    pub pause: u32,
    /// Pressed for longer than this isn't a dance (a magnet left behind).
    pub stuck: u32,
}

pub struct Dance {
    settings: Settings,
    /// Last raw reading, and since when.
    raw: bool,
    raw_since: u32,
    /// The same, debounced.
    pressed: bool,
    since: u32,
    /// Presses so far that were right.
    right: usize,
    /// No press yet since the last pause.
    idle: bool,
    wrong: bool,
}

impl Dance {
    pub fn new(settings: Settings) -> Self {
        // Start as if pressed and wrong: a magnet that is already there when
        // the box starts must go away first.
        Self { settings, raw: true, raw_since: 0, pressed: true, since: 0, right: 0, idle: false, wrong: true }
    }

    /// Call every few milliseconds with the pin and any clock that counts
    /// milliseconds (wrapping is fine). True once, right after the pause that
    /// follows the correct dance.
    ///
    /// Waiting for the pause means that *only* the dance counts, not longer
    /// fumbling that happens to contain it.
    pub fn poll(&mut self, pressed: bool, now: u32) -> bool {
        if pressed != self.raw {
            self.raw = pressed;
            self.raw_since = now;
        }
        if self.raw != self.pressed && now.wrapping_sub(self.raw_since) >= self.settings.debounce {
            let held = self.raw_since.wrapping_sub(self.since);
            self.pressed = self.raw;
            self.since = self.raw_since;
            if self.pressed {
                self.idle = false;
            } else {
                self.count(held);
            }
        }
        if self.pressed || self.idle || now.wrapping_sub(self.since) < self.settings.pause {
            return false;
        }
        let done = !self.wrong && self.right == self.settings.dance.len() && self.right > 0;
        self.right = 0;
        self.wrong = false;
        self.idle = true;
        done
    }

    fn count(&mut self, held: u32) {
        let press = if held >= self.settings.long { Press::Long } else { Press::Short };
        if held <= self.settings.stuck && self.settings.dance.get(self.right) == Some(&press) {
            self.right += 1;
        } else {
            self.wrong = true;
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use Press::*;

    const SETTINGS: Settings =
        Settings { dance: &[Short, Short, Long], debounce: 30, long: 800, pause: 1500, stuck: 5000 };

    /// Presses and gaps in turn, starting with a gap, polled every 5 ms. How
    /// often did it fire?
    fn play_from(start: u32, times: &[u32]) -> usize {
        let mut dance = Dance::new(SETTINGS);
        let (mut now, mut fired) = (start, 0);
        for (i, time) in times.iter().enumerate() {
            for _ in 0..time / 5 {
                fired += dance.poll(i % 2 == 1, now) as usize;
                now = now.wrapping_add(5);
            }
        }
        fired
    }

    fn play(times: &[u32]) -> usize {
        play_from(0, times)
    }

    #[test]
    fn the_dance_fires_once() {
        assert_eq!(play(&[2000, 200, 300, 200, 300, 1000, 9000]), 1);
    }

    #[test]
    fn it_can_be_repeated() {
        assert_eq!(play(&[2000, 200, 300, 200, 300, 1000, 2000, 200, 300, 200, 300, 1000, 2000]), 2);
    }

    #[test]
    fn anything_else_does_not() {
        for wrong in [
            &[2000, 200, 300, 200, 9000][..],                  // too few
            &[2000, 200, 300, 200, 300, 200, 9000],            // last one short
            &[2000, 1000, 300, 200, 300, 1000, 9000],          // first one long
            &[2000, 200, 300, 200, 300, 1000, 300, 200, 9000], // one more after it
            &[2000, 200, 300, 200, 300, 200, 300, 1000, 9000], // one more before it
            &[2000, 200, 300, 200, 2000, 1000, 9000],          // pause in the middle
            &[2000, 200, 300, 200, 300, 6000, 9000],           // held too long
            &[9000],
        ] {
            assert_eq!(play(wrong), 0, "{wrong:?}");
        }
    }

    #[test]
    fn bounce_is_ignored() {
        assert_eq!(play(&[2000, 10, 10, 200, 10, 10, 300, 200, 300, 500, 10, 500, 9000]), 1);
        // The same dance, with every edge chattering.
        let times = [2000, 5, 5, 5, 5, 200, 5, 5, 300, 5, 5, 200, 5, 5, 300, 5, 5, 1000, 5, 5, 5, 5, 9000];
        let mut dance = Dance::new(SETTINGS);
        let (mut now, mut fired, mut level) = (0, 0, false);
        for time in times {
            for _ in 0..time / 5 {
                fired += dance.poll(level, now) as usize;
                now += 5;
            }
            level = !level;
        }
        assert_eq!(fired, 1);
    }

    #[test]
    fn a_magnet_left_behind_does_nothing() {
        assert_eq!(play(&[0, 60_000, 9000]), 0);
        // Not even as the start of a dance.
        assert_eq!(play(&[0, 200, 300, 200, 300, 1000, 9000]), 0);
    }

    #[test]
    fn the_clock_may_wrap() {
        for start in [u32::MAX - 1000, u32::MAX - 2300, u32::MAX - 3500] {
            assert_eq!(play_from(start, &[2000, 200, 300, 200, 300, 1000, 9000]), 1);
        }
    }

    #[test]
    fn an_empty_dance_never_fires() {
        let mut dance = Dance::new(Settings { dance: &[], ..SETTINGS });
        assert!((0..10_000).all(|now| !dance.poll(false, now)));
        assert!((10_000..11_000).all(|now| !dance.poll(true, now)));
        assert!((11_000..20_000).all(|now| !dance.poll(false, now)));
    }
}
