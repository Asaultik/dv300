//! One [`Record`] in RAM, under a master key that keeps changing.
//!
//! ```text
//! k_e    = master key for epoch e
//! buf    = ChaCha20-Poly1305(k_e, nonce = 0, aad = "dv300/v1/vault" || e,
//!                            box key || failures || record)
//! ```
//!
//! * **Burn-in.** RAM that holds the same bits for months can show them after
//!   the power is gone. [`Vault::rotate`] replaces the master key *and*
//!   everything under it, so neither sits still.
//! * **Every change is a rotation.** The new state is written under a new key
//!   into the other of two slots, then committed with one store to `epoch`. A
//!   reset at any point leaves exactly one consistent vault. Each key encrypts
//!   once, so the nonce can stay zero.
//! * **The failure count is inside the encrypted part**, so it can't be edited
//!   without destroying the vault, and is raised before a PIN is checked.
//! * **Anything that doesn't add up wipes.**
//!
//! What this layer is *not*: a second wall. The master key is in the same
//! chip's RAM as the vault, because the ESP32 has no tamper-erased registers
//! to put it in. Someone who reads all of the RAM gets the record, and then
//! has to guess the PIN.

use core::sync::atomic::{fence, AtomicU32, Ordering::SeqCst};

use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce, Tag};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::kdf::hkdf32;
use crate::record::{Auth, Hello, Record, SALT_LEN, SEALED_LEN};

/// Wrong PINs in a row before everything is wiped. A constant, not a setting
/// in RAM that a glitch could change.
pub const MAX_FAILURES: u8 = 3;
/// Least entropy [`Vault::init`] accepts, in bytes.
pub const MIN_ENTROPY: usize = 32;
pub const BOX_KEY_LEN: usize = 32;

const MAGIC: u32 = u32::from_le_bytes(*b"DV31");
const TAG_LEN: usize = 16;

// The plaintext of a slot.
const FAILURES: usize = BOX_KEY_LEN;
const LOADED: usize = FAILURES + 1;
const KDF_VERSION: usize = LOADED + 1;
const SALT: usize = KDF_VERSION + 2; // one spare byte, see the size check below
const VERIFIER: usize = SALT + SALT_LEN;
const SEALED: usize = VERIFIER + 32;
const INNER_LEN: usize = SEALED + SEALED_LEN;

const VAULT_AAD: &[u8] = b"dv300/v1/vault";
const MASTER_INIT: &[u8] = b"dv300/v1/master-init";
const MASTER_NEXT: &[u8] = b"dv300/v1/master-next";
const BOX_KEY: &[u8] = b"dv300/v1/box-key";

type Inner = Zeroizing<[u8; INNER_LEN]>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Never initialised, or wiped.
    Dead,
    /// Less than [`MIN_ENTROPY`] bytes given to [`Vault::init`].
    Entropy,
    /// A key is loaded already and no [`Permit`] was given.
    Locked,
}

/// Leave to replace the record, given for a correct PIN. Good for one use.
/// The firmware must drop it when the connection that earned it ends.
#[derive(Debug)]
pub struct Permit(());

#[derive(Debug)]
pub enum Attempt {
    /// Correct PIN. The record is still sealed; only the phone can open it.
    Correct(Record, Permit),
    Wrong {
        attempts_left: u8,
    },
    /// Nothing loaded yet. Not counted.
    Empty,
    /// Wiped, just now or earlier.
    Wiped,
}

/// Plain `repr(C)` data without pointers, so the firmware can place it in RAM
/// that startup code leaves alone. All zeros means "nothing here", and so does
/// almost any garbage, which [`Vault::on_boot`] clears.
#[repr(C)]
pub struct Vault {
    magic: AtomicU32,
    epoch: AtomicU32,
    slots: [Slot; 2],
}

/// Epoch `e` uses slot `e % 2`. The other one is all zeros at rest.
#[repr(C)]
#[derive(Zeroize)]
struct Slot {
    key: [u8; 32],
    buf: [u8; INNER_LEN],
    tag: [u8; TAG_LEN],
}

/// No hidden padding, which a wipe would miss.
const _: () = assert!(core::mem::size_of::<Vault>() == 8 + 2 * (32 + INNER_LEN + TAG_LEN));

impl Slot {
    const EMPTY: Slot = Slot { key: [0; 32], buf: [0; INNER_LEN], tag: [0; TAG_LEN] };
}

fn index(epoch: u32) -> usize {
    (epoch & 1) as usize
}

fn aad(epoch: u32) -> [u8; VAULT_AAD.len() + 4] {
    let mut a = [0u8; VAULT_AAD.len() + 4];
    a[..VAULT_AAD.len()].copy_from_slice(VAULT_AAD);
    a[VAULT_AAD.len()..].copy_from_slice(&epoch.to_le_bytes());
    a
}

/// Tests cut the power here. Does nothing otherwise.
#[inline(always)]
fn checkpoint() {
    #[cfg(test)]
    tests::maybe_crash();
}

impl Vault {
    /// All zeros. Dead until [`Vault::init`].
    pub const fn new() -> Self {
        Self { magic: AtomicU32::new(0), epoch: AtomicU32::new(0), slots: [Slot::EMPTY; 2] }
    }

    /// Store with nothing before or after it moved across.
    fn commit(cell: &AtomicU32, value: u32) {
        fence(SeqCst);
        cell.store(value, SeqCst);
        fence(SeqCst);
    }

    pub fn is_live(&self) -> bool {
        self.magic.load(SeqCst) == MAGIC
    }

    /// The current plaintext, or `None` if dead or altered.
    fn open(&self) -> Option<Inner> {
        if !self.is_live() {
            return None;
        }
        let e = self.epoch.load(SeqCst);
        let slot = &self.slots[index(e)];
        let mut inner = Zeroizing::new(slot.buf);
        ChaCha20Poly1305::new(Key::from_slice(&slot.key))
            .decrypt_in_place_detached(&Nonce::default(), &aad(e), &mut inner[..], Tag::from_slice(&slot.tag))
            .ok()?;
        Some(inner)
    }

    /// Encrypt `inner` into the slot for epoch `e`. Plaintext never touches
    /// the slot itself.
    fn write_slot(&mut self, e: u32, key: &[u8; 32], mut inner: Inner) {
        let tag = ChaCha20Poly1305::new(Key::from_slice(key))
            .encrypt_in_place_detached(&Nonce::default(), &aad(e), &mut inner[..])
            .expect("buffer within ChaCha20-Poly1305 limits");
        let slot = &mut self.slots[index(e)];
        slot.key = *key;
        checkpoint();
        slot.buf = *inner;
        checkpoint();
        slot.tag = tag.into();
    }

    /// Make `inner` the current state, under a fresh master key.
    fn seal_next(&mut self, inner: Inner, entropy: &[u8]) {
        let e = self.epoch.load(SeqCst);
        let next = e.wrapping_add(1);
        // The old key is mixed in, so weak entropy can't make things worse.
        let key = hkdf32(&self.slots[index(e)].key, &[MASTER_NEXT, &next.to_le_bytes(), entropy]);
        checkpoint();
        // Until the commit, a reset leaves the old epoch untouched.
        self.write_slot(next, &key, inner);
        checkpoint();
        Self::commit(&self.epoch, next);
        checkpoint();
        self.slots[index(e)].zeroize();
        checkpoint();
    }

    // ---- lifecycle ---------------------------------------------------------

    /// Forget everything and start an empty vault with a new box key.
    /// `entropy` needs at least 32 good bytes.
    pub fn init(&mut self, entropy: &[u8]) -> Result<(), Error> {
        if entropy.len() < MIN_ENTROPY {
            return Err(Error::Entropy);
        }
        self.wipe();
        let mut inner: Inner = Zeroizing::new([0; INNER_LEN]);
        inner[..BOX_KEY_LEN].copy_from_slice(&hkdf32(entropy, &[BOX_KEY])[..]);
        self.write_slot(0, &hkdf32(entropy, &[MASTER_INIT]), inner);
        // Live only once everything above is in place.
        Self::commit(&self.magic, MAGIC);
        Ok(())
    }

    /// Overwrite everything. Never panics, takes no locks: fine to call from
    /// an interrupt. The keys go first, since the rest is noise without them.
    pub fn wipe(&mut self) {
        for slot in &mut self.slots {
            slot.key.zeroize();
        }
        Self::commit(&self.magic, 0);
        self.slots.zeroize();
        Self::commit(&self.epoch, 0);
    }

    /// Call once after every reset, before anything else. Finishes or undoes
    /// an interrupted change and wipes whatever isn't a valid vault. Returns
    /// whether the vault is live.
    pub fn on_boot(&mut self) -> bool {
        match self.open() {
            Some(inner) if inner[FAILURES] < MAX_FAILURES => {
                let stale = self.epoch.load(SeqCst).wrapping_add(1);
                self.slots[index(stale)].zeroize();
                true
            }
            _ => {
                self.wipe();
                false
            }
        }
    }

    /// Re-encrypt everything under a new master key. Call every few minutes.
    /// `entropy` is mixed in, not relied on. Wipes and returns false if the
    /// vault was altered.
    pub fn rotate(&mut self, entropy: &[u8]) -> bool {
        match self.open() {
            Some(inner) => {
                self.seal_next(inner, entropy);
                true
            }
            None => {
                self.wipe();
                false
            }
        }
    }

    // ---- what the connection needs -----------------------------------------

    /// The box's long-term secret for the encrypted channel. Its public half
    /// is what the owner publishes. Made at [`Vault::init`] and gone at wipe,
    /// so a box that was opened and reflashed can't pass as the old one.
    pub fn box_key(&self) -> Option<Zeroizing<[u8; BOX_KEY_LEN]>> {
        let inner = self.open()?;
        let mut key = Zeroizing::new([0u8; BOX_KEY_LEN]);
        key.copy_from_slice(&inner[..BOX_KEY_LEN]);
        Some(key)
    }

    /// What a phone needs to turn the PIN into an [`Auth`]. `None` if nothing
    /// is loaded.
    pub fn hello(&self) -> Option<Hello> {
        let inner = self.open()?;
        (inner[LOADED] != 0).then(|| read_hello(&inner))
    }

    /// Take a record into safekeeping. An empty vault accepts one from anyone;
    /// after that it takes the [`Permit`] from a correct PIN.
    pub fn load(&mut self, record: &Record, permit: Option<Permit>, entropy: &[u8]) -> Result<(), Error> {
        let mut inner = self.open().ok_or(Error::Dead)?;
        if inner[LOADED] != 0 && permit.is_none() {
            return Err(Error::Locked);
        }
        inner[FAILURES] = 0;
        inner[LOADED] = 1;
        inner[KDF_VERSION] = record.hello.kdf_version;
        inner[SALT..VERIFIER].copy_from_slice(&record.hello.salt);
        inner[VERIFIER..SEALED].copy_from_slice(&record.verifier);
        inner[SEALED..].copy_from_slice(&record.sealed);
        self.seal_next(inner, entropy);
        Ok(())
    }

    /// Check a PIN proof. It counts as a failure before it is looked at, so a
    /// reset at the right moment gains nothing. A correct one clears the
    /// count; the third wrong one in a row wipes.
    pub fn attempt(&mut self, auth: &Auth, entropy: &[u8]) -> Attempt {
        let Some(mut inner) = self.open() else {
            self.wipe();
            return Attempt::Wiped;
        };
        if inner[LOADED] == 0 {
            return Attempt::Empty;
        }
        let failures = inner[FAILURES].saturating_add(1);
        if failures > MAX_FAILURES {
            self.wipe();
            return Attempt::Wiped;
        }
        inner[FAILURES] = failures;
        self.seal_next(inner, entropy);

        // Read it back: don't check a PIN that wasn't counted.
        let Some(mut inner) = self.open().filter(|i| i[FAILURES] == failures) else {
            self.wipe();
            return Attempt::Wiped;
        };
        checkpoint();
        let correct = bool::from(auth.verifier().ct_eq(&inner[VERIFIER..SEALED]));
        #[cfg(test)]
        tests::note_checked();
        checkpoint();

        if correct {
            let record = read_record(&inner);
            inner[FAILURES] = 0;
            self.seal_next(inner, entropy);
            Attempt::Correct(record, Permit(()))
        } else if failures >= MAX_FAILURES {
            self.wipe();
            Attempt::Wiped
        } else {
            Attempt::Wrong { attempts_left: MAX_FAILURES - failures }
        }
    }
}

impl Default for Vault {
    fn default() -> Self {
        Self::new()
    }
}

fn read_hello(inner: &Inner) -> Hello {
    let mut salt = [0; SALT_LEN];
    salt.copy_from_slice(&inner[SALT..VERIFIER]);
    Hello { kdf_version: inner[KDF_VERSION], salt }
}

fn read_record(inner: &Inner) -> Record {
    let mut record = Record { hello: read_hello(inner), verifier: [0; 32], sealed: [0; SEALED_LEN] };
    record.verifier.copy_from_slice(&inner[VERIFIER..SEALED]);
    record.sealed.copy_from_slice(&inner[SEALED..]);
    record
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};

    thread_local! {
        /// Checkpoints left until the simulated power cut. `None` = never.
        static CRASH_IN: Cell<Option<u32>> = const { Cell::new(None) };
        /// Whether a PIN was compared since the flag was last cleared.
        static CHECKED: Cell<bool> = const { Cell::new(false) };
    }

    struct Crash;

    pub(super) fn maybe_crash() {
        if let Some(n) = CRASH_IN.get() {
            if n == 0 {
                CRASH_IN.set(None);
                resume_unwind(Box::new(Crash)); // no message, unlike panic!
            }
            CRASH_IN.set(Some(n - 1));
        }
    }

    pub(super) fn note_checked() {
        CHECKED.set(true);
    }

    /// Run `f`, resetting at the `n`th checkpoint. Returns whether it got
    /// that far, false meaning `f` finished first.
    fn crash_at(n: u32, f: impl FnOnce()) -> bool {
        CRASH_IN.set(Some(n));
        let result = catch_unwind(AssertUnwindSafe(f));
        CRASH_IN.set(None);
        match result {
            Ok(()) => false,
            Err(e) if e.is::<Crash>() => true,
            Err(e) => resume_unwind(e),
        }
    }

    const ENTROPY: &[u8] = b"test randomness, at least 32 bytes of it";
    const GOOD: Auth = Auth([7; 32]);
    const BAD: Auth = Auth([8; 32]);

    fn record(auth: &Auth, fill: u8) -> Record {
        Record {
            hello: Hello { kdf_version: 1, salt: [3; SALT_LEN] },
            verifier: auth.verifier(),
            sealed: [fill; SEALED_LEN],
        }
    }

    fn loaded() -> Vault {
        let mut v = Vault::new();
        v.init(ENTROPY).unwrap();
        v.load(&record(&GOOD, 0x55), None, b"").unwrap();
        v
    }

    fn failures(v: &Vault) -> u8 {
        v.open().unwrap()[FAILURES]
    }

    /// Every byte the vault occupies.
    fn raw(v: &Vault) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(v.magic.load(SeqCst).to_le_bytes());
        out.extend(v.epoch.load(SeqCst).to_le_bytes());
        for s in &v.slots {
            out.extend(s.key);
            out.extend(s.buf);
            out.extend(s.tag);
        }
        assert_eq!(out.len(), core::mem::size_of::<Vault>());
        out
    }

    fn assert_wiped(v: &mut Vault) {
        assert!(raw(v).iter().all(|&b| b == 0));
        assert!(matches!(v.attempt(&GOOD, b""), Attempt::Wiped));
        assert!(v.box_key().is_none() && v.hello().is_none());
    }

    #[test]
    fn a_correct_pin_returns_the_sealed_record() {
        let mut v = loaded();
        let Attempt::Correct(r, _) = v.attempt(&GOOD, b"") else { panic!() };
        assert_eq!(r, record(&GOOD, 0x55));
        assert_eq!(v.hello(), Some(r.hello));
    }

    #[test]
    fn the_third_wrong_pin_wipes() {
        let mut v = loaded();
        assert!(matches!(v.attempt(&BAD, b""), Attempt::Wrong { attempts_left: 2 }));
        assert!(matches!(v.attempt(&BAD, b""), Attempt::Wrong { attempts_left: 1 }));
        assert!(matches!(v.attempt(&BAD, b""), Attempt::Wiped));
        assert_wiped(&mut v);
    }

    #[test]
    fn a_correct_pin_clears_the_count() {
        let mut v = loaded();
        for _ in 0..5 {
            v.attempt(&BAD, b"");
            v.attempt(&BAD, b"");
            assert!(matches!(v.attempt(&GOOD, b""), Attempt::Correct(..)));
            assert_eq!(failures(&v), 0);
        }
    }

    #[test]
    fn rotation_and_resets_do_not_clear_the_count() {
        let mut v = loaded();
        v.attempt(&BAD, b"");
        v.attempt(&BAD, b"");
        assert!(v.rotate(b"noise"));
        assert!(v.on_boot());
        assert!(matches!(v.attempt(&BAD, b""), Attempt::Wiped));
    }

    #[test]
    fn a_reset_during_a_check_still_counts() {
        let mut points = 0;
        for n in 0.. {
            let mut v = loaded();
            CHECKED.set(false);
            if !crash_at(n, || drop(v.attempt(&BAD, b""))) {
                break;
            }
            points += 1;
            assert!(v.on_boot());
            let counted = failures(&v) == 1;
            assert!(counted || !CHECKED.get(), "PIN compared but not counted, reset at {n}");
        }
        assert!(points >= 8, "only {points} reset points");
    }

    #[test]
    fn a_reset_at_any_point_leaves_one_working_vault() {
        let mut points = 0;
        for n in 0.. {
            let mut v = loaded();
            if !crash_at(n, || assert!(v.rotate(b"noise"))) {
                break;
            }
            points += 1;
            assert!(v.on_boot());
            let stale = &v.slots[index(v.epoch.load(SeqCst) + 1)];
            assert!(stale.key.iter().chain(&stale.buf).chain(&stale.tag).all(|&b| b == 0));
            assert!(matches!(v.attempt(&GOOD, b""), Attempt::Correct(..)));
        }
        assert!(points >= 6, "only {points} reset points");
    }

    #[test]
    fn a_reset_while_replacing_the_record_keeps_the_old_or_the_new() {
        const NEW: Auth = Auth([9; 32]);
        for n in 0.. {
            let mut v = loaded();
            let Attempt::Correct(_, permit) = v.attempt(&GOOD, b"") else { panic!() };
            if !crash_at(n, || v.load(&record(&NEW, 0x66), Some(permit), b"").unwrap()) {
                break;
            }
            assert!(v.on_boot());
            let old = matches!(v.attempt(&GOOD, b""), Attempt::Correct(r, _) if r == record(&GOOD, 0x55));
            let new = matches!(v.attempt(&NEW, b""), Attempt::Correct(r, _) if r == record(&NEW, 0x66));
            assert!(old != new);
        }
    }

    #[test]
    fn replacing_the_record_needs_the_pin() {
        let mut v = loaded();
        assert_eq!(v.load(&record(&BAD, 1), None, b""), Err(Error::Locked));
        let Attempt::Correct(_, permit) = v.attempt(&GOOD, b"") else { panic!() };
        v.load(&record(&BAD, 1), Some(permit), b"").unwrap();
        assert!(matches!(v.attempt(&BAD, b""), Attempt::Correct(..)));
        assert_eq!(v.load(&record(&GOOD, 1), None, b""), Err(Error::Locked));
    }

    #[test]
    fn any_changed_bit_wipes() {
        let mut v = loaded();
        let live = index(v.epoch.load(SeqCst));
        for byte in 0..32 + INNER_LEN + TAG_LEN {
            let mut v = loaded();
            let s = &mut v.slots[live];
            match byte {
                0..32 => s.key[byte] ^= 1,
                b if b < 32 + INNER_LEN => s.buf[b - 32] ^= 0x80,
                b => s.tag[b - 32 - INNER_LEN] ^= 1,
            }
            assert!(!v.on_boot());
            assert_wiped(&mut v);
        }
        v.epoch.fetch_add(2, SeqCst); // right slot, wrong epoch
        assert!(!v.rotate(b""));
        assert_wiped(&mut v);
    }

    #[test]
    fn garbage_ram_boots_as_empty() {
        let mut v = Vault::new();
        assert!(!v.on_boot());
        for s in &mut v.slots {
            (s.key, s.buf, s.tag) = ([0xA5; 32], [0x5A; INNER_LEN], [0xC3; TAG_LEN]);
        }
        v.epoch = AtomicU32::new(0xDEAD_BEEF);
        v.magic = AtomicU32::new(MAGIC); // even with the right marker
        assert!(!v.on_boot());
        assert_wiped(&mut v);
    }

    #[test]
    fn no_plaintext_in_the_vault() {
        let v = loaded();
        let (raw, box_key) = (raw(&v), v.box_key().unwrap());
        for secret in [&[0x55; 8][..], &GOOD.verifier()[..8], &box_key[..8], &[3; 8]] {
            assert!(!raw.windows(8).any(|w| w == secret));
        }
    }

    /// The burn-in claim: over time no bit of the master key, the vault or the
    /// tag leans towards the value it is hiding. The live and the zeroed slot
    /// swap every time, so a bit should be 1 in a quarter of the samples.
    #[test]
    fn rotation_leaves_no_bit_sitting_still() {
        const ROUNDS: u32 = 8000;
        let mut v = loaded();
        let mut ones = vec![0u32; core::mem::size_of::<[Slot; 2]>() * 8];
        for _ in 0..ROUNDS {
            assert!(v.rotate(b"")); // even with no fresh entropy at all
            for (i, byte) in raw(&v)[8..].iter().enumerate() {
                for bit in 0..8 {
                    ones[i * 8 + bit] += u32::from(byte >> bit & 1);
                }
            }
        }
        for (i, n) in ones.iter().enumerate() {
            let share = f64::from(*n) / f64::from(ROUNDS);
            assert!((0.22..0.28).contains(&share), "bit {i} is 1 in {share} of samples");
        }
        assert!(matches!(v.attempt(&GOOD, b""), Attempt::Correct(..)));
    }

    #[test]
    fn the_epoch_may_wrap() {
        let mut v = loaded();
        // Move to the last epoch by hand, then step over the edge.
        let inner = v.open().unwrap();
        v.write_slot(u32::MAX, &[1; 32], inner);
        v.epoch.store(u32::MAX, SeqCst);
        assert!(v.on_boot());
        assert!(v.rotate(b""));
        assert_eq!(v.epoch.load(SeqCst), 0);
        assert!(matches!(v.attempt(&GOOD, b""), Attempt::Correct(..)));
    }

    #[test]
    fn the_box_key_lasts_until_a_wipe() {
        let mut v = loaded();
        let key = v.box_key().unwrap();
        v.rotate(b"noise");
        v.attempt(&BAD, b"");
        assert_eq!(v.box_key().unwrap(), key);
        v.init(b"different randomness, also 32 bytes or more").unwrap();
        assert_ne!(v.box_key().unwrap(), key);
    }

    #[test]
    fn an_empty_vault_does_not_count() {
        let mut v = Vault::new();
        assert_eq!(v.init(&[0; MIN_ENTROPY - 1]), Err(Error::Entropy));
        assert_eq!(v.load(&record(&GOOD, 1), None, b""), Err(Error::Dead));
        v.init(ENTROPY).unwrap();
        assert!(v.hello().is_none());
        for _ in 0..10 {
            assert!(matches!(v.attempt(&BAD, b""), Attempt::Empty));
        }
        assert_eq!(failures(&v), 0);
    }
}
