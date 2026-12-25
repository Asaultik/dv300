//! The box's side of one connection. The firmware (or the simulator) feeds it
//! frames and sends back what it returns.

use alloc::vec::Vec;

use dv300_vault::vault::{Attempt, Error, Permit, Vault, MIN_ENTROPY};
use zeroize::Zeroizing;

use crate::channel::{public_key, respond, Channel};
use crate::message::{Request, Response};
use crate::{ASK_KEY, HANDSHAKE, MAX_FRAME};

/// Fills a buffer with random bytes.
pub type Rng<'a> = &'a mut dyn FnMut(&mut [u8]);

/// Hang up. The other side is broken, hostile, or not entitled to an answer,
/// and doesn't get told which.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HangUp;

/// One connection. Drop it when the connection ends: a correct PIN is worth
/// nothing beyond that.
#[derive(Default)]
pub struct Session {
    channel: Option<Channel>,
    permit: Option<Permit>,
}

fn random<const N: usize>(rng: Rng) -> Zeroizing<[u8; N]> {
    let mut out = Zeroizing::new([0; N]);
    rng(&mut out[..]);
    out
}

impl Session {
    pub fn new() -> Self {
        Self::default()
    }

    /// Answer one frame. After [`HangUp`], close the connection.
    pub fn handle(&mut self, vault: &mut Vault, frame: &[u8], rng: Rng) -> Result<Vec<u8>, HangUp> {
        if frame.len() > MAX_FRAME {
            return Err(HangUp);
        }
        let Some(channel) = &mut self.channel else {
            return self.first(vault, frame, rng);
        };
        let request = channel.open(frame).ok().and_then(|plain| Request::decode(&plain)).ok_or(HangUp)?;
        let response = Self::answer(&mut self.permit, vault, request, rng)?;
        channel.seal(&response.encode()).map_err(|_| HangUp)
    }

    fn first(&mut self, vault: &mut Vault, frame: &[u8], rng: Rng) -> Result<Vec<u8>, HangUp> {
        if !vault.is_live() {
            // New, or wiped: start over as an empty box.
            vault.init(&random::<MIN_ENTROPY>(rng)[..]).map_err(|_| HangUp)?;
        }
        let secret = vault.box_key().ok_or(HangUp)?;
        match frame {
            // Only an empty box tells its key. Otherwise a lazy app might ask
            // instead of using the published one, and trust a fake box.
            [ASK_KEY] if vault.hello().is_none() => {
                let mut reply = Vec::from([ASK_KEY]);
                reply.extend_from_slice(&public_key(&secret));
                Ok(reply)
            }
            [HANDSHAKE, message @ ..] => {
                let (channel, reply) = respond(&secret, *random(rng), message).map_err(|_| HangUp)?;
                self.channel = Some(channel);
                Ok(reply)
            }
            _ => Err(HangUp),
        }
    }

    fn answer(permit: &mut Option<Permit>, vault: &mut Vault, request: Request, rng: Rng) -> Result<Response, HangUp> {
        Ok(match request {
            Request::Hello => match vault.hello() {
                Some(hello) => Response::Hello(hello),
                None if vault.is_live() => Response::Empty,
                None => Response::Wiped,
            },
            Request::Auth(auth) => {
                // Whatever an earlier PIN allowed ends here.
                *permit = None;
                match vault.attempt(&auth, &random::<32>(rng)[..]) {
                    Attempt::Correct(record, p) => {
                        *permit = Some(p);
                        Response::Correct { sealed: record.sealed }
                    }
                    Attempt::Wrong { attempts_left } => Response::Wrong { attempts_left },
                    Attempt::Empty => Response::Empty,
                    Attempt::Wiped => Response::Wiped,
                }
            }
            Request::Load(record) => match vault.load(&record, permit.take(), &random::<32>(rng)[..]) {
                Ok(()) => Response::Loaded,
                Err(Error::Locked) => Response::Locked,
                Err(Error::Dead | Error::Entropy) => Response::Wiped,
            },
            Request::Renew => {
                if permit.take().is_none() {
                    return Ok(Response::Locked);
                }
                vault.init(&random::<MIN_ENTROPY>(rng)[..]).map_err(|_| HangUp)?;
                Response::Renewed { box_key: public_key(&*vault.box_key().ok_or(HangUp)?) }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channel::Initiator;
    use crate::message::{Plain, LEN};
    use dv300_vault::record::{Auth, Hello, Record, SALT_LEN, SEALED_LEN};

    /// Repeatable, for tests only.
    struct TestRng(u64);

    impl TestRng {
        fn fill(&mut self, out: &mut [u8]) {
            for b in out {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                *b = (self.0 >> 32) as u8;
            }
        }
    }

    struct Pair {
        vault: Vault,
        rng: TestRng,
        session: Session,
        phone: Option<Channel>,
    }

    const GOOD: Auth = Auth([7; 32]);
    const BAD: Auth = Auth([8; 32]);

    fn record(auth: &Auth) -> Record {
        Record {
            hello: Hello { kdf_version: 1, salt: [3; SALT_LEN] },
            verifier: auth.verifier(),
            sealed: [5; SEALED_LEN],
        }
    }

    impl Pair {
        fn empty() -> Self {
            Pair { vault: Vault::new(), rng: TestRng(0x1234_5678_9abc), session: Session::new(), phone: None }
        }

        fn raw(&mut self, frame: &[u8]) -> Result<Vec<u8>, HangUp> {
            let rng = &mut self.rng;
            self.session.handle(&mut self.vault, frame, &mut |b| rng.fill(b))
        }

        fn ask_key(&mut self) -> Result<[u8; 32], HangUp> {
            self.session = Session::new();
            self.raw(&[ASK_KEY]).map(|r| r[1..].try_into().unwrap())
        }

        fn connect(&mut self, key: &[u8; 32]) -> Result<(), HangUp> {
            self.session = Session::new();
            let (init, msg) = Initiator::new(key, [9; 32]).unwrap();
            let reply = self.raw(&[&[HANDSHAKE], &msg[..]].concat())?;
            self.phone = Some(init.finish(&reply).map_err(|_| HangUp)?);
            Ok(())
        }

        fn send(&mut self, plain: &Plain) -> Result<Response, HangUp> {
            let frame = self.phone.as_mut().unwrap().seal(plain).unwrap();
            let reply = self.raw(&frame)?;
            Ok(Response::decode(&self.phone.as_mut().unwrap().open(&reply).unwrap()).unwrap())
        }

        fn ask(&mut self, r: Request) -> Response {
            self.send(&r.encode()).unwrap()
        }

        fn loaded() -> (Self, [u8; 32]) {
            let mut p = Self::empty();
            let key = p.ask_key().unwrap();
            p.connect(&key).unwrap();
            assert_eq!(p.ask(Request::Load(record(&GOOD))), Response::Loaded);
            (p, key)
        }
    }

    #[test]
    fn set_up_then_recover() {
        let (mut p, key) = Pair::loaded();
        p.connect(&key).unwrap();
        assert_eq!(p.ask(Request::Hello), Response::Hello(record(&GOOD).hello));
        assert_eq!(p.ask(Request::Auth(BAD)), Response::Wrong { attempts_left: 2 });
        assert_eq!(p.ask(Request::Auth(GOOD)), Response::Correct { sealed: [5; SEALED_LEN] });
    }

    #[test]
    fn a_loaded_box_does_not_tell_its_key() {
        let (mut p, _) = Pair::loaded();
        assert_eq!(p.ask_key(), Err(HangUp));
    }

    #[test]
    fn a_phone_with_the_wrong_key_gets_nothing() {
        let (mut p, key) = Pair::loaded();
        let mut other = key;
        other[0] ^= 1;
        assert_eq!(p.connect(&other), Err(HangUp));
    }

    #[test]
    fn a_box_with_the_wrong_key_is_noticed() {
        let (_, key) = Pair::loaded();
        // The fake accepts anything and answers with its own handshake.
        let (init, _) = Initiator::new(&key, [9; 32]).unwrap();
        let (_, msg_for_fake) = Initiator::new(&public_key(&[1; 32]), [9; 32]).unwrap();
        let (_, reply) = respond(&[1; 32], [2; 32], &msg_for_fake).unwrap();
        assert!(init.finish(&reply).is_err());
    }

    #[test]
    fn a_new_connection_does_not_reset_the_count() {
        let (mut p, key) = Pair::loaded();
        for left in [2, 1] {
            p.connect(&key).unwrap();
            assert_eq!(p.ask(Request::Auth(BAD)), Response::Wrong { attempts_left: left });
        }
        p.connect(&key).unwrap();
        assert_eq!(p.ask(Request::Auth(BAD)), Response::Wiped);
        assert_eq!(p.ask(Request::Auth(GOOD)), Response::Wiped);
        // It comes back empty, as a different box.
        assert_eq!(p.connect(&key), Err(HangUp));
        assert_ne!(p.ask_key().unwrap(), key);
    }

    #[test]
    fn a_correct_pin_counts_for_one_connection_and_one_change() {
        let (mut p, key) = Pair::loaded();
        for locked in [Request::Load(record(&BAD)), Request::Renew] {
            assert_eq!(p.ask(locked), Response::Locked);
        }
        p.ask(Request::Auth(GOOD));
        p.connect(&key).unwrap();
        assert_eq!(p.ask(Request::Renew), Response::Locked);

        p.ask(Request::Auth(GOOD));
        p.ask(Request::Auth(BAD));
        assert_eq!(p.ask(Request::Renew), Response::Locked);

        p.ask(Request::Auth(GOOD));
        assert_eq!(p.ask(Request::Load(record(&BAD))), Response::Loaded);
        assert_eq!(p.ask(Request::Load(record(&GOOD))), Response::Locked);
    }

    #[test]
    fn renewing_forgets_everything_and_gives_a_new_key() {
        let (mut p, key) = Pair::loaded();
        p.ask(Request::Auth(GOOD));
        let Response::Renewed { box_key } = p.ask(Request::Renew) else { panic!() };
        assert_ne!(box_key, key);
        assert_eq!(p.ask(Request::Auth(GOOD)), Response::Empty);
        // The same connection can load it again.
        assert_eq!(p.ask(Request::Load(record(&GOOD))), Response::Loaded);
        assert_eq!(p.connect(&key), Err(HangUp));
        p.connect(&box_key).unwrap();
        assert!(matches!(p.ask(Request::Auth(GOOD)), Response::Correct { .. }));
    }

    #[test]
    fn replayed_and_altered_frames_are_refused() {
        let (mut p, key) = Pair::loaded();
        p.connect(&key).unwrap();
        let frame = p.phone.as_mut().unwrap().seal(&Request::Auth(BAD).encode()).unwrap();
        let mut altered = frame.clone();
        altered[20] ^= 1;
        assert_eq!(p.raw(&altered), Err(HangUp));
        p.raw(&frame).unwrap();
        assert_eq!(p.raw(&frame), Err(HangUp));
        // Only the one that got through was counted.
        p.connect(&key).unwrap();
        assert_eq!(p.ask(Request::Auth(BAD)), Response::Wrong { attempts_left: 1 });
    }

    #[test]
    fn every_response_has_the_same_size() {
        let (mut p, _) = Pair::loaded();
        let mut sizes = Vec::new();
        for r in [Request::Hello, Request::Auth(BAD), Request::Auth(GOOD), Request::Renew, Request::Hello] {
            let frame = p.phone.as_mut().unwrap().seal(&r.encode()).unwrap();
            sizes.push(p.raw(&frame).unwrap().len());
        }
        assert!(sizes.iter().all(|&n| n == sizes[0]));
    }

    #[test]
    fn hostile_input_never_panics() {
        let (mut p, key) = Pair::loaded();
        let mut noise = TestRng(42);
        for i in 0..20_000usize {
            // Raw bytes, before and after a handshake.
            let mut junk = [0; MAX_FRAME + 8];
            noise.fill(&mut junk);
            let n = junk[0] as usize + (i % 9);
            junk[1] &= 1;
            if i % 3 == 0 {
                p.session = Session::new();
            }
            assert!(p.raw(&junk[1..1 + n]).is_err());
            // Properly encrypted nonsense. Not tag 1, which would wipe.
            if i % 10 == 0 {
                p.connect(&key).unwrap();
                let mut plain = Zeroizing::new([0; LEN]);
                noise.fill(&mut plain[..]);
                if plain[0] != 1 {
                    let _ = p.send(&plain);
                }
            }
        }
        p.connect(&key).unwrap();
        assert!(matches!(p.ask(Request::Auth(GOOD)), Response::Correct { .. }));
    }
}
