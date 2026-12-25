//! Requests and responses: one byte that says which, then fixed-size fields.
//!
//! Every message is padded to the same length. Someone recording the radio
//! can't tell a wrong PIN from a right one by its size.

use dv300_vault::record::{Auth, Hello, Record, AUTH_LEN, SALT_LEN, SEALED_LEN};
use zeroize::Zeroizing;

pub const LEN: usize = 200;
pub type Plain = Zeroizing<[u8; LEN]>;

pub enum Request {
    /// What do I need to turn my PIN into a proof?
    Hello,
    /// Here is the proof.
    Auth(Auth),
    /// Keep this.
    Load(Record),
    /// Forget everything and make a new box key.
    Renew,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Response {
    /// Nothing is loaded.
    Empty,
    Hello(Hello),
    Wrong {
        attempts_left: u8,
    },
    Wiped,
    Correct {
        sealed: [u8; SEALED_LEN],
    },
    Loaded,
    /// That needs a correct PIN first.
    Locked,
    /// Done; this is the new public key.
    Renewed {
        box_key: [u8; 32],
    },
}

struct Writer {
    out: Plain,
    at: usize,
}

impl Writer {
    fn new(tag: u8) -> Self {
        let mut out = Zeroizing::new([0; LEN]);
        out[0] = tag;
        Self { out, at: 1 }
    }

    fn put(mut self, bytes: &[u8]) -> Self {
        self.out[self.at..self.at + bytes.len()].copy_from_slice(bytes);
        self.at += bytes.len();
        self
    }

    fn hello(self, h: &Hello) -> Self {
        self.put(&[h.kdf_version]).put(&h.salt)
    }
}

/// Reads fixed amounts from a buffer that is always long enough.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> [u8; N] {
        let (head, rest) = self.0.split_at(N);
        self.0 = rest;
        head.try_into().unwrap()
    }

    fn hello(&mut self) -> Hello {
        let [kdf_version] = self.take();
        Hello { kdf_version, salt: self.take::<SALT_LEN>() }
    }
}

// The largest message is a record, checked here so `take` and `put` can't
// run past the end.
const _: () = assert!(1 + 1 + SALT_LEN + 32 + SEALED_LEN <= LEN);

impl Request {
    pub fn encode(&self) -> Plain {
        match self {
            Request::Hello => Writer::new(0),
            Request::Auth(auth) => Writer::new(1).put(&auth.0),
            Request::Load(r) => Writer::new(2).hello(&r.hello).put(&r.verifier).put(&r.sealed),
            Request::Renew => Writer::new(3),
        }
        .out
    }

    pub fn decode(plain: &Plain) -> Option<Self> {
        let mut r = Reader(&plain[1..]);
        Some(match plain[0] {
            0 => Request::Hello,
            1 => Request::Auth(Auth(r.take::<AUTH_LEN>())),
            2 => Request::Load(Record { hello: r.hello(), verifier: r.take(), sealed: r.take() }),
            3 => Request::Renew,
            _ => return None,
        })
    }
}

impl Response {
    pub fn encode(&self) -> Plain {
        match self {
            Response::Empty => Writer::new(0),
            Response::Hello(h) => Writer::new(1).hello(h),
            Response::Wrong { attempts_left } => Writer::new(2).put(&[*attempts_left]),
            Response::Wiped => Writer::new(3),
            Response::Correct { sealed } => Writer::new(4).put(sealed),
            Response::Loaded => Writer::new(5),
            Response::Locked => Writer::new(6),
            Response::Renewed { box_key } => Writer::new(7).put(box_key),
        }
        .out
    }

    pub fn decode(plain: &Plain) -> Option<Self> {
        let mut r = Reader(&plain[1..]);
        Some(match plain[0] {
            0 => Response::Empty,
            1 => Response::Hello(r.hello()),
            2 => Response::Wrong { attempts_left: r.take::<1>()[0] },
            3 => Response::Wiped,
            4 => Response::Correct { sealed: r.take() },
            5 => Response::Loaded,
            6 => Response::Locked,
            7 => Response::Renewed { box_key: r.take() },
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        let hello = Hello { kdf_version: 9, salt: [1; SALT_LEN] };
        for r in [
            Response::Empty,
            Response::Hello(hello),
            Response::Wrong { attempts_left: 2 },
            Response::Wiped,
            Response::Correct { sealed: [3; SEALED_LEN] },
            Response::Loaded,
            Response::Locked,
            Response::Renewed { box_key: [4; 32] },
        ] {
            assert_eq!(Response::decode(&r.encode()), Some(r));
        }
        let record = Record { hello, verifier: [5; 32], sealed: [6; SEALED_LEN] };
        let Some(Request::Load(back)) = Request::decode(&Request::Load(record.clone()).encode()) else { panic!() };
        assert_eq!(back, record);
        let Some(Request::Auth(back)) = Request::decode(&Request::Auth(Auth([7; 32])).encode()) else { panic!() };
        assert_eq!(back.0, [7; 32]);
    }

    #[test]
    fn any_first_byte_is_handled() {
        for tag in 0..=255 {
            let plain = Zeroizing::new([tag; LEN]);
            assert_eq!(Request::decode(&plain).is_some(), tag <= 3);
            assert_eq!(Response::decode(&plain).is_some(), tag <= 7);
        }
    }
}
