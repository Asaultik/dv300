//! Talking to a box over any byte stream.

use std::io::{self, Read, Write};

use dv300_link::channel::{Broken, Channel, Initiator};
use dv300_link::message::{Request, Response};
use dv300_link::{ASK_KEY, HANDSHAKE, MAX_FRAME};
use dv300_vault::record::{Record, SALT_LEN};
use zeroize::Zeroizing;

use crate::PinKeys;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// It couldn't prove it is the box whose key we have. Also what a box
    /// that was wiped looks like.
    NotTheBox,
    /// It is the box, but it said something that makes no sense here.
    Confused,
    /// The box refuses to be set up: it already holds a key.
    InUse,
    /// The box holds nothing.
    Empty,
    WrongPin {
        attempts_left: u8,
    },
    Wiped,
    /// The box wants the PIN first.
    Locked,
    Pin(crate::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "connection problem: {e}"),
            Error::NotTheBox => f.write_str(
                "this is NOT the box that key belongs to. Either it is a fake, or the box was wiped since. \
                 The PIN was not used",
            ),
            Error::Confused => f.write_str("the box gave an answer that makes no sense"),
            Error::InUse => f.write_str("this box already holds a key"),
            Error::Empty => f.write_str("the box is empty"),
            Error::WrongPin { attempts_left: 1 } => {
                f.write_str("wrong PIN. ONE attempt left, then the box wipes itself")
            }
            Error::WrongPin { attempts_left } => write!(f, "wrong PIN, {attempts_left} attempts left"),
            Error::Wiped => f.write_str("the box has wiped itself"),
            Error::Locked => f.write_str("the box wants the PIN first"),
            Error::Pin(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

impl From<crate::Error> for Error {
    fn from(e: crate::Error) -> Self {
        Error::Pin(e)
    }
}

impl From<Broken> for Error {
    fn from(_: Broken) -> Self {
        Error::Confused
    }
}

/// Fresh random bytes from the operating system.
pub fn random<const N: usize>() -> [u8; N] {
    let mut out = [0; N];
    getrandom::fill(&mut out).expect("the operating system provides randomness");
    out
}

pub fn write_frame(to: &mut impl Write, frame: &[u8]) -> io::Result<()> {
    // One write, so it leaves as one packet.
    let mut out = (frame.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(frame);
    to.write_all(&out)?;
    to.flush()
}

pub fn read_frame(from: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut len = [0; 2];
    from.read_exact(&mut len)?;
    let len = u16::from_be_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut frame = vec![0; len];
    from.read_exact(&mut frame)?;
    Ok(frame)
}

/// How a box says no before the encryption is up: it just closes.
fn hung_up(e: io::Error, means: Error) -> Error {
    match e.kind() {
        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe => means,
        _ => Error::Io(e),
    }
}

/// Ask an empty box for its public key. For setting up only, with the box in
/// front of you. The box closes the connection afterwards or not; open a new
/// one for [`Connection::open`].
pub fn ask_key(stream: &mut (impl Read + Write)) -> Result<[u8; 32], Error> {
    write_frame(stream, &[ASK_KEY])?;
    let reply = read_frame(stream).map_err(|e| hung_up(e, Error::InUse))?;
    match reply.split_first() {
        Some((&ASK_KEY, key)) => key.try_into().map_err(|_| Error::Confused),
        _ => Err(Error::Confused),
    }
}

pub struct Connection<S> {
    stream: S,
    channel: Channel,
}

impl<S: Read + Write> Connection<S> {
    /// Fails with [`Error::NotTheBox`] unless the other side holds the secret
    /// for `box_key`.
    pub fn open(mut stream: S, box_key: &[u8; 32]) -> Result<Self, Error> {
        let (init, message) = Initiator::new(box_key, random())?;
        write_frame(&mut stream, &[&[HANDSHAKE], &message[..]].concat())?;
        let reply = read_frame(&mut stream).map_err(|e| hung_up(e, Error::NotTheBox))?;
        let channel = init.finish(&reply).map_err(|_| Error::NotTheBox)?;
        Ok(Self { stream, channel })
    }

    fn ask(&mut self, request: Request) -> Result<Response, Error> {
        write_frame(&mut self.stream, &self.channel.seal(&request.encode())?)?;
        let plain = self.channel.open(&read_frame(&mut self.stream)?)?;
        match Response::decode(&plain).ok_or(Error::Confused)? {
            Response::Empty => Err(Error::Empty),
            Response::Wiped => Err(Error::Wiped),
            Response::Locked => Err(Error::Locked),
            Response::Wrong { attempts_left } => Err(Error::WrongPin { attempts_left }),
            answer => Ok(answer),
        }
    }

    /// Get the private key out. A wrong PIN costs an attempt.
    pub fn unlock(&mut self, pin: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
        let Response::Hello(hello) = self.ask(Request::Hello)? else { return Err(Error::Confused) };
        let keys = PinKeys::derive(pin, hello)?;
        let Response::Correct { sealed } = self.ask(Request::Auth(keys.auth().clone()))? else {
            return Err(Error::Confused);
        };
        Ok(keys.open(&Record { hello, verifier: keys.auth().verifier(), sealed })?)
    }

    /// Put a private key in. The box must be empty, or have been unlocked on
    /// this connection.
    pub fn load(&mut self, pin: &str, secret: &[u8]) -> Result<(), Error> {
        let record = crate::seal(pin, secret, random::<SALT_LEN>())?;
        match self.ask(Request::Load(record))? {
            Response::Loaded => Ok(()),
            _ => Err(Error::Confused),
        }
    }

    /// Make the box forget everything and become a new one, with the returned
    /// public key. Needs [`Connection::unlock`] first.
    pub fn renew(&mut self) -> Result<[u8; 32], Error> {
        match self.ask(Request::Renew)? {
            Response::Renewed { box_key } => Ok(box_key),
            _ => Err(Error::Confused),
        }
    }
}
