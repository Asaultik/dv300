//! A fake DV300 for practising: the real vault and server, but on this PC.
//! Kill it and its memory is gone, like a real one without power.

use std::io::ErrorKind;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

use dv300_client::connection::{random, read_frame, write_frame};
use dv300_link::server::Session;
use dv300_vault::vault::Vault;

const ROTATE_EVERY: Duration = Duration::from_secs(5);

fn serve(mut stream: TcpStream, vault: &mut Vault) -> std::io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(120)))?;
    let mut session = Session::new();
    loop {
        let frame = read_frame(&mut stream)?;
        match session.handle(vault, &frame, &mut |out| getrandom::fill(out).expect("randomness")) {
            Ok(reply) => write_frame(&mut stream, &reply)?,
            Err(_) => return Ok(()),
        }
    }
}

fn main() -> std::io::Result<()> {
    let port = std::env::args().nth(1).map_or(3300, |p| p.parse().expect("usage: dv300-sim [port]"));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    println!("fake box listening on {}", listener.local_addr()?);
    listener.set_nonblocking(true)?;

    let mut vault = Vault::new();
    let mut rotated = Instant::now();
    loop {
        // One connection at a time, as on the real box.
        match listener.accept() {
            Ok((stream, _)) => {
                let end = serve(stream, &mut vault);
                let state = match (vault.is_live(), vault.hello()) {
                    (false, _) => "wiped",
                    (true, None) => "empty",
                    (true, Some(_)) => "holding a key",
                };
                match end {
                    Err(e) if e.kind() != ErrorKind::UnexpectedEof => println!("connection lost ({e}); {state}"),
                    _ => println!("connection over; {state}"),
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => return Err(e),
        }
        if rotated.elapsed() > ROTATE_EVERY && vault.is_live() {
            vault.rotate(&random::<32>());
            rotated = Instant::now();
        }
    }
}
