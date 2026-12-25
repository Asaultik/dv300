//! `dv300`: set up a box, check on it, and get your data back with it.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, IsTerminal, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use age::secrecy::{ExposeSecret, SecretString};
use dv300_client::connection::{ask_key, Connection};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const HELP: &str = "\
dv300: set up a DV300, check on it, and decrypt age backups with its key

First join the box's hotspot, then:

  dv300 setup   --box-key NEW --recipient NEW [--identity FILE]
      Load an empty box. Makes a new age key, or loads the one in FILE to
      give a second box the same key. Writes two files that are safe to
      publish: the box's key, and the recipient to encrypt backups to.

  dv300 decrypt --box-key FILE [--box-key FILE] --out DIR BACKUP...
      Decrypt backups into DIR. The private key stays in memory.

  dv300 check   --box-key FILE [--box-key FILE] --recipient FILE
      See whether a box still works and holds the right key.

  dv300 renew   --box-key FILE --new-box-key NEW
      Make the box forget everything and load the key again.
      Publish the new box key afterwards: the old one is dead.

  dv300 export  --box-key FILE [--box-key FILE] --out NEW
      Save the private key, encrypted with a passphrase (age format).

Options:
  --addr HOST:PORT   where the box is (default 192.168.4.1:3300)
  --box-key FILE     the box's published key. Give the copies from both places
                     you keep it: if they differ, someone changed one.
";

const KEY_PREFIX: &str = "dv300-box-1 ";

// ---- arguments ---------------------------------------------------------------

#[derive(Default)]
struct Args {
    command: String,
    addr: Option<String>,
    box_keys: Vec<PathBuf>,
    new_box_key: Option<PathBuf>,
    recipient: Option<PathBuf>,
    identity: Option<PathBuf>,
    out: Option<PathBuf>,
    files: Vec<PathBuf>,
}

fn parse_args() -> Result<Args> {
    use lexopt::prelude::*;
    let mut args = Args::default();
    let mut parser = lexopt::Parser::from_env();
    while let Some(arg) = parser.next()? {
        match arg {
            Long("addr") => args.addr = Some(parser.value()?.string()?),
            Long("box-key") => args.box_keys.push(parser.value()?.into()),
            Long("new-box-key") => args.new_box_key = Some(parser.value()?.into()),
            Long("recipient") => args.recipient = Some(parser.value()?.into()),
            Long("identity") => args.identity = Some(parser.value()?.into()),
            Long("out") => args.out = Some(parser.value()?.into()),
            Long("help") | Short('h') => {
                print!("{HELP}");
                std::process::exit(0);
            }
            Value(v) if args.command.is_empty() => args.command = v.string()?,
            Value(v) => args.files.push(v.into()),
            other => return Err(other.unexpected().into()),
        }
    }
    Ok(args)
}

fn need<'a>(value: &'a Option<PathBuf>, name: &str) -> Result<&'a Path> {
    value.as_deref().ok_or_else(|| format!("{name} is missing, see dv300 --help").into())
}

// ---- files and prompts -------------------------------------------------------

/// Never overwrites anything.
fn create(path: &Path, mode: u32) -> Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()).into())
}

fn read(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?))
}

fn refuse_existing(paths: &[&Path]) -> Result<()> {
    match paths.iter().find(|p| p.symlink_metadata().is_ok()) {
        Some(p) => Err(format!("{} already exists", p.display()).into()),
        None => Ok(()),
    }
}

/// From the terminal without showing it, or a line of stdin in scripts.
fn ask_secret(prompt: &str) -> Result<Zeroizing<String>> {
    if io::stdin().is_terminal() {
        return Ok(Zeroizing::new(rpassword::prompt_password(prompt)?));
    }
    let mut line = Zeroizing::new(String::with_capacity(1024));
    if io::stdin().lock().read_line(&mut line)? == 0 {
        return Err("no PIN given".into());
    }
    Ok(line)
}

fn ask_new_secret(what: &str) -> Result<Zeroizing<String>> {
    let first = ask_secret(&format!("New {what}: "))?;
    let second = ask_secret(&format!("Again, the same {what}: "))?;
    if first.trim() != second.trim() {
        return Err("those two are not the same".into());
    }
    Ok(first)
}

/// The owner decides how long the PIN is. This says what the choice means.
fn describe_pin(pin: &str) {
    let pin = pin.trim();
    let digits = pin.chars().filter(|c| !c.is_whitespace()).count();
    if !pin.chars().all(|c| c.is_ascii_digit() || c.is_whitespace()) {
        return;
    }
    // Half a second per guess, on a thousand machines.
    let days = 10f64.powi(digits as i32) * 0.5 / 1000.0 / 86400.0;
    let time = match days {
        d if d < 1.0 / 24.0 => "minutes".into(),
        d if d < 2.0 => format!("{:.0} hours", (d * 24.0).max(1.0)),
        d if d < 730.0 => format!("{d:.0} days"),
        d => format!("{:.0} years", d / 365.0),
    };
    eprintln!("Note: the box allows three tries, so this PIN is fine against someone who only has the box.");
    eprintln!("A lab that reads its memory could try every {digits}-digit PIN in roughly {time}. Words last longer.");
}

fn write_box_key(path: &Path, key: &[u8; 32]) -> Result<()> {
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    Ok(writeln!(create(path, 0o644)?, "{KEY_PREFIX}{hex}")?)
}

fn parse_box_key(text: &str) -> Option<[u8; 32]> {
    let hex = text.trim().strip_prefix(KEY_PREFIX)?.as_bytes();
    let mut key = [0; 32];
    if hex.len() != 64 || !hex.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    for (byte, pair) in key.iter_mut().zip(hex.chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(key)
}

/// All copies must agree.
fn read_box_key(paths: &[PathBuf]) -> Result<[u8; 32]> {
    let mut keys = Vec::new();
    for path in paths {
        let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        keys.push(parse_box_key(&text).ok_or_else(|| format!("{} is not a box key", path.display()))?);
    }
    let first = *keys.first().ok_or("--box-key is missing, see dv300 --help")?;
    if keys.iter().any(|k| *k != first) {
        return Err("the copies of the box key DIFFER. One is out of date, or someone replaced it. \
                    Don't enter your PIN until you know which"
            .into());
    }
    if keys.len() == 1 {
        eprintln!("Note: only one copy of the box key given, so nothing would show if it had been replaced.");
    }
    Ok(first)
}

// ---- the box -----------------------------------------------------------------

fn dial(args: &Args) -> Result<TcpStream> {
    let addr = args.addr.as_deref().unwrap_or("192.168.4.1:3300");
    let resolved = addr.to_socket_addrs()?.next().ok_or("that address leads nowhere")?;
    let stream = TcpStream::connect_timeout(&resolved, Duration::from_secs(10))
        .map_err(|e| format!("can't reach a box at {addr}: {e}. Are you on its hotspot?"))?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

type Box300 = Connection<TcpStream>;

/// Asks for the PIN only once the box has proven itself.
fn unlock(args: &Args) -> Result<(Box300, Zeroizing<String>, age::pq::Identity)> {
    let key = read_box_key(&args.box_keys)?;
    let mut conn = Connection::open(dial(args)?, &key)?;
    eprintln!("This is the right box.");
    let pin = ask_secret("PIN: ")?;
    let identity = parse_identity(&conn.unlock(&pin)?)?;
    Ok((conn, pin, identity))
}

fn parse_identity(bytes: &[u8]) -> Result<age::pq::Identity> {
    std::str::from_utf8(bytes)?
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .ok_or("no key in there")?
        .parse()
        .map_err(|e| format!("not a post-quantum age key (AGE-SECRET-KEY-PQ-1...): {e}").into())
}

fn read_identity(path: &Path) -> Result<age::pq::Identity> {
    let bytes = read(path)?;
    if !bytes.starts_with(b"age-encryption.org/") {
        return parse_identity(&bytes);
    }
    let passphrase = ask_secret(&format!("Passphrase of {}: ", path.display()))?;
    let identity = age::scrypt::Identity::new(SecretString::from(passphrase.trim().to_owned()));
    parse_identity(&Zeroizing::new(age::decrypt(&identity, &bytes)?))
}

fn setup(args: &Args) -> Result<()> {
    let (key_out, recipient_out) = match &args.box_keys[..] {
        [one] => (one.as_path(), need(&args.recipient, "--recipient")?),
        _ => return Err("setup needs exactly one --box-key, the file to write".into()),
    };
    refuse_existing(&[key_out, recipient_out])?;
    let identity = match &args.identity {
        Some(path) => read_identity(path)?,
        None => age::pq::Identity::generate(),
    };

    let key = ask_key(&mut dial(args)?)?;
    let mut conn = Connection::open(dial(args)?, &key)?;
    let pin = ask_new_secret("PIN")?;
    describe_pin(&pin);
    let secret = identity.to_string();
    conn.load(&pin, secret.expose_secret().as_bytes())?;
    // Prove that it comes back out before anyone relies on it.
    if parse_identity(&conn.unlock(&pin)?)?.to_public().to_string() != identity.to_public().to_string() {
        return Err("the box returned a different key than it was given".into());
    }
    write_box_key(key_out, &key)?;
    writeln!(create(recipient_out, 0o644)?, "{}", identity.to_public())?;

    println!("The box holds the key, and gave it back when asked.");
    println!("Publish {} in two places under different accounts.", key_out.display());
    println!("Encrypt backups with: age -R {} -o FILE.age FILE", recipient_out.display());
    if args.identity.is_none() {
        println!("This box is now the ONLY copy of the private key. Set up another one with the same key:");
        println!("  dv300 export, then dv300 setup --identity on the next box.");
    }
    Ok(())
}

fn check(args: &Args) -> Result<()> {
    let wanted = fs::read_to_string(need(&args.recipient, "--recipient")?)?;
    let (_, _, identity) = unlock(args)?;
    if identity.to_public().to_string() != wanted.trim() {
        return Err("the box works, but holds a DIFFERENT key than that recipient's".into());
    }
    println!("The box works and holds the right key.");
    Ok(())
}

fn renew(args: &Args) -> Result<()> {
    let key_out = need(&args.new_box_key, "--new-box-key")?;
    refuse_existing(&[key_out])?;
    let (mut conn, pin, identity) = unlock(args)?;
    // Made before the wipe, so a full disk can't cost us the box.
    let mut file = create(key_out, 0o644)?;
    let key = conn.renew()?;
    conn.load(&pin, identity.to_string().expose_secret().as_bytes()).map_err(|e| {
        format!("the box forgot its key but did not take it back: {e}. Set it up again from another box")
    })?;
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    writeln!(file, "{KEY_PREFIX}{hex}")?;
    println!("Done. Replace the published box key with {} now.", key_out.display());
    Ok(())
}

fn export(args: &Args) -> Result<()> {
    let out = need(&args.out, "--out")?;
    refuse_existing(&[out])?;
    let (_, _, identity) = unlock(args)?;
    let passphrase = ask_new_secret("passphrase for the file")?;
    if passphrase.trim().is_empty() {
        return Err("the passphrase is empty".into());
    }
    let recipient = age::scrypt::Recipient::new(SecretString::from(passphrase.trim().to_owned()));
    let encrypted = age::encrypt(&recipient, identity.to_string().expose_secret().as_bytes())?;
    create(out, 0o600)?.write_all(&encrypted)?;
    println!("Saved {}. Anyone with the file and the passphrase can read all backups.", out.display());
    Ok(())
}

/// `backup.tar.age` becomes `DIR/backup.tar`.
fn output_name(dir: &Path, input: &Path) -> Result<PathBuf> {
    let name = if input.extension().is_some_and(|e| e == "age") { input.file_stem() } else { input.file_name() };
    Ok(dir.join(name.ok_or_else(|| format!("{} is not a file", input.display()))?))
}

fn decrypt(args: &Args) -> Result<()> {
    let dir = need(&args.out, "--out")?;
    if args.files.is_empty() {
        return Err("no backups given".into());
    }
    if !dir.is_dir() {
        return Err(format!("{} is not a directory", dir.display()).into());
    }
    // Find every problem that can be found before bothering the box.
    let mut jobs = Vec::new();
    for input in &args.files {
        let file = File::open(input).map_err(|e| format!("{}: {e}", input.display()))?;
        let backup =
            age::Decryptor::new_buffered(BufReader::new(file)).map_err(|e| format!("{}: {e}", input.display()))?;
        let output = output_name(dir, input)?;
        refuse_existing(&[&output])?;
        if jobs.iter().any(|(_, _, other)| *other == output) {
            return Err(format!("two backups would both become {}", output.display()).into());
        }
        jobs.push((input, backup, output));
    }

    let (conn, _, identity) = unlock(args)?;
    drop(conn);
    let mut failed = 0;
    for (input, backup, output) in jobs {
        let result = backup
            .decrypt(std::iter::once(&identity as &dyn age::Identity))
            .map_err(Into::into)
            .and_then(|plain| save(plain, &output));
        match result {
            Ok(()) => println!("{}", output.display()),
            Err(e) => {
                eprintln!("{}: {e}", input.display());
                failed += 1;
            }
        }
    }
    if failed > 0 {
        return Err(format!("{failed} backup(s) could not be decrypted").into());
    }
    Ok(())
}

/// The file gets its real name only once all of it is there and checked, so a
/// damaged or cut-off backup can't pass for a whole one.
fn save(mut plain: impl Read, output: &Path) -> Result<()> {
    let mut part: OsString = output.into();
    part.push(".part");
    let part = PathBuf::from(part);
    let mut file = create(&part, 0o600)?;
    let result = io::copy(&mut plain, &mut file)
        .and_then(|_| file.sync_all())
        // Like a rename, but refuses to replace a file.
        .and_then(|()| fs::hard_link(&part, output))
        .or_else(|e| match e.kind() {
            // FAT flash drives have no hard links.
            io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported if output.symlink_metadata().is_err() => {
                fs::rename(&part, output)
            }
            _ => Err(e),
        });
    let _ = fs::remove_file(&part);
    Ok(result?)
}

fn main() -> std::process::ExitCode {
    // No core dumps, and no other program of the same user reading our memory.
    // (Root still can. This machine is trusted, there is no way around it.)
    let none = rustix::process::Rlimit { current: Some(0), maximum: Some(0) };
    let _ = rustix::process::setrlimit(rustix::process::Resource::Core, none);
    #[cfg(target_os = "linux")]
    let _ = rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable);

    let result = parse_args().and_then(|args| match args.command.as_str() {
        "setup" => setup(&args),
        "decrypt" => decrypt(&args),
        "check" => check(&args),
        "renew" => renew(&args),
        "export" => export(&args),
        "" => Err("nothing to do, see dv300 --help".into()),
        other => Err(format!("unknown command {other}, see dv300 --help").into()),
    });
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("dv300: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
