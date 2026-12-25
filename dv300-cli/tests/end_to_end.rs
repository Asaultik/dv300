//! The real CLI against the fake box, over TCP.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

struct Sim {
    child: Child,
    addr: String,
}

impl Sim {
    fn start() -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dv300-sim")).arg("0").stdout(Stdio::piped()).spawn().unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        // Keep reading, or the simulator would stop at a full pipe.
        std::thread::spawn(move || out.lines().for_each(drop));
        Sim { child, addr: line.trim().rsplit(' ').next().unwrap().into() }
    }
}

impl Drop for Sim {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("out")).unwrap();
        Dir(dir)
    }

    /// Runs `dv300 args...`, typing `input`. Returns success and all output.
    fn run(&self, sim: &Sim, args: &str, input: &str) -> (bool, String) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dv300"))
            .current_dir(&self.0)
            .args(args.split(' '))
            .args(["--addr", &sim.addr])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // It may exit without reading everything.
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        let out = child.wait_with_output().unwrap();
        (out.status.success(), String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned())
    }

    fn ok(&self, sim: &Sim, args: &str, input: &str) -> String {
        let (ok, text) = self.run(sim, args, input);
        assert!(ok, "dv300 {args}: {text}");
        text
    }

    fn fails(&self, sim: &Sim, args: &str, input: &str, why: &str) {
        let (ok, text) = self.run(sim, args, input);
        assert!(!ok && text.contains(why), "dv300 {args}: expected \"{why}\", got: {text}");
    }

    fn backup(&self, name: &str, content: &[u8]) {
        let recipient: age::pq::Recipient =
            fs::read_to_string(self.0.join("me.recipient")).unwrap().trim().parse().unwrap();
        fs::write(self.0.join(name), age::encrypt(&recipient, content).unwrap()).unwrap();
    }

    fn exists(&self, name: &str) -> bool {
        self.0.join(name).exists()
    }
}

const SETUP: &str = "setup --box-key box.key --recipient me.recipient";

#[test]
fn back_up_and_recover() {
    let (sim, dir) = (Sim::start(), Dir::new("recover"));
    dir.ok(&sim, SETUP, "four words go here\nfour words go here\n");
    let big: Vec<u8> = (0..300_000u32).map(|i| (i * 7) as u8).collect();
    dir.backup("photos.tar.age", &big);
    dir.backup("notes.age", b"");

    let decrypt = "decrypt --box-key box.key --box-key box.key --out out photos.tar.age notes.age";
    dir.fails(&sim, decrypt, "wrong\n", "wrong PIN, 2 attempts left");
    assert!(!dir.exists("out/notes"));
    dir.ok(&sim, decrypt, "four words go here\n");
    assert_eq!(fs::read(dir.0.join("out/photos.tar")).unwrap(), big);
    assert_eq!(fs::read(dir.0.join("out/notes")).unwrap(), b"");

    dir.fails(&sim, decrypt, "", "already exists");
    dir.ok(&sim, "check --box-key box.key --recipient me.recipient", "four words go here\n");
}

#[test]
fn a_damaged_backup_leaves_no_file() {
    let (sim, dir) = (Sim::start(), Dir::new("damaged"));
    dir.ok(&sim, SETUP, "1234\n1234\n");
    dir.backup("a.age", &[5; 200_000]);
    dir.backup("b.age", b"fine");
    let whole = fs::read(dir.0.join("a.age")).unwrap();
    fs::write(dir.0.join("a.age"), &whole[..150_000]).unwrap();
    dir.fails(&sim, "decrypt --box-key box.key --out out a.age b.age", "1234\n", "1 backup(s) could not");
    assert!(!dir.exists("out/a") && !dir.exists("out/a.part"));
    assert_eq!(fs::read(dir.0.join("out/b")).unwrap(), b"fine");
}

#[test]
fn three_wrong_pins_wipe() {
    let (sim, dir) = (Sim::start(), Dir::new("wipe"));
    dir.ok(&sim, SETUP, "1234\n1234\n");
    let check = "check --box-key box.key --recipient me.recipient";
    dir.fails(&sim, check, "1\n", "2 attempts left");
    dir.fails(&sim, check, "2\n", "ONE attempt left");
    dir.fails(&sim, check, "3\n", "has wiped itself");
    dir.fails(&sim, check, "1234\n", "NOT the box");
}

#[test]
fn a_different_box_never_gets_the_pin() {
    let (sim, fake, dir) = (Sim::start(), Sim::start(), Dir::new("fake"));
    dir.ok(&sim, SETUP, "1234\n1234\n");
    // The CLI stops before it reads the PIN, so there is none to give.
    dir.fails(&fake, "check --box-key box.key --recipient me.recipient", "", "NOT the box");

    fs::write(dir.0.join("swapped.key"), format!("dv300-box-1 {}", "ab".repeat(32))).unwrap();
    let check = "check --box-key box.key --box-key swapped.key --recipient me.recipient";
    dir.fails(&sim, check, "", "DIFFER");
}

#[test]
fn a_loaded_box_can_not_be_set_up_again() {
    let (sim, dir) = (Sim::start(), Dir::new("in-use"));
    dir.ok(&sim, SETUP, "1234\n1234\n");
    dir.fails(&sim, "setup --box-key b --recipient r", "5\n5\n", "already holds a key");
    dir.fails(&sim, SETUP, "5\n5\n", "already exists");
}

#[test]
fn a_second_box_with_the_same_key() {
    let (one, two, dir) = (Sim::start(), Sim::start(), Dir::new("second"));
    dir.ok(&one, SETUP, "1234\n1234\n");
    dir.ok(&one, "export --box-key box.key --out key.age", "1234\npass\npass\n");
    let exported = fs::read(dir.0.join("key.age")).unwrap();
    assert!(exported.starts_with(b"age-encryption.org/v1\n-> scrypt "));
    dir.ok(&two, "setup --box-key two.key --recipient two.recipient --identity key.age", "pass\n999\n999\n");
    dir.ok(&two, "check --box-key two.key --recipient me.recipient", "999\n");
}

#[test]
fn renewing_replaces_the_box_key() {
    let (sim, dir) = (Sim::start(), Dir::new("renew"));
    dir.ok(&sim, SETUP, "1234\n1234\n");
    dir.ok(&sim, "renew --box-key box.key --new-box-key new.key", "1234\n");
    dir.fails(&sim, "check --box-key box.key --recipient me.recipient", "1234\n", "NOT the box");
    dir.ok(&sim, "check --box-key new.key --recipient me.recipient", "1234\n");
}
