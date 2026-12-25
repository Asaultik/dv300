//! Phone and box together, without the radio in between.

use dv300_client::{seal, Error, PinKeys};
use dv300_vault::vault::{Attempt, Vault};

const KEY: &[u8] = b"AGE-SECRET-KEY-PQ-1EXAMPLE";

#[test]
fn load_wait_and_recover() {
    let mut vault = Vault::new();
    vault.init(b"randomness from the box's own generator").unwrap();
    vault.load(&seal("four random words here", KEY, [4; 16]).unwrap(), None, b"").unwrap();

    // Time passes.
    for i in 0..1000u32 {
        assert!(vault.rotate(&i.to_le_bytes()));
    }

    // A new phone that knows nothing but the PIN.
    let wrong = PinKeys::derive("four random words her", vault.hello().unwrap()).unwrap();
    assert!(matches!(vault.attempt(wrong.auth(), b""), Attempt::Wrong { attempts_left: 2 }));
    let keys = PinKeys::derive("four random words here ", vault.hello().unwrap()).unwrap();
    let Attempt::Correct(record, _) = vault.attempt(keys.auth(), b"") else { panic!("refused") };
    assert_eq!(&keys.open(&record).unwrap()[..], KEY);
    assert_eq!(wrong.open(&record), Err(Error::Unsealable));
}
