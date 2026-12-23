//! How the daemon proves to the hook program that it is AgentWarden, before that program shows its
//! key or says anything about what a tool does: once AgentWarden has ended, any program can listen
//! on its port, also one of another user of this computer. In one place so that both sides
//! calculate the same: the hook program has this file compiled in as well.
//!
//! The hook program sends a number that nobody has used before. The daemon answers with a keyed
//! hash (HMAC-SHA256) of a fixed label, that number and the port it listens on. The key is the one
//! in `<data>/secrets/guard.token`, which only the person's own programs can read. The number makes
//! every earlier answer useless, and the port every answer of an AgentWarden that listens on
//! another one.
use sha2::{Digest, Sha256};

/// Where the hook program asks, with `GET`.
pub const PATH: &str = "/guard/hello";
/// The header with its number.
pub const HEADER: &str = "x-warden-hello";
/// The hex digits of that number, and of the answer.
pub const DIGITS: usize = 64;

/// A number nobody has used before, from the operating system. None: it has none to give.
pub fn fresh_number() -> Option<String> {
    let mut b = [0; DIGITS / 2];
    getrandom::fill(&mut b).ok()?;
    Some(hex(&b))
}

pub fn is_number(text: &str) -> bool {
    text.len() == DIGITS && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// What a daemon with this key that listens on `port` answers to the number.
pub fn answer(key: &str, number: &str, port: u16) -> String {
    hex(&hmac(key.as_bytes(), format!("AgentWarden is here\n{number}\n{port}").as_bytes()))
}

/// Whether `said` is that answer and nothing else. Every byte is compared, so that the time it
/// takes says nothing about how much of it was right.
pub fn is_right(said: &[u8], key: &str, number: &str, port: u16) -> bool {
    let right = answer(key, number, port);
    said.len() == right.len() && std::hint::black_box(said.iter().zip(right.bytes()).fold(0, |all, (a, b)| all | (a ^ b))) == 0
}

/// HMAC-SHA256 as RFC 2104 describes it, written out: one use is no reason for another library.
fn hmac(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0; 64];
    if key.len() > block.len() {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let hash = |pad: u8, text: &[u8]| -> [u8; 32] { Sha256::new().chain_update(block.map(|b| b ^ pad)).chain_update(text).finalize().into() };
    hash(0x5c, &hash(0x36, message))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The published test values for HMAC-SHA256 (RFC 4231, all but the shortened one).
    #[test]
    fn the_keyed_hash_is_the_published_one() {
        let counted: Vec<u8> = (1..=25).collect();
        for (key, message, right) in [
            (&[0x0b; 20][..], &b"Hi There"[..], "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
            (b"Jefe", b"what do ya want for nothing?", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
            (&[0xaa; 20], &[0xdd; 50], "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
            (&counted, &[0xcd; 50], "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
            (&[0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First", "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
            (&[0xaa; 131], b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.", "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"),
        ] {
            assert_eq!(hex(&hmac(key, message)), right);
        }
    }

    #[test]
    fn an_answer_is_right_for_one_key_one_number_and_one_port() {
        let (key, number) = ("9".repeat(64), "0123456789abcdef".repeat(4));
        let right = answer(&key, &number, 7878);
        // Calculated with another program: what is sent must stay the same from version to
        // version, or a hook program and a daemon do not know each other during an update.
        assert_eq!(right, "9883015fece138ce5da669a698213946a9bd96a297f087ba8f6c3b65d8344a4e");
        assert!(is_right(right.as_bytes(), &key, &number, 7878));
        assert!(!is_right(right.as_bytes(), &"8".repeat(64), &number, 7878) && !is_right(right.as_bytes(), &key, &"0".repeat(64), 7878) && !is_right(right.as_bytes(), &key, &number, 7879));
        for i in 0..right.len() {
            let mut one_off = right.clone().into_bytes();
            one_off[i] ^= 1;
            assert!(!is_right(&one_off, &key, &number, 7878), "digit {i}");
        }
        for other in [String::new(), right[..63].into(), format!("{right}0"), format!("{right}\n"), right.to_uppercase()] {
            assert!(!is_right(other.as_bytes(), &key, &number, 7878), "{other:?}");
        }
    }

    #[test]
    fn numbers_are_new_each_time_and_have_one_form() {
        let numbers: std::collections::HashSet<String> = (0..100).map(|_| fresh_number().unwrap()).collect();
        assert!(numbers.len() == 100 && numbers.iter().all(|n| is_number(n)));
        for bad in [String::new(), "0".repeat(63), "0".repeat(65), "g".repeat(64), "ü".repeat(32), format!("{} ", "0".repeat(63))] {
            assert!(!is_number(&bad), "{bad:?}");
        }
    }
}
