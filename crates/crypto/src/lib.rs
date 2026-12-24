//! Authenticated encryption (XChaCha20-Poly1305) under 32-byte hex keys. The server seals its
//! session cookies with it; a [`Keyring`] also suits secrets kept in the database, so the file and
//! its backups only hold ciphertext.
//!
//! - A sealed value is hex(nonce ‖ ciphertext ‖ tag), with a 24-byte random nonce.
//! - The AAD binds a ciphertext to its place (a purpose, a row id): copied anywhere else, it fails
//!   to open.
//! - A key's id is derived from the key itself. Stored next to a value, it lets a [`Keyring`] open
//!   values sealed under a previous key after a rotation.
//!
//! Runtime-agnostic and wasm-safe: no RNG or I/O here. Callers pass the nonce.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use sha2::{Digest, Sha256};

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("key must be {KEY_LEN} bytes as {} hex characters", KEY_LEN * 2)]
    BadKey,
    #[error("no key with id {0:?} is configured")]
    UnknownKey(String),
    #[error("ciphertext is malformed")]
    Malformed,
    /// Wrong key, wrong AAD (another row), or tampered ciphertext.
    #[error("ciphertext does not authenticate")]
    Unauthentic,
}

/// One 32-byte key. Debug output never shows the key.
#[derive(Clone)]
pub struct Key {
    id: String,
    cipher: XChaCha20Poly1305,
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Key")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl Key {
    pub fn from_bytes(bytes: &[u8; KEY_LEN]) -> Key {
        let digest = Sha256::new()
            .chain_update(b"myapp-crypto key id v1\0")
            .chain_update(bytes)
            .finalize();
        Key {
            id: format!("k1-{}", hex(&digest[..6])),
            cipher: XChaCha20Poly1305::new(bytes.into()),
        }
    }

    /// The format `myapp secrets init` writes: 64 hex characters.
    pub fn from_hex(s: &str) -> Result<Key, CryptoError> {
        let bytes = unhex(s.trim()).ok_or(CryptoError::BadKey)?;
        let bytes: [u8; KEY_LEN] = bytes.try_into().map_err(|_| CryptoError::BadKey)?;
        Ok(Key::from_bytes(&bytes))
    }

    /// Public, stable name for this key (store it next to what the key sealed). Reveals nothing about the key.
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn seal(&self, plaintext: &[u8], aad: &[u8], nonce: [u8; NONCE_LEN]) -> String {
        let ct = self
            .cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .expect("XChaCha20-Poly1305 encryption cannot fail for in-memory input");
        let mut out = String::with_capacity((NONCE_LEN + ct.len()) * 2);
        out.push_str(&hex(&nonce));
        out.push_str(&hex(&ct));
        out
    }

    pub fn open(&self, sealed: &str, aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let bytes = unhex(sealed).ok_or(CryptoError::Malformed)?;
        if bytes.len() < NONCE_LEN + 16 {
            return Err(CryptoError::Malformed);
        }
        let (nonce, ct) = bytes.split_at(NONCE_LEN);
        self.cipher
            .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad })
            .map_err(|_| CryptoError::Unauthentic)
    }
}

/// The current key (seals everything new) plus previous keys (open only), for rotation.
#[derive(Clone, Debug)]
pub struct Keyring {
    current: Key,
    previous: Vec<Key>,
}

/// A sealed value and the id of the key that sealed it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    pub ct: String,
    pub key_id: String,
}

impl Keyring {
    pub fn new(current: Key, previous: Vec<Key>) -> Keyring {
        Keyring { current, previous }
    }

    pub fn current_id(&self) -> &str {
        self.current.id()
    }

    pub fn seal(&self, plaintext: &[u8], aad: &[u8], nonce: [u8; NONCE_LEN]) -> Sealed {
        Sealed {
            ct: self.current.seal(plaintext, aad, nonce),
            key_id: self.current.id.clone(),
        }
    }

    pub fn open(&self, sealed: &Sealed, aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
        std::iter::once(&self.current)
            .chain(&self.previous)
            .find(|k| k.id == sealed.key_id)
            .ok_or_else(|| CryptoError::UnknownKey(sealed.key_id.clone()))?
            .open(&sealed.ct, aad)
    }

    /// Whether a value sealed under `key_id` should be re-sealed under the current key.
    pub fn is_stale(&self, key_id: &str) -> bool {
        key_id != self.current.id
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 0xf) as usize] as char);
    }
    s
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.as_bytes()
        .chunks(2)
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16)?;
            let lo = (pair[1] as char).to_digit(16)?;
            Some((hi * 16 + lo) as u8)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const K1: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const K2: &str = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";

    fn nonce(n: u8) -> [u8; NONCE_LEN] {
        [n; NONCE_LEN]
    }

    #[test]
    fn round_trip() {
        let key = Key::from_hex(K1).unwrap();
        let aad = b"row-1";
        let ct = key.seal(b"hunter2", aad, nonce(7));
        assert_eq!(ct.len(), (NONCE_LEN + 7 + 16) * 2);
        assert_eq!(key.open(&ct, aad).unwrap(), b"hunter2");
    }

    #[test]
    fn nonce_makes_ciphertexts_differ() {
        let key = Key::from_hex(K1).unwrap();
        assert_ne!(
            key.seal(b"x", b"a", nonce(1)),
            key.seal(b"x", b"a", nonce(2))
        );
    }

    #[test]
    fn wrong_aad_fails() {
        let key = Key::from_hex(K1).unwrap();
        let ct = key.seal(b"hunter2", b"row-1", nonce(1));
        assert_eq!(key.open(&ct, b"row-2"), Err(CryptoError::Unauthentic));
    }

    #[test]
    fn wrong_key_fails() {
        let ct = Key::from_hex(K1).unwrap().seal(b"pw", b"a", nonce(1));
        assert_eq!(
            Key::from_hex(K2).unwrap().open(&ct, b"a"),
            Err(CryptoError::Unauthentic)
        );
    }

    #[test]
    fn tampering_fails() {
        let key = Key::from_hex(K1).unwrap();
        let mut ct = key.seal(b"pw", b"a", nonce(1)).into_bytes();
        let last = ct.len() - 1;
        ct[last] = if ct[last] == b'0' { b'1' } else { b'0' };
        let ct = String::from_utf8(ct).unwrap();
        assert_eq!(key.open(&ct, b"a"), Err(CryptoError::Unauthentic));
        assert_eq!(key.open("abc", b"a"), Err(CryptoError::Malformed));
        assert_eq!(key.open("zz", b"a"), Err(CryptoError::Malformed));
    }

    #[test]
    fn bad_keys_are_rejected() {
        assert_eq!(Key::from_hex("abcd").unwrap_err(), CryptoError::BadKey);
        assert_eq!(
            Key::from_hex(&"g".repeat(64)).unwrap_err(),
            CryptoError::BadKey
        );
    }

    #[test]
    fn key_ids_are_stable_and_distinct() {
        let a = Key::from_hex(K1).unwrap();
        assert_eq!(a.id(), Key::from_hex(K1).unwrap().id());
        assert_ne!(a.id(), Key::from_hex(K2).unwrap().id());
        assert!(a.id().starts_with("k1-") && a.id().len() == 15);
        assert!(!format!("{a:?}").contains("cipher"));
    }

    #[test]
    fn keyring_opens_previous_keys_and_seals_with_current() {
        let old = Keyring::new(Key::from_hex(K1).unwrap(), vec![]);
        let sealed = old.seal(b"pw", b"a", nonce(3));

        let rotated = Keyring::new(Key::from_hex(K2).unwrap(), vec![Key::from_hex(K1).unwrap()]);
        assert_eq!(rotated.open(&sealed, b"a").unwrap(), b"pw");
        assert!(rotated.is_stale(&sealed.key_id));
        let resealed = rotated.seal(b"pw", b"a", nonce(4));
        assert_eq!(resealed.key_id, rotated.current_id());
        assert!(!rotated.is_stale(&resealed.key_id));

        let new_only = Keyring::new(Key::from_hex(K2).unwrap(), vec![]);
        assert_eq!(
            new_only.open(&sealed, b"a"),
            Err(CryptoError::UnknownKey(sealed.key_id.clone()))
        );
    }
}
