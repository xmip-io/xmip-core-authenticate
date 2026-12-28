//! The SCRAM verifier a [`super::CredentialStore`] keeps, and the keys RFC
//! 5802 section 3 derives from a password: here once, for the store, which
//! checks a password with them, and for the `scram` technology's two sides.

use std::fmt;

use codec::constant_time;
use codec::digest::{Sha, pbkdf2_hmac_sha256};

use super::KEY_LENGTH;
use crate::zeroed::Zeroizing;

/// RFC 5802's `SaltedPassword`: PBKDF2-HMAC-SHA256 of `password`, one
/// 32-byte block (`codec::digest`). Zero iterations are taken as one.
#[must_use]
pub fn salted_password(password: &[u8], salt: &[u8], iterations: u32) -> [u8; KEY_LENGTH] {
    let mut salted = [0; KEY_LENGTH];
    pbkdf2_hmac_sha256(password, salt, iterations, &mut salted);
    salted
}

/// `SaltedPassword := Hi(password, salt, i)` under `sha`: PBKDF2 under its
/// HMAC, one block of its length. Zero iterations are taken as one. It
/// proves the password as well as the password does, so it is zeroed as it
/// is dropped.
#[must_use]
pub fn salted_password_under(
    sha: Sha,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
) -> Zeroizing<Vec<u8>> {
    let mut salted = Zeroizing::new(vec![0; sha.length()]);
    sha.pbkdf2(password, salt, iterations, &mut salted);
    salted
}

/// `ClientKey := HMAC(SaltedPassword, "Client Key")`, zeroed as it is
/// dropped: whoever holds it can sign a client's proof.
#[must_use]
pub fn client_key(sha: Sha, salted: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(sha.hmac(salted, b"Client Key"))
}

/// `ServerKey := HMAC(SaltedPassword, "Server Key")`, zeroed as it is
/// dropped: whoever holds it can sign as the server.
#[must_use]
pub fn server_key(sha: Sha, salted: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(sha.hmac(salted, b"Server Key"))
}

/// What the store holds for one username under one hash: RFC 5802 section
/// 3's four values.
///
/// `StoredKey = H(HMAC(SaltedPassword, "Client Key"))` and
/// `ServerKey = HMAC(SaltedPassword, "Server Key")`, where
/// `SaltedPassword = PBKDF2(password, salt, iterations)`.
#[derive(Clone, Eq, PartialEq)]
pub struct Verifier {
    sha: Sha,
    salt: Vec<u8>,
    iterations: u32,
    stored_key: Zeroizing<Vec<u8>>,
    server_key: Zeroizing<Vec<u8>>,
}

/// The hash and the iteration count: never the keys.
impl fmt::Debug for Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verifier")
            .field("sha", &self.sha)
            .field("iterations", &self.iterations)
            .finish_non_exhaustive()
    }
}

impl Verifier {
    /// Derive a SHA-256 verifier from a password. The password is not kept.
    #[must_use]
    pub fn derive(password: &str, salt: &[u8], iterations: u32) -> Self {
        Self::derive_under(Sha::Sha256, password, salt, iterations)
    }

    /// Derive a verifier under `sha` from a password. The password is not
    /// kept.
    #[must_use]
    pub fn derive_under(sha: Sha, password: &str, salt: &[u8], iterations: u32) -> Self {
        let salted = salted_password_under(sha, password.as_bytes(), salt, iterations);
        Self {
            sha,
            salt: salt.to_vec(),
            iterations,
            stored_key: Zeroizing::new(sha.digest(&client_key(sha, &salted))),
            server_key: server_key(sha, &salted),
        }
    }

    /// From the four values as configuration holds them, under `sha`.
    #[must_use]
    pub fn from_keys(
        sha: Sha,
        salt: &[u8],
        iterations: u32,
        stored_key: &[u8],
        server_key: &[u8],
    ) -> Self {
        Self {
            sha,
            salt: salt.to_vec(),
            iterations,
            stored_key: Zeroizing::new(stored_key.to_vec()),
            server_key: Zeroizing::new(server_key.to_vec()),
        }
    }

    /// The hash it was derived under.
    #[must_use]
    pub const fn sha(&self) -> Sha {
        self.sha
    }

    #[must_use]
    pub fn salt(&self) -> &[u8] {
        &self.salt
    }

    #[must_use]
    pub const fn iterations(&self) -> u32 {
        self.iterations
    }

    #[must_use]
    pub fn stored_key(&self) -> &[u8] {
        &self.stored_key
    }

    #[must_use]
    pub fn server_key(&self) -> &[u8] {
        &self.server_key
    }

    /// Whether `password` is the one this was derived from, in constant time
    /// once the derivation is done.
    #[must_use]
    pub fn matches(&self, password: &str) -> bool {
        let salted =
            salted_password_under(self.sha, password.as_bytes(), &self.salt, self.iterations);
        self.proves(&client_key(self.sha, &salted))
    }

    /// Whether `client_key` — recovered from a SCRAM `ClientProof` — is the
    /// one behind the `StoredKey`.
    #[must_use]
    pub fn proves(&self, client_key: &[u8]) -> bool {
        constant_time::equal(&self.sha.digest(client_key), &self.stored_key)
    }
}

/// What of `verifier` a client is told before it proves anything: the
/// hash it asked for, the salt's length and the iteration count.
pub(super) const fn shape(verifier: &Verifier) -> (Sha, usize, u32) {
    (verifier.sha, verifier.salt.len(), verifier.iterations)
}
