//! The credential store the password-shaped verifiers share.
//!
//! ADR-0050 section 6: `password`, `basic`, `digest` and `scram` verify
//! against one store, and the store is the capability's so that none of them
//! depends on another (ADR-0044). One entry per username and hash, and what
//! the entry holds is a SCRAM verifier as RFC 7677 and PostgreSQL keep it —
//! the salt, the iteration count, the `StoredKey` and the `ServerKey` — and
//! never the password or the salted password. A password is checked by
//! deriving the salted password with PBKDF2-HMAC-SHA256, taking the
//! `ClientKey` from it and comparing `H(ClientKey)` with the `StoredKey` in
//! constant time; a SCRAM exchange is served from the same two keys. Whoever
//! reads the store can therefore verify nobody and impersonate nobody, which
//! is the property RFC 5802 section 9 asks of a server's storage.
//!
//! **One hash a verifier, SHA-256 the password's.** A user is enrolled
//! under SHA-256, which `password` and `basic` check; one SCRAM-SHA-512
//! serves, as a Kafka broker's, is enrolled under SHA-512 beside it
//! ([`CredentialStore::insert_under`]), since a verifier of one hash proves
//! nothing of another (2026-12-03).
//!
//! Digest cannot share the verifier: RFC 7616's `HA1` is a hash of the
//! password itself, per realm and per algorithm, so the store keeps `HA1`
//! beside the verifier for the realms a user was enrolled in — as `htdigest`
//! files do — and computes the SHA-256 one itself.
//!
//! The hashes are the estate's one SHA family, HMAC and PBKDF2
//! (`codec::digest`), picked by [`Sha`]. The keys RFC 5802 section 3
//! derives from a password are derived here once ([`salted_password_under`],
//! [`client_key`], [`server_key`]), and the `scram` technology computes a
//! client's proof and checks one with them, both sides. Until 2026-12-03
//! they were SHA-256 alone. [`salted_password`] is public because a test
//! plays the client.

use codec::digest::{Sha, pbkdf2_hmac_sha256, sha256};
use codec::{hex, random};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use crate::zeroed::{self, Zeroizing};
use verifier::shape;
pub use verifier::{Verifier, client_key, salted_password, salted_password_under, server_key};

mod verifier;

/// The iteration count a store derives with unless configured otherwise.
/// OWASP's 2023 figure for PBKDF2-HMAC-SHA256; a test uses far fewer.
pub const DEFAULT_ITERATIONS: u32 = 600_000;

/// The width of a SHA-256 key and hash: a password's verifier's, and a
/// held secret's hash (`crate::secret`).
pub const KEY_LENGTH: usize = 32;

/// The width of an enrollment's salt, drawn from the operating system's
/// random source: 128 bits, as RFC 8018 section 4.1 asks at least 64.
pub const SALT_LENGTH: usize = 16;

/// The `HA1` algorithm names RFC 7616 spells, as [`CredentialStore::ha1`]
/// takes them.
pub const MD5: &str = "MD5";
pub const SHA_256: &str = "SHA-256";

/// Salted verifiers keyed by username and hash, and `HA1` per realm for
/// Digest.
///
/// Built from configuration through [`CredentialStore::from_entries`] or
/// [`CredentialStore::insert_verifier`]; the first derives, the second takes
/// what was derived elsewhere. A store is read-only once built and can be
/// shared between threads.
pub struct CredentialStore {
    iterations: u32,
    /// Each username's verifiers, one a hash.
    verifiers: HashMap<String, Vec<Verifier>>,
    /// Each username's `HA1`s: the realm, the algorithm, the `HA1`, which
    /// proves a Digest response as well as the password does.
    ha1: HashMap<String, Vec<(String, String, Zeroizing<String>)>>,
    /// How many verifiers are held of each hash, salt length and iteration
    /// count: what [`CredentialStore::decoy`] draws an unknown name's from.
    shapes: BTreeMap<(Sha, usize, u32), u64>,
    /// What an unknown name's decoy is derived under, this store's alone.
    unknown: Zeroizing<[u8; KEY_LENGTH]>,
}

/// The iteration count and how many are enrolled: never a key or an `HA1`.
impl fmt::Debug for CredentialStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialStore")
            .field("iterations", &self.iterations)
            .field("enrolled", &self.verifiers.len())
            .finish_non_exhaustive()
    }
}

impl Default for CredentialStore {
    fn default() -> Self {
        Self::new()
    }
}

impl CredentialStore {
    /// An empty store deriving with [`DEFAULT_ITERATIONS`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_iterations(DEFAULT_ITERATIONS)
    }

    /// An empty store deriving with `iterations`.
    #[must_use]
    pub fn with_iterations(iterations: u32) -> Self {
        Self {
            iterations,
            verifiers: HashMap::new(),
            ha1: HashMap::new(),
            shapes: BTreeMap::new(),
            unknown: Zeroizing::new(random::array()),
        }
    }

    /// A store enrolling every `(username, password)` given, deriving with
    /// `iterations`.
    #[must_use]
    pub fn from_entries<'a>(
        iterations: u32,
        entries: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Self {
        let mut store = Self::with_iterations(iterations);
        for (username, password) in entries {
            store.insert(username, password);
        }
        store
    }

    /// The iteration count new enrollments derive with.
    #[must_use]
    pub const fn iterations(&self) -> u32 {
        self.iterations
    }

    /// Enroll a password under SHA-256 and a fresh salt. A second enrollment
    /// of the same name replaces the first.
    pub fn insert(&mut self, username: &str, password: &str) {
        self.insert_under(Sha::Sha256, username, password);
    }

    /// Enroll a password under `sha` and a fresh salt: SHA-512 for a
    /// SCRAM-SHA-512 exchange, beside the SHA-256 one a password checks.
    pub fn insert_under(&mut self, sha: Sha, username: &str, password: &str) {
        let salt = random::array::<SALT_LENGTH>();
        let verifier = Verifier::derive_under(sha, password, &salt, self.iterations);
        self.insert_verifier(username, verifier);
    }

    /// Enroll a verifier derived elsewhere, under its hash.
    pub fn insert_verifier(&mut self, username: &str, verifier: Verifier) {
        let held = self.verifiers.entry(username.to_string()).or_default();
        if let Some(at) = held.iter().position(|kept| kept.sha() == verifier.sha()) {
            let replaced = held.swap_remove(at);
            if let Some(count) = self.shapes.get_mut(&shape(&replaced)) {
                *count = count.saturating_sub(1);
            }
        }
        let count = self.shapes.entry(shape(&verifier)).or_default();
        *count = count.saturating_add(1);
        held.push(verifier);
    }

    /// The salt and the iteration count a name this store does not hold
    /// under `sha` is answered with: the same for one name each time, and
    /// the count and the salt's length drawn from those the store holds
    /// under `sha`, each as often as it is held, so neither tells an
    /// unknown name from an enrolled one. Where none is held, what an
    /// enrollment here would take.
    #[must_use]
    pub fn decoy(&self, sha: Sha, username: &str) -> (Vec<u8>, u32) {
        let seed = Zeroizing::new(Sha::Sha256.hmac(&*self.unknown, username.as_bytes()));
        let held = || {
            self.shapes
                .iter()
                .filter(move |((under, ..), _)| *under == sha)
        };
        let total = held().fold(0u64, |total, (_, count)| total.saturating_add(*count));
        let number = seed
            .first_chunk()
            .map_or(0, |first| u64::from_be_bytes(*first));
        let (mut length, mut iterations) = (SALT_LENGTH, self.iterations);
        if let Some(mut left) = number.checked_rem(total) {
            for ((_, salt, count), held) in held() {
                if left < *held {
                    (length, iterations) = (*salt, *count);
                    break;
                }
                left = left.saturating_sub(*held);
            }
        }
        let mut salt = vec![0; length];
        pbkdf2_hmac_sha256(&seed, b"salt", 1, &mut salt);
        (salt, iterations)
    }

    /// The SHA-256 verifier enrolled under `username`.
    #[must_use]
    pub fn verifier(&self, username: &str) -> Option<&Verifier> {
        self.verifier_under(Sha::Sha256, username)
    }

    /// The verifier enrolled under `username` and `sha`, for a SCRAM
    /// exchange of that hash.
    #[must_use]
    pub fn verifier_under(&self, sha: Sha, username: &str) -> Option<&Verifier> {
        self.verifiers
            .get(username)?
            .iter()
            .find(|verifier| verifier.sha() == sha)
    }

    /// Whether `username` is enrolled under any hash.
    #[must_use]
    pub fn contains(&self, username: &str) -> bool {
        self.verifiers.contains_key(username)
    }

    /// The usernames enrolled, each once, in order.
    pub fn usernames(&self) -> impl Iterator<Item = &str> {
        let names: BTreeSet<&str> = self.verifiers.keys().map(String::as_str).collect();
        names.into_iter()
    }

    /// Whether `password` is the one enrolled under `username`, by its
    /// SHA-256 verifier.
    ///
    /// An unknown name is hashed as a wrong password is, by the iterations
    /// of its decoy ([`CredentialStore::decoy`]), so the time does not say
    /// which names the store knows.
    #[must_use]
    pub fn verify(&self, username: &str, password: &str) -> bool {
        if let Some(verifier) = self.verifier(username) {
            verifier.matches(password)
        } else {
            // The decoy's answer is dropped and its derivation still made:
            // `black_box` keeps the compiler from leaving it out.
            let (salt, iterations) = self.decoy(Sha::Sha256, username);
            let decoy = Verifier::from_keys(Sha::Sha256, &salt, iterations, &[], &[]);
            std::hint::black_box(decoy.matches(password));
            false
        }
    }

    /// Keep an `HA1` an operator computed elsewhere — an `htdigest` line —
    /// as lower-case hexadecimal, for `realm` and `algorithm` ([`MD5`] or
    /// [`SHA_256`]).
    pub fn insert_ha1(&mut self, username: &str, realm: &str, algorithm: &str, ha1: &str) {
        let held = self.ha1.entry(username.to_string()).or_default();
        held.retain(|(kept, by, _)| (kept.as_str(), by.as_str()) != (realm, algorithm));
        held.push((
            realm.to_string(),
            algorithm.to_string(),
            Zeroizing::new(ha1.to_ascii_lowercase()),
        ));
    }

    /// Compute and keep the SHA-256 `HA1` for `realm`:
    /// `SHA-256(username:realm:password)`. The MD5 one is the `digest`
    /// verifier's to compute, since MD5 is not this capability's dependency.
    pub fn insert_sha256_ha1(&mut self, username: &str, realm: &str, password: &str) {
        let joined = zeroed::joined(&[username, realm, password]);
        let ha1 = Zeroizing::new(hex::encode(&sha256(joined.as_bytes())));
        self.insert_ha1(username, realm, SHA_256, &ha1);
    }

    /// The `HA1` kept for `username` in `realm` under `algorithm`.
    #[must_use]
    pub fn ha1(&self, username: &str, realm: &str, algorithm: &str) -> Option<&str> {
        self.ha1
            .get(username)?
            .iter()
            .find(|(kept, by, _)| kept == realm && by == algorithm)
            .map(|(_, _, ha1)| ha1.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use codec::digest::hmac_sha256;

    const ITERATIONS: u32 = 4096;

    #[test]
    fn the_derivation_is_pbkdf2_hmac_sha256_by_the_published_vector() {
        // The widely reproduced vector for ("password", "salt", 4096).
        let derived = salted_password(b"password", b"salt", 4096);
        assert_eq!(
            hex::encode(&derived),
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
        );
        assert_eq!(
            hex::encode(&salted_password(b"password", b"salt", 1)),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        assert_eq!(
            *salted_password_under(Sha::Sha256, b"password", b"salt", 4096),
            derived
        );
    }

    #[test]
    fn the_right_password_verifies_and_a_wrong_one_does_not() {
        let store = CredentialStore::from_entries(ITERATIONS, [("alice", "pencil")]);
        assert!(store.verify("alice", "pencil"));
        assert!(!store.verify("alice", "pencil "));
        assert!(!store.verify("alice", ""));
    }

    #[test]
    fn an_unknown_name_is_refused_without_saying_it_is_unknown() {
        let store = CredentialStore::from_entries(ITERATIONS, [("alice", "pencil")]);
        assert!(!store.verify("bob", "pencil"));
        assert!(!store.contains("bob"));
        assert_eq!(store.usernames().collect::<Vec<_>>(), ["alice"]);
    }

    #[test]
    fn an_unknown_names_decoy_is_drawn_from_what_the_store_holds_and_stays_its_own() {
        let mut store = CredentialStore::with_iterations(7);
        assert_eq!(store.decoy(Sha::Sha256, "mallory").1, 7, "none held");
        // Imported, as Kafka and PostgreSQL keep them, over an earlier one.
        store.insert("alice", "pencil");
        for (name, salt, iterations) in [("alice", 16, 3), ("bob", 24, 5)] {
            let verifier = Verifier::derive("pencil", &vec![1; salt], iterations);
            store.insert_verifier(name, verifier);
        }
        store.insert_under(Sha::Sha512, "carol", "pencil");
        let mut drawn = BTreeSet::new();
        for unknown in 0..64 {
            let name = format!("mallory{unknown}");
            let decoy = store.decoy(Sha::Sha256, &name);
            assert_eq!(
                decoy,
                store.decoy(Sha::Sha256, &name),
                "one name, one decoy"
            );
            drawn.insert((decoy.0.len(), decoy.1));
            assert_eq!(store.decoy(Sha::Sha512, &name).1, 7, "that hash's own");
        }
        assert_eq!(drawn, BTreeSet::from([(16, 3), (24, 5)]));
        assert_ne!(
            store.decoy(Sha::Sha512, "mallory").0,
            store.decoy(Sha::Sha512, "eve").0
        );
        assert!(!store.verify("mallory", "pencil"));
    }

    #[test]
    fn the_password_and_the_salted_password_are_not_kept() {
        let mut store = CredentialStore::with_iterations(ITERATIONS);
        store.insert("alice", "pencil");
        let verifier = store
            .verifier("alice")
            .expect("the user inserted should be enrolled");
        let printed = format!("{verifier:?} {store:?}");
        assert!(!printed.contains("pencil"));
        for key in [verifier.stored_key(), verifier.server_key()] {
            assert!(!printed.contains(&format!("{key:?}")), "{printed}");
        }
        let salted = salted_password(b"pencil", verifier.salt(), ITERATIONS);
        assert_ne!(verifier.stored_key(), &salted);
        assert_ne!(verifier.server_key(), &salted);
        // What is kept is what RFC 5802 says: H(ClientKey) and ServerKey.
        assert_eq!(
            verifier.stored_key(),
            &sha256(&hmac_sha256(&salted, b"Client Key"))
        );
        assert_eq!(verifier.server_key(), &hmac_sha256(&salted, b"Server Key"));
    }

    #[test]
    fn two_enrollments_of_one_password_take_two_salts() {
        let mut store = CredentialStore::with_iterations(ITERATIONS);
        store.insert("alice", "pencil");
        store.insert("carol", "pencil");
        let alice = store
            .verifier("alice")
            .expect("the user inserted should be enrolled");
        let carol = store
            .verifier("carol")
            .expect("the user inserted should be enrolled");
        assert_ne!(alice.salt(), carol.salt());
        assert_ne!(alice.stored_key(), carol.stored_key());
    }

    #[test]
    fn a_verifier_from_configuration_verifies_as_a_derived_one_does() {
        let derived = Verifier::derive("pencil", b"0123456789abcdef", ITERATIONS);
        let configured = Verifier::from_keys(
            Sha::Sha256,
            b"0123456789abcdef",
            ITERATIONS,
            derived.stored_key(),
            derived.server_key(),
        );
        let mut store = CredentialStore::with_iterations(ITERATIONS);
        store.insert_verifier("alice", configured);
        assert!(store.verify("alice", "pencil"));
        assert!(!store.verify("alice", "pen"));
    }

    #[test]
    fn a_sha_512_verifier_stands_beside_the_sha_256_one_a_password_checks() {
        let mut store = CredentialStore::with_iterations(ITERATIONS);
        store.insert_under(Sha::Sha512, "alice", "pencil");
        assert!(!store.verify("alice", "pencil"), "no SHA-256 verifier yet");
        assert!(store.contains("alice"));
        store.insert("alice", "pencil");
        assert!(store.verify("alice", "pencil"));
        let longer = store
            .verifier_under(Sha::Sha512, "alice")
            .expect("the user inserted should be enrolled");
        assert_eq!((longer.sha(), longer.stored_key().len()), (Sha::Sha512, 64));
        assert!(longer.matches("pencil") && !longer.matches("pen"));
        assert_eq!(store.usernames().collect::<Vec<_>>(), ["alice"]);
    }

    #[test]
    fn a_client_key_proves_the_stored_key_it_hashes_to() {
        let verifier = Verifier::derive("pencil", b"salt", ITERATIONS);
        let salted = salted_password(b"pencil", b"salt", ITERATIONS);
        assert!(verifier.proves(&hmac_sha256(&salted, b"Client Key")));
        assert!(!verifier.proves(&hmac_sha256(&salted, b"Server Key")));
        assert_eq!(
            *client_key(Sha::Sha256, &salted),
            hmac_sha256(&salted, b"Client Key")
        );
        assert_eq!(
            *server_key(Sha::Sha256, &salted),
            hmac_sha256(&salted, b"Server Key")
        );
    }

    #[test]
    fn ha1_is_kept_per_realm_and_per_algorithm() {
        let mut store = CredentialStore::with_iterations(ITERATIONS);
        store.insert_sha256_ha1("alice", "xmip", "pencil");
        store.insert_ha1("alice", "xmip", MD5, "0A1B2C");
        assert_eq!(
            store.ha1("alice", "xmip", SHA_256),
            Some(hex::encode(&sha256(b"alice:xmip:pencil")).as_str())
        );
        assert_eq!(store.ha1("alice", "xmip", MD5), Some("0a1b2c"));
        assert_eq!(store.ha1("alice", "other", SHA_256), None);
        assert_eq!(store.ha1("bob", "xmip", SHA_256), None);
    }
}
