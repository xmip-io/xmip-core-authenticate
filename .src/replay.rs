//! What has been presented once and may not be presented again.
//!
//! A signed assertion and a Kerberos authenticator each prove something
//! once, and a copy of either proves it again to a verifier that does not
//! remember: SAML Core 2.5.1.5 has a relying party keep the assertion's ID
//! until it expires, RFC 4120 section 3.2.3 has a server keep each
//! authenticator it accepts until its clock skew has passed. The memory is
//! here, once, and both call it.
//!
//! A key is kept until the second it stops mattering and then forgotten.
//! The cache holds at most its capacity, and a cache full of keys that
//! still matter refuses the next key rather than forget one: a forgotten
//! key could be replayed.

use std::collections::HashMap;
use std::sync::Mutex;

use xcore::lock::Locked;

use crate::AuthenticateError;

/// How many keys a cache holds unless told otherwise.
pub const CAPACITY: usize = 65_536;

/// The keys presented, each with the second after which it is forgotten.
#[derive(Debug)]
pub struct Replay {
    seen: Mutex<HashMap<String, i64>>,
    capacity: usize,
}

impl Default for Replay {
    fn default() -> Self {
        Self::holding(CAPACITY)
    }
}

impl Replay {
    /// A cache of at most `capacity` keys.
    #[must_use]
    pub fn holding(capacity: usize) -> Self {
        Self {
            seen: Mutex::new(HashMap::new()),
            capacity,
        }
    }

    /// Spend `key`, remembered until `until`, at `now`.
    ///
    /// # Errors
    ///
    /// Where `key` was spent before and is still remembered — a replay —
    /// and where the cache is full of keys that still matter.
    pub fn spend(&self, key: &str, until: i64, now: i64) -> Result<(), AuthenticateError> {
        let mut seen = self.seen.locked();
        if seen.get(key).is_some_and(|kept| *kept >= now) {
            return Err(AuthenticateError::new(
                "it was presented before and is refused as a replay",
            ));
        }
        if seen.len() >= self.capacity {
            seen.retain(|_, kept| *kept >= now);
        }
        let held = seen.len();
        if held < self.capacity {
            seen.insert(key.to_string(), until);
        }
        drop(seen);
        if held >= self.capacity {
            return Err(AuthenticateError::new(format!(
                "the replay cache holds {held} keys that have not expired, and forgetting one \
                 would let it be replayed"
            )));
        }
        Ok(())
    }
}

/// One admission per authenticated request within its signed time window.
/// All clones serving a Location share the spent signatures.
#[derive(Clone)]
pub struct Signed {
    clock: std::sync::Arc<crate::clock::Clock>,
    spent: std::sync::Arc<Replay>,
}

impl std::fmt::Debug for Signed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Signed").finish_non_exhaustive()
    }
}

impl Default for Signed {
    fn default() -> Self {
        Self::new(crate::clock::Clock::system(15 * 60))
    }
}

impl Signed {
    /// Use the verifier's configured clock and permitted skew.
    #[must_use]
    pub fn new(clock: crate::clock::Clock) -> Self {
        Self {
            clock: std::sync::Arc::new(clock),
            spent: std::sync::Arc::default(),
        }
    }

    /// Check a proven signature in canonical form, spending it only
    /// after the timestamp is accepted. A full cache fails closed.
    #[must_use]
    pub fn admit(&self, signature: &[u8], signed: i64) -> bool {
        let now = self.clock.now();
        let skew = self.clock.leeway().max(0);
        let until = signed.saturating_add(skew);
        now >= signed.saturating_sub(skew)
            && now <= until
            && self
                .spent
                .spend(&codec::hex::encode(signature), until, now)
                .is_ok()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn signatures_expire_and_only_one_clone_can_spend_them() {
        let gate = Signed::new(crate::clock::Clock::system(10).reading(|| 100));
        assert!(!gate.admit(b"one", 89));
        assert!(!gate.admit(b"one", 111));
        let other = gate.clone();
        assert!(gate.admit(b"one", 90));
        assert!(!other.admit(b"one", 90));
        assert!(gate.admit(b"two", 110));
    }

    use super::*;

    #[test]
    fn a_key_spends_once_until_it_is_forgotten() {
        let cache = Replay::default();

        cache
            .spend("_a1", 100, 10)
            .expect("a key should spend the first time");
        let replay = cache
            .spend("_a1", 100, 50)
            .expect_err("a key remembered should be refused as a replay");
        assert!(replay.message.contains("replay"), "{replay}");
        cache
            .spend("_a1", 200, 101)
            .expect("a key should be forgotten after 100");
    }

    #[test]
    fn a_full_cache_forgets_what_expired_and_refuses_rather_than_forget_the_rest() {
        let cache = Replay::holding(2);
        cache
            .spend("old", 10, 0)
            .expect("a key should spend in a cache with room");
        cache
            .spend("live", 100, 0)
            .expect("a key should spend in a cache with room");

        cache
            .spend("new", 100, 50)
            .expect("a full cache should forget the key that expired");
        let full = cache
            .spend("more", 100, 50)
            .expect_err("a cache full of live keys should refuse another");
        assert!(full.message.contains("have not expired"), "{full}");
    }
}
