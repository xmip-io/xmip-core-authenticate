//! A network sender's address, verified: whom a plain TCP, MLLP or UDP
//! Receive Location hears from where no TLS and no secret says so.
//!
//! The `ip` identifier presents the address the socket's far end is at, or
//! the client a trusted proxy in front of the node names. This is the
//! authenticator of the mechanism that names an address
//! (`Mechanism::names_a_network_address`), which the program hands it: a
//! Receive Location takes it only where its `accept.mechanism` names that
//! mechanism (ADR-0019 clause 1, the closed set) and its `accept.transport`
//! takes `claimed`.
//!
//! What it verifies is what the claim is: one address, passed by the
//! connection it arrived on. An address read out of a Message, or inferred,
//! is refused, for its sender wrote it, and so is what is no address.
//! Nothing cryptographic stands behind an address, so the verdict is
//! *claimed*, which names no Party; which networks may send is
//! authorization's, whose `transport` policy holds it to the Location's.

use std::net::IpAddr;

use context::Verified;
use identify::Presented;
use xcore::{Established, Mechanism};

use crate::{AuthenticateError, Authenticator};

/// The authenticator of a mechanism whose claim is a network address.
#[derive(Clone, Debug)]
pub struct Address(Mechanism);

impl Address {
    /// Verifies the claims `mechanism` presents, which its module declares.
    #[must_use]
    pub const fn claimed_by(mechanism: Mechanism) -> Self {
        Self(mechanism)
    }
}

impl Authenticator for Address {
    fn mechanism(&self) -> Mechanism {
        self.0.clone()
    }

    fn verify(&self, presented: &Presented) -> Result<Verified, AuthenticateError> {
        if presented.established != Established::Passed {
            return Err(AuthenticateError::new(format!(
                "a sender's address is passed by the connection it arrived on, and this one was {}",
                presented.established
            )));
        }
        if !presented.mechanism.names_a_network_address()
            || presented.value.parse::<IpAddr>().is_err()
        {
            return Err(AuthenticateError::new(format!(
                "'{}' is not a network address",
                presented.value
            )));
        }
        Ok(Verified::Claimed)
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use xcore::{Assurance, IdentityClass, Layer};

    use super::*;

    fn far_end() -> Mechanism {
        Mechanism::declare(
            "address-test",
            "far-end",
            IdentityClass::SharedSecret,
            Layer::Transport,
            Assurance::Identifies,
        )
        .naming_a_network_address()
    }

    #[test]
    fn the_address_a_connection_passed_is_claimed_and_never_proven() {
        let address = Address::claimed_by(far_end());
        for value in ["192.0.2.10", "2001:db8::1"] {
            let passed = Presented::passed(far_end(), value);
            assert_eq!(address.verify(&passed).ok(), Some(Verified::Claimed));
        }
        assert_eq!(address.mechanism().name(), "far-end");
    }

    #[test]
    fn an_address_nobody_connected_from_and_what_is_no_address_are_refused() {
        let address = Address::claimed_by(far_end());
        let inferred = Presented::inferred(far_end(), "192.0.2.10");
        let refused = address.verify(&inferred).expect_err("inferred");
        assert!(refused.message.contains("inferred"), "{refused}");
        for value in ["", "partner", "192.0.2.10:4711", "192.0.2.0/24"] {
            let passed = Presented::passed(far_end(), value);
            assert_matches!(address.verify(&passed), Err(_), "{value}");
        }
    }
}
