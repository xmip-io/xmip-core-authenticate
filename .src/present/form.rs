//! Where a protocol carries an identity, and what the transport knows of
//! the channel it presents one on: what a [`super::Presenter`] is asked in.

use std::fmt;
use std::sync::Arc;

/// Where a protocol carries the identity it presents: the framing a
/// transport keeps. More may come, as protocols do.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Frame {
    /// An HTTP credential, `<scheme> <credentials>` (RFC 9110 section 11.4).
    Authorization,
    /// A SASL mechanism's messages (RFC 4422).
    Sasl,
    /// A user and its password in the protocol's own fields.
    Login,
    /// A key as it is held, in a field the protocol names.
    Key,
    /// A client certificate for the TLS handshake.
    Certificate,
    /// SSH public key user authentication (RFC 4252 section 7).
    Ssh,
    /// A security token the protocol wraps.
    Token,
    /// A protocol whose server names the mechanism, a plugin the client
    /// answers in: MySQL's and MariaDB's authentication plugins, an
    /// `AuthSwitchRequest` among them. The form's name is the plugin's.
    Plugin,
}

impl fmt::Display for Frame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Authorization => "an HTTP Authorization credential",
            Self::Sasl => "SASL",
            Self::Login => "a login",
            Self::Key => "a key",
            Self::Certificate => "a TLS client certificate",
            Self::Ssh => "SSH public key user authentication",
            Self::Token => "a security token",
            Self::Plugin => "an authentication plugin",
        })
    }
}

/// One way a presenter presents: its frame, and the name the frame knows
/// the mechanism by where it names one — a SASL mechanism, `SCRAM-SHA-256`;
/// an HTTP scheme, `Bearer`; a plugin, `caching_sha2_password` — empty
/// where it names none.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Form {
    /// Where the protocol carries it.
    pub frame: Frame,
    /// What the frame names it, or empty.
    pub name: &'static str,
}

impl Form {
    /// In `frame`, under the name `name`, empty where it names none.
    #[must_use]
    pub const fn new(frame: Frame, name: &'static str) -> Self {
        Self { frame, name }
    }
}

impl fmt::Display for Form {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.name.is_empty() {
            write!(f, "{}", self.frame)
        } else {
            write!(f, "{} '{}'", self.frame, self.name)
        }
    }
}

/// What the transport knows of the channel an identity is presented on,
/// built by the transport as it connects: whether TLS protects it. A
/// mechanism whose standard forbids it on a clear channel refuses there —
/// SASL PLAIN (RFC 4616 section 5) — rather than say its secret in the
/// clear, except to this machine. How many iterations its far side may ask a
/// password to be hashed with, which the Location bounds. And what a
/// presentation is bound to, so one taken from this channel proves nothing on
/// another: the service the far side is, and the certificate it proved itself
/// by.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Channel {
    protected: bool,
    this_machine: bool,
    most_iterations: u32,
    service: Option<Arc<str>>,
    end_point: Option<Arc<[u8]>>,
}

impl Channel {
    /// The most iterations a far side may ask a password to be hashed with
    /// unless the Location says otherwise: over the 600,000 this estate's
    /// own store derives with, and about a second of a thread's time.
    pub const MOST_ITERATIONS: u32 = 1_000_000;

    /// A channel TLS protects.
    #[must_use]
    pub const fn protected() -> Self {
        Self::protected_if(true)
    }

    /// A channel nothing protects.
    #[must_use]
    pub const fn clear() -> Self {
        Self::protected_if(false)
    }

    /// A channel TLS protects where `protected` says it does, as a
    /// transport knows from its address or its guard, and a clear one
    /// otherwise.
    #[must_use]
    pub const fn protected_if(protected: bool) -> Self {
        Self {
            protected,
            this_machine: false,
            most_iterations: Self::MOST_ITERATIONS,
            service: None,
            end_point: None,
        }
    }

    /// The same, its far end on this machine where `this_machine` says the
    /// address connected to is a loopback one.
    #[must_use]
    pub fn on_this_machine_if(mut self, this_machine: bool) -> Self {
        self.this_machine = this_machine;
        self
    }

    /// Whether a secret said on it as it is held stays with the two ends:
    /// TLS protects it, or its far end is this machine and nobody is on the
    /// path. What [`super::kept_secret`] holds every presenter to.
    #[must_use]
    pub const fn keeps_a_secret(&self) -> bool {
        self.protected || self.this_machine
    }

    /// The same, to the service `name`, a service principal name as the
    /// transport reaches its far side: `cifs/files.party-x.example`.
    #[must_use]
    pub fn reaching(mut self, name: &str) -> Self {
        self.service = Some(name.into());
        self
    }

    /// The same, its far side proven by the certificate whose
    /// `tls-server-end-point` hash (RFC 5929 section 4) is `hash`.
    #[must_use]
    pub fn ending_at(mut self, hash: &[u8]) -> Self {
        self.end_point = Some(hash.into());
        self
    }

    /// The service its far side is, where the transport says one.
    #[must_use]
    pub fn service(&self) -> Option<&str> {
        self.service.as_deref()
    }

    /// The hash of the certificate its far side proved itself by, where the
    /// transport says one.
    #[must_use]
    pub fn end_point(&self) -> Option<&[u8]> {
        self.end_point.as_deref()
    }

    /// The same, its far side asking for `iterations` at most.
    #[must_use]
    pub const fn hashing_at_most(mut self, iterations: u32) -> Self {
        self.most_iterations = iterations;
        self
    }

    /// The most iterations its far side may ask a password to be hashed
    /// with.
    #[must_use]
    pub const fn most_iterations(&self) -> u32 {
        self.most_iterations
    }

    /// Whether TLS protects it.
    #[must_use]
    pub const fn is_protected(&self) -> bool {
        self.protected
    }
}

impl fmt::Display for Channel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.protected {
            "a channel TLS protects"
        } else {
            "a clear channel"
        })
    }
}
