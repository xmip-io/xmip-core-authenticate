//! Secrets put together without a copy left behind.
//!
//! `format!` grows its buffer as it writes and frees each smaller one as it
//! stood, so `user:password` written by it leaves pieces of the password in
//! memory nothing clears. What is joined here is written once into a buffer
//! of the length it needs, and [`Zeroizing`] clears that buffer as it is
//! dropped. A technology takes [`Zeroizing`] from here, the capability's,
//! rather than depending on `zeroize` itself.

pub use zeroize::Zeroizing;

/// `parts` joined by `:` into one buffer of exactly their length, zeroed as
/// it is dropped: `user:password` (RFC 7617), `user:realm:password`
/// (RFC 7616).
#[must_use]
pub fn joined(parts: &[&str]) -> Zeroizing<String> {
    // The parts are in memory already, so their lengths and a colon each
    // cannot overflow; saturating keeps the count free of a branch.
    let length = parts.iter().fold(0, |total: usize, part| {
        total.saturating_add(part.len()).saturating_add(1)
    });
    let mut joined = Zeroizing::new(String::with_capacity(length));
    for (at, part) in parts.iter().enumerate() {
        if at > 0 {
            joined.push(':');
        }
        joined.push_str(part);
    }
    joined
}

/// `scheme`, a space and `credentials`, as HTTP's `Authorization` carries
/// them (RFC 9110 section 11.4), in one buffer of exactly their length,
/// zeroed as it is dropped.
#[must_use]
pub fn credential(scheme: &str, credentials: &str) -> Zeroizing<String> {
    // Both are in memory already: their lengths and a space cannot
    // overflow, and saturating keeps the count free of a branch.
    let length = scheme
        .len()
        .saturating_add(1)
        .saturating_add(credentials.len());
    let mut line = Zeroizing::new(String::with_capacity(length));
    line.push_str(scheme);
    line.push(' ');
    line.push_str(credentials);
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_parts_are_joined_by_colons_in_one_buffer_of_their_length() {
        let three = joined(&["alice", "xmip", "pencil"]);
        assert_eq!(three.as_str(), "alice:xmip:pencil");
        assert!(three.capacity() <= "alice:xmip:pencil:".len());
        assert_eq!(joined(&["", "pencil"]).as_str(), ":pencil");
        assert_eq!(joined(&["alice", ""]).as_str(), "alice:");
    }

    #[test]
    fn a_credential_is_its_scheme_a_space_and_the_credentials_in_one_buffer() {
        let line = credential("Basic", "QWxhZGRpbjpvcGVuIHNlc2FtZQ==");
        assert_eq!(line.as_str(), "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==");
        assert_eq!(line.capacity(), line.len());
    }
}
