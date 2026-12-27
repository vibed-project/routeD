// SPDX-License-Identifier: Apache-2.0
//! SPIFFE IDs: `spiffe://<trust-domain>/<path>`.
//!
//! Parsing follows the SPIFFE ID specification strictly: lowercase scheme,
//! a trust domain of `[a-z0-9.-_]`, no port, user info, query or fragment, and
//! path segments of `[A-Za-z0-9.-_]` that are neither empty nor `.` / `..`.

use std::fmt;

/// A SPIFFE ID could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid SPIFFE ID: {0}")]
pub struct IdError(pub &'static str);

/// A validated SPIFFE ID.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SpiffeId {
    text: String,
    td_end: usize,
}

const MAX_ID_BYTES: usize = 2048;

fn td_char(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-' | '_')
}

fn path_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')
}

/// Validate a bare trust domain name.
///
/// # Errors
/// When it is empty or has characters outside `[a-z0-9.-_]`.
pub fn check_trust_domain(td: &str) -> Result<(), IdError> {
    if td.is_empty() {
        return Err(IdError("empty trust domain"));
    }
    if !td.chars().all(td_char) {
        return Err(IdError("trust domain has characters outside [a-z0-9.-_]"));
    }
    Ok(())
}

impl SpiffeId {
    /// Parse and validate.
    ///
    /// # Errors
    /// [`IdError`] naming the first rule the text breaks.
    pub fn parse(s: &str) -> Result<Self, IdError> {
        if s.len() > MAX_ID_BYTES {
            return Err(IdError("too long"));
        }
        let rest = s
            .strip_prefix("spiffe://")
            .ok_or(IdError("scheme must be lowercase spiffe://"))?;
        let (td, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        check_trust_domain(td)?;
        if !path.is_empty() {
            for seg in path[1..].split('/') {
                if seg.is_empty() {
                    return Err(IdError("empty path segment"));
                }
                if seg == "." || seg == ".." {
                    return Err(IdError("dot path segment"));
                }
                if !seg.chars().all(path_char) {
                    return Err(IdError(
                        "path segment has characters outside [A-Za-z0-9.-_]",
                    ));
                }
            }
        }
        Ok(Self {
            text: s.to_owned(),
            td_end: "spiffe://".len() + td.len(),
        })
    }

    /// The trust domain name.
    #[must_use]
    pub fn trust_domain(&self) -> &str {
        &self.text["spiffe://".len()..self.td_end]
    }

    /// The whole ID.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for SpiffeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ids_of_the_stack() {
        for (id, td) in [
            ("spiffe://example.org/routed/prod", "example.org"),
            ("spiffe://example.org/hived/acme/keeper", "example.org"),
            ("spiffe://example.org", "example.org"),
            ("spiffe://a-b_c.d/x.y/Z_1", "a-b_c.d"),
        ] {
            let p = SpiffeId::parse(id).unwrap();
            assert_eq!(p.trust_domain(), td);
            assert_eq!(p.as_str(), id);
        }
    }

    #[test]
    fn refuses_what_the_specification_refuses() {
        for bad in [
            "",
            "https://example.org/x",
            "SPIFFE://example.org/x",
            "spiffe:///x",
            "spiffe://Example.org/x",
            "spiffe://example.org:8080/x",
            "spiffe://user@example.org/x",
            "spiffe://example.org/x?q=1",
            "spiffe://example.org/x#f",
            "spiffe://example.org//x",
            "spiffe://example.org/x/",
            "spiffe://example.org/./x",
            "spiffe://example.org/../x",
            "spiffe://example.org/a b",
            "spiffe://example.org/%41",
        ] {
            assert!(SpiffeId::parse(bad).is_err(), "{bad:?}");
        }
        assert!(SpiffeId::parse(&format!("spiffe://example.org/{}", "a".repeat(3000))).is_err());
    }
}
