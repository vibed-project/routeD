// SPDX-License-Identifier: Apache-2.0
//! PASETO v4.public parsing and signature verification.
//!
//! Only what verifying a hiveD token needs: no signing, no other version or
//! purpose. The token is `v4.public.<base64url(message || signature)>` with an
//! optional `.<base64url(footer)>`; the signature is Ed25519 over the
//! pre-authentication encoding (PAE) of the header, message, footer and an
//! empty implicit assertion. Nothing in the message or footer is trusted
//! before [`Parsed::verify`] succeeds.

use base64ct::{Base64UrlUnpadded, Encoding};
use ring::signature::{ED25519, UnparsedPublicKey};

use crate::keys::PublicKey;

const HEADER: &str = "v4.public.";
const SIGNATURE_LEN: usize = 64;

/// Longest token accepted, matching the Keeper's own limit.
pub const MAX_TOKEN_BYTES: usize = 8 << 10;

/// Why a token could not be parsed or verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PasetoError {
    /// Not a well-formed `v4.public` token.
    #[error("malformed token")]
    Malformed,
    /// The signature does not match the key.
    #[error("bad signature")]
    BadSignature,
}

/// A parsed, not yet verified token.
pub struct Parsed {
    message: Vec<u8>,
    signature: [u8; SIGNATURE_LEN],
    footer: Vec<u8>,
}

impl Parsed {
    /// Split a token into message, signature and footer.
    ///
    /// # Errors
    /// [`PasetoError::Malformed`] for anything that is not canonical
    /// `v4.public` with unpadded base64url.
    pub fn parse(token: &str) -> Result<Self, PasetoError> {
        if token.len() > MAX_TOKEN_BYTES {
            return Err(PasetoError::Malformed);
        }
        let rest = token.strip_prefix(HEADER).ok_or(PasetoError::Malformed)?;
        let mut parts = rest.split('.');
        let payload = parts.next().ok_or(PasetoError::Malformed)?;
        let footer = parts.next();
        if parts.next().is_some() {
            return Err(PasetoError::Malformed);
        }
        let mut raw = Base64UrlUnpadded::decode_vec(payload).map_err(|_| PasetoError::Malformed)?;
        if raw.len() <= SIGNATURE_LEN {
            return Err(PasetoError::Malformed);
        }
        let sig_bytes = raw.split_off(raw.len() - SIGNATURE_LEN);
        let signature: [u8; SIGNATURE_LEN] =
            sig_bytes.try_into().map_err(|_| PasetoError::Malformed)?;
        let footer = match footer {
            Some(f) => Base64UrlUnpadded::decode_vec(f).map_err(|_| PasetoError::Malformed)?,
            None => Vec::new(),
        };
        Ok(Self {
            message: raw,
            signature,
            footer,
        })
    }

    /// The footer. Only fit for choosing a key: the signature covers it, but
    /// it has not been checked yet.
    #[must_use]
    pub fn unverified_footer(&self) -> &[u8] {
        &self.footer
    }

    /// Check the signature and return the message.
    ///
    /// # Errors
    /// [`PasetoError::BadSignature`] when the key did not sign this token.
    pub fn verify(&self, key: &PublicKey) -> Result<&[u8], PasetoError> {
        let pae = pre_auth_encode(&[HEADER.as_bytes(), &self.message, &self.footer, b""]);
        UnparsedPublicKey::new(&ED25519, key.as_bytes())
            .verify(&pae, &self.signature)
            .map_err(|_| PasetoError::BadSignature)?;
        Ok(&self.message)
    }
}

/// PASETO pre-authentication encoding: a piece count, then each piece with its
/// length, all as 64-bit little-endian integers.
fn pre_auth_encode(pieces: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + pieces.iter().map(|p| 8 + p.len()).sum::<usize>());
    out.extend_from_slice(&(pieces.len() as u64).to_le_bytes());
    for p in pieces {
        out.extend_from_slice(&(p.len() as u64).to_le_bytes());
        out.extend_from_slice(p);
    }
    out
}

/// A signing key for tests (routeD never issues tokens).
#[cfg(any(test, feature = "test-util"))]
pub struct TestKey(ring::signature::Ed25519KeyPair);

#[cfg(any(test, feature = "test-util"))]
impl TestKey {
    /// A key from a seed byte (deterministic).
    #[must_use]
    pub fn from_seed(seed: u8) -> Self {
        Self(ring::signature::Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap())
    }

    /// The verification half.
    #[must_use]
    pub fn public(&self) -> PublicKey {
        use ring::signature::KeyPair as _;
        PublicKey::from_bytes(self.0.public_key().as_ref().try_into().unwrap())
    }
}

/// Sign a message as `v4.public` (tests only).
#[cfg(any(test, feature = "test-util"))]
#[must_use]
pub fn sign_for_tests(key: &TestKey, message: &[u8], footer: &[u8]) -> String {
    let pae = pre_auth_encode(&[HEADER.as_bytes(), message, footer, b""]);
    let sig = key.0.sign(&pae);
    let mut payload = message.to_vec();
    payload.extend_from_slice(sig.as_ref());
    let mut token = format!("{HEADER}{}", Base64UrlUnpadded::encode_string(&payload));
    if !footer.is_empty() {
        token.push('.');
        token.push_str(&Base64UrlUnpadded::encode_string(footer));
    }
    token
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> TestKey {
        TestKey::from_seed(seed)
    }

    #[test]
    fn pae_matches_the_specification() {
        // https://github.com/paseto-standard/paseto-spec: PAE() of nothing, and
        // PAE('test').
        assert_eq!(pre_auth_encode(&[]), vec![0; 8]);
        assert_eq!(
            pre_auth_encode(&[b"test"]),
            [
                1, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, b't', b'e', b's', b't'
            ]
        );
    }

    #[test]
    fn round_trip_with_and_without_footer() {
        let k = key(1);
        for footer in [&b""[..], &b"{\"kid\":\"k\"}"[..]] {
            let t = sign_for_tests(&k, b"{\"a\":1}", footer);
            let p = Parsed::parse(&t).unwrap();
            assert_eq!(p.unverified_footer(), footer);
            assert_eq!(p.verify(&k.public()).unwrap(), b"{\"a\":1}");
        }
    }

    #[test]
    fn another_key_or_a_changed_footer_fails() {
        let t = sign_for_tests(&key(1), b"msg", b"footer");
        assert_eq!(
            Parsed::parse(&t).unwrap().verify(&key(2).public()),
            Err(PasetoError::BadSignature)
        );
        // Swap the footer for another well-formed one: the signature covers it.
        let (head, _) = t.rsplit_once('.').unwrap();
        let forged = format!("{head}.{}", Base64UrlUnpadded::encode_string(b"other"));
        assert_eq!(
            Parsed::parse(&forged).unwrap().verify(&key(1).public()),
            Err(PasetoError::BadSignature)
        );
    }

    #[test]
    fn malformed_tokens_are_refused() {
        let good = sign_for_tests(&key(1), b"msg", b"");
        let too_long = format!("{HEADER}{}", "A".repeat(MAX_TOKEN_BYTES));
        for bad in [
            "",
            "v4.public.",
            "v4.public.AAAA",
            "v4.local.AAAA",
            "v3.public.AAAA",
            &format!("{good}.AAAA.AAAA"),
            &format!("{good}=="),
            &format!("{good}!"),
            &too_long,
        ] {
            assert!(Parsed::parse(bad).is_err(), "{bad:?}");
        }
    }
}
