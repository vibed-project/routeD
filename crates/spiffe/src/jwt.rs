// SPDX-License-Identifier: Apache-2.0
//! JWT-SVID verification against the trust domain's JWT bundle.
//!
//! Only asymmetric algorithms are accepted (`RS*`, `PS*`, `ES256`, `ES384`),
//! and the key found by `kid` must be of the kind the header's `alg` names, so
//! `none`, `HS256` and RSA-for-EC confusion are refused. The signature is
//! checked before any claim is believed. Errors never carry token material.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64ct::{Base64UrlUnpadded, Encoding};
use ring::signature::{self, UnparsedPublicKey};
use serde::Deserialize;

use crate::id::SpiffeId;

/// Clock skew allowed on `exp` and `nbf`, as for Run tokens (ADR-0028).
pub const CLOCK_SKEW: Duration = Duration::from_mins(1);
const MAX_TOKEN_BYTES: usize = 8 << 10;

/// Why a JWT-SVID was refused. The text is safe to show to the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum JwtError {
    /// Not three base64url parts of JSON, or required claims missing.
    #[error("the JWT-SVID is malformed")]
    Malformed,
    /// `alg` is not an accepted asymmetric algorithm.
    #[error("the JWT-SVID uses an unsupported algorithm")]
    UnsupportedAlgorithm,
    /// No key with this `kid` in the trust domain's bundle (or no bundle yet).
    #[error("the JWT-SVID was signed with an unknown key")]
    UnknownKey,
    /// The signature does not verify.
    #[error("the JWT-SVID signature is invalid")]
    BadSignature,
    /// `aud` does not contain this service's audience.
    #[error("the JWT-SVID is not for this service")]
    WrongAudience,
    /// `exp` has passed.
    #[error("the JWT-SVID has expired")]
    Expired,
    /// `nbf` is in the future.
    #[error("the JWT-SVID is not valid yet")]
    NotYetValid,
    /// `sub` is not a SPIFFE ID of the configured trust domain.
    #[error("the JWT-SVID subject is not in this trust domain")]
    WrongTrustDomain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Curve {
    P256,
    P384,
}

#[derive(Clone, Debug)]
enum KeyKind {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    Ec { curve: Curve, point: Vec<u8> },
}

#[derive(Clone, Debug)]
struct JwtKey {
    kid: String,
    kind: KeyKind,
}

/// JWT bundles by trust domain (the `FetchJWTBundles` result).
#[derive(Clone, Debug, Default)]
pub struct JwtBundles {
    by_domain: BTreeMap<String, Vec<JwtKey>>,
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct Jwk {
    kty: String,
    kid: Option<String>,
    r#use: Option<String>,
    crv: Option<String>,
    x: Option<String>,
    y: Option<String>,
    n: Option<String>,
    e: Option<String>,
}

fn b64(s: &str) -> Option<Vec<u8>> {
    Base64UrlUnpadded::decode_vec(s).ok()
}

fn parse_jwk(k: Jwk) -> Option<JwtKey> {
    // A JWT bundle may hold other key uses; only `jwt-svid` (or unspecified) keys count.
    if k.r#use.as_deref().is_some_and(|u| u != "jwt-svid") {
        return None;
    }
    let kid = k.kid.filter(|s| !s.is_empty())?;
    let material = match k.kty.as_str() {
        "RSA" => KeyKind::Rsa {
            n: b64(k.n.as_deref()?)?,
            e: b64(k.e.as_deref()?)?,
        },
        "EC" => {
            let (curve, len) = match k.crv.as_deref()? {
                "P-256" => (Curve::P256, 32),
                "P-384" => (Curve::P384, 48),
                _ => return None,
            };
            let (x, y) = (b64(k.x.as_deref()?)?, b64(k.y.as_deref()?)?);
            if x.len() != len || y.len() != len {
                return None;
            }
            let mut point = vec![0x04];
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            KeyKind::Ec { curve, point }
        }
        _ => return None,
    };
    Some(JwtKey {
        kid,
        kind: material,
    })
}

impl JwtBundles {
    /// Build from the Workload API's map of trust domain to JWKS document.
    /// A document that does not parse is skipped, so one bad federated bundle
    /// cannot drop the others.
    #[must_use]
    pub fn from_jwks<'a>(docs: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> Self {
        let mut by_domain = BTreeMap::new();
        for (td, doc) in docs {
            if let Ok(j) = serde_json::from_slice::<Jwks>(doc) {
                let keys: Vec<JwtKey> = j.keys.into_iter().filter_map(parse_jwk).collect();
                by_domain.insert(td.to_owned(), keys);
            } else {
                tracing::warn!(trust_domain = td, "unparseable JWT bundle skipped");
            }
        }
        Self { by_domain }
    }

    /// Whether a bundle for `td` has any key.
    #[must_use]
    pub fn has_keys(&self, td: &str) -> bool {
        self.by_domain.get(td).is_some_and(|k| !k.is_empty())
    }

    /// Verify `token` for `audience` as of `now`, accepting only subjects of
    /// `trust_domain` and keys of that domain's bundle.
    ///
    /// # Errors
    /// The first reason the token is not acceptable.
    pub fn verify(
        &self,
        token: &str,
        audience: &str,
        trust_domain: &str,
        now: SystemTime,
    ) -> Result<SpiffeId, JwtError> {
        #[derive(Deserialize)]
        struct Header {
            alg: String,
            kid: Option<String>,
        }
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Aud {
            One(String),
            Many(Vec<String>),
        }
        #[derive(Deserialize)]
        struct Claims {
            sub: Option<String>,
            aud: Option<Aud>,
            exp: Option<f64>,
            nbf: Option<f64>,
        }

        if token.len() > MAX_TOKEN_BYTES {
            return Err(JwtError::Malformed);
        }
        let mut parts = token.split('.');
        let (Some(h), Some(p), Some(s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(JwtError::Malformed);
        };
        let header: Header = serde_json::from_slice(&b64(h).ok_or(JwtError::Malformed)?)
            .map_err(|_| JwtError::Malformed)?;
        let alg = Alg::from_name(&header.alg).ok_or(JwtError::UnsupportedAlgorithm)?;
        let kid = header.kid.ok_or(JwtError::Malformed)?;
        let sig = b64(s).ok_or(JwtError::Malformed)?;
        let key = self
            .by_domain
            .get(trust_domain)
            .and_then(|keys| keys.iter().find(|k| k.kid == kid))
            .ok_or(JwtError::UnknownKey)?;
        let signed = &token.as_bytes()[..h.len() + 1 + p.len()];
        alg.verify(&key.kind, signed, &sig)?;

        let claims: Claims = serde_json::from_slice(&b64(p).ok_or(JwtError::Malformed)?)
            .map_err(|_| JwtError::Malformed)?;
        let id = SpiffeId::parse(claims.sub.as_deref().ok_or(JwtError::Malformed)?)
            .map_err(|_| JwtError::Malformed)?;
        if id.trust_domain() != trust_domain {
            return Err(JwtError::WrongTrustDomain);
        }
        let aud_ok = match claims.aud.ok_or(JwtError::WrongAudience)? {
            Aud::One(a) => a == audience,
            Aud::Many(v) => v.iter().any(|a| a == audience),
        };
        if !aud_ok {
            return Err(JwtError::WrongAudience);
        }
        let now = now
            .duration_since(UNIX_EPOCH)
            .map_or(0.0, |d| d.as_secs_f64());
        let skew = CLOCK_SKEW.as_secs_f64();
        let exp = claims.exp.ok_or(JwtError::Malformed)?;
        if now > exp + skew {
            return Err(JwtError::Expired);
        }
        if claims.nbf.is_some_and(|nbf| now < nbf - skew) {
            return Err(JwtError::NotYetValid);
        }
        Ok(id)
    }
}

#[derive(Clone, Copy)]
enum Alg {
    Rs256,
    Rs384,
    Rs512,
    Ps256,
    Ps384,
    Ps512,
    Es256,
    Es384,
}

impl Alg {
    fn from_name(s: &str) -> Option<Self> {
        Some(match s {
            "RS256" => Self::Rs256,
            "RS384" => Self::Rs384,
            "RS512" => Self::Rs512,
            "PS256" => Self::Ps256,
            "PS384" => Self::Ps384,
            "PS512" => Self::Ps512,
            "ES256" => Self::Es256,
            "ES384" => Self::Es384,
            // Everything else, `none` and the HMAC family included.
            _ => return None,
        })
    }

    fn verify(self, key: &KeyKind, msg: &[u8], sig: &[u8]) -> Result<(), JwtError> {
        let bad = |_| JwtError::BadSignature;
        match (self, key) {
            (
                Self::Es256,
                KeyKind::Ec {
                    curve: Curve::P256,
                    point,
                },
            ) => UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
                .verify(msg, sig)
                .map_err(bad),
            (
                Self::Es384,
                KeyKind::Ec {
                    curve: Curve::P384,
                    point,
                },
            ) => UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, point)
                .verify(msg, sig)
                .map_err(bad),
            (rsa, KeyKind::Rsa { n, e }) => {
                let params: &'static signature::RsaParameters = match rsa {
                    Self::Rs256 => &signature::RSA_PKCS1_2048_8192_SHA256,
                    Self::Rs384 => &signature::RSA_PKCS1_2048_8192_SHA384,
                    Self::Rs512 => &signature::RSA_PKCS1_2048_8192_SHA512,
                    Self::Ps256 => &signature::RSA_PSS_2048_8192_SHA256,
                    Self::Ps384 => &signature::RSA_PSS_2048_8192_SHA384,
                    Self::Ps512 => &signature::RSA_PSS_2048_8192_SHA512,
                    // An EC algorithm named for an RSA key.
                    Self::Es256 | Self::Es384 => return Err(JwtError::BadSignature),
                };
                ring::rsa::PublicKeyComponents {
                    n: n.as_slice(),
                    e: e.as_slice(),
                }
                .verify(params, msg, sig)
                .map_err(bad)
            }
            // The algorithm does not fit the key kind: never a valid token.
            _ => Err(JwtError::BadSignature),
        }
    }
}

/// Test helpers: sign JWT-SVIDs and publish their keys.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
    use serde_json::json;

    pub struct Es256 {
        pair: EcdsaKeyPair,
        pub kid: String,
    }

    impl Es256 {
        pub fn new(kid: &str) -> Self {
            let rng = SystemRandom::new();
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
            Self {
                pair: EcdsaKeyPair::from_pkcs8(
                    &ECDSA_P256_SHA256_FIXED_SIGNING,
                    pkcs8.as_ref(),
                    &rng,
                )
                .unwrap(),
                kid: kid.to_owned(),
            }
        }

        pub fn jwks(&self) -> Vec<u8> {
            let pt = self.pair.public_key().as_ref();
            json!({"keys": [{
                "kty": "EC", "crv": "P-256", "use": "jwt-svid", "kid": self.kid,
                "x": Base64UrlUnpadded::encode_string(&pt[1..33]),
                "y": Base64UrlUnpadded::encode_string(&pt[33..]),
            }]})
            .to_string()
            .into_bytes()
        }

        pub fn sign(&self, header: &serde_json::Value, claims: &serde_json::Value) -> String {
            let h = Base64UrlUnpadded::encode_string(header.to_string().as_bytes());
            let p = Base64UrlUnpadded::encode_string(claims.to_string().as_bytes());
            let msg = format!("{h}.{p}");
            let sig = self
                .pair
                .sign(&SystemRandom::new(), msg.as_bytes())
                .unwrap();
            format!("{msg}.{}", Base64UrlUnpadded::encode_string(sig.as_ref()))
        }

        pub fn token(&self, claims: &serde_json::Value) -> String {
            self.sign(
                &json!({"alg": "ES256", "kid": self.kid, "typ": "JWT"}),
                claims,
            )
        }
    }
}

#[cfg(test)]
#[allow(clippy::many_single_char_names)]
mod tests {
    use super::testing::Es256;
    use super::*;
    use serde_json::{Value, json};

    const NOW: u64 = 1_800_000_000;
    const TD: &str = "example.org";

    fn at(s: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(s)
    }
    fn claims() -> Value {
        json!({"sub": "spiffe://example.org/hived/acme/keeper", "aud": ["routed"], "exp": NOW + 300})
    }
    fn bundles(k: &Es256) -> JwtBundles {
        JwtBundles::from_jwks([(TD, k.jwks().as_slice())])
    }

    #[test]
    fn a_valid_jwt_svid_yields_its_id() {
        let k = Es256::new("k1");
        let id = bundles(&k)
            .verify(&k.token(&claims()), "routed", TD, at(NOW))
            .unwrap();
        assert_eq!(id.as_str(), "spiffe://example.org/hived/acme/keeper");
        // A string `aud` works too.
        let mut c = claims();
        c["aud"] = json!("routed");
        assert!(
            bundles(&k)
                .verify(&k.token(&c), "routed", TD, at(NOW))
                .is_ok()
        );
    }

    #[test]
    fn audience_expiry_and_not_before() {
        let k = Es256::new("k1");
        let b = bundles(&k);
        let mut c = claims();
        c["aud"] = json!(["vibed"]);
        assert_eq!(
            b.verify(&k.token(&c), "routed", TD, at(NOW)),
            Err(JwtError::WrongAudience)
        );
        c.as_object_mut().unwrap().remove("aud");
        assert_eq!(
            b.verify(&k.token(&c), "routed", TD, at(NOW)),
            Err(JwtError::WrongAudience)
        );
        let t = k.token(&claims());
        assert!(b.verify(&t, "routed", TD, at(NOW + 300 + 60)).is_ok());
        assert_eq!(
            b.verify(&t, "routed", TD, at(NOW + 300 + 61)),
            Err(JwtError::Expired)
        );
        let mut c = claims();
        c["nbf"] = json!(NOW + 1000);
        assert_eq!(
            b.verify(&k.token(&c), "routed", TD, at(NOW)),
            Err(JwtError::NotYetValid)
        );
        let mut c = claims();
        c.as_object_mut().unwrap().remove("exp");
        assert_eq!(
            b.verify(&k.token(&c), "routed", TD, at(NOW)),
            Err(JwtError::Malformed)
        );
    }

    #[test]
    fn subject_must_be_a_spiffe_id_of_the_trust_domain() {
        let k = Es256::new("k1");
        let b = bundles(&k);
        let mut c = claims();
        c["sub"] = json!("spiffe://other.org/x");
        assert_eq!(
            b.verify(&k.token(&c), "routed", TD, at(NOW)),
            Err(JwtError::WrongTrustDomain)
        );
        c["sub"] = json!("alice");
        assert_eq!(
            b.verify(&k.token(&c), "routed", TD, at(NOW)),
            Err(JwtError::Malformed)
        );
    }

    #[test]
    fn another_issuer_or_unknown_kid_is_refused() {
        let (ours, theirs) = (Es256::new("k1"), Es256::new("k1"));
        let b = bundles(&ours);
        // Same kid, different key: the signature fails.
        assert_eq!(
            b.verify(&theirs.token(&claims()), "routed", TD, at(NOW)),
            Err(JwtError::BadSignature)
        );
        let other_kid = Es256::new("k2");
        assert_eq!(
            b.verify(&other_kid.token(&claims()), "routed", TD, at(NOW)),
            Err(JwtError::UnknownKey)
        );
        // No bundle for the domain at all.
        assert_eq!(
            JwtBundles::default().verify(&ours.token(&claims()), "routed", TD, at(NOW)),
            Err(JwtError::UnknownKey)
        );
    }

    #[test]
    fn algorithm_confusion_is_refused() {
        let k = Es256::new("k1");
        let b = bundles(&k);
        let enc = |v: &Value| Base64UrlUnpadded::encode_string(v.to_string().as_bytes());
        for alg in [
            "none", "HS256", "HS512", "ES512", "EdDSA", "RS256", "PS256", "",
        ] {
            let h = json!({"alg": alg, "kid": "k1"});
            // Unsigned or signed with the public key bytes as an HMAC secret: refused either way.
            let t = format!("{}.{}.{}", enc(&h), enc(&claims()), "AAAA");
            let r = b.verify(&t, "routed", TD, at(NOW));
            assert!(r.is_err(), "{alg}");
            if matches!(alg, "none" | "HS256" | "HS512" | "ES512" | "EdDSA" | "") {
                assert_eq!(r, Err(JwtError::UnsupportedAlgorithm), "{alg}");
            }
        }
        // RS256 naming an EC key is refused as a bad signature, not accepted.
        let t = k.sign(&json!({"alg": "RS256", "kid": "k1"}), &claims());
        assert_eq!(
            b.verify(&t, "routed", TD, at(NOW)),
            Err(JwtError::BadSignature)
        );
    }

    #[test]
    fn malformed_tokens_are_refused() {
        let b = JwtBundles::default();
        for t in ["", "a.b", "a.b.c.d", "!!.!!.!!", &"a.".repeat(5000)] {
            assert!(b.verify(t, "routed", TD, at(NOW)).is_err());
        }
    }

    #[test]
    fn bundle_rotation_replaces_keys() {
        let (old, new) = (Es256::new("old"), Es256::new("new"));
        let t_old = old.token(&claims());
        let t_new = new.token(&claims());
        let both = JwtBundles::from_jwks([(TD, old.jwks().as_slice())]);
        assert!(both.verify(&t_old, "routed", TD, at(NOW)).is_ok());
        assert_eq!(
            both.verify(&t_new, "routed", TD, at(NOW)),
            Err(JwtError::UnknownKey)
        );
        let rotated = JwtBundles::from_jwks([(TD, new.jwks().as_slice())]);
        assert!(rotated.verify(&t_new, "routed", TD, at(NOW)).is_ok());
        assert_eq!(
            rotated.verify(&t_old, "routed", TD, at(NOW)),
            Err(JwtError::UnknownKey)
        );
    }

    #[test]
    fn a_bad_bundle_document_is_skipped_not_fatal() {
        let k = Es256::new("k1");
        let b = JwtBundles::from_jwks([("bad.org", &b"{"[..]), (TD, k.jwks().as_slice())]);
        assert!(b.has_keys(TD));
        assert!(!b.has_keys("bad.org"));
    }
}
