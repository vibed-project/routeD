// SPDX-License-Identifier: Apache-2.0
//! Verification of hiveD Run tokens (ADR-0028).
//!
//! The contract is hiveD's: PASETO v4.public signed by the Keeper
//! (`iss: hived-keeper`, `use: run`, the key name in the footer's `kid`), with
//! `aud` naming the service the token is for. routeD accepts `aud: routed`
//! and nothing else. Order matters: the signature is checked before any claim
//! is believed, and no error ever carries token material.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::keys::KeyStore;
use crate::paseto::Parsed;

/// `iss` of every token the Keeper signs for itself and its Runs.
pub const KEEPER_ISSUER: &str = "hived-keeper";
/// The `aud` routeD accepts.
pub const AUDIENCE: &str = "routed";
/// Clock skew allowed on `nbf` and `exp`, per the shared token contract.
pub const CLOCK_SKEW: Duration = Duration::from_mins(1);

/// Longest identifier accepted in a claim that reaches logs.
const MAX_CLAIM_BYTES: usize = 253;

/// What a failed verification means. The text is safe to show to the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Denial {
    /// No bearer token on the request.
    #[error("a run token is required")]
    Missing,
    /// Not a well-formed token, or claims that do not make sense.
    #[error("the run token is malformed")]
    Malformed,
    /// The footer names a key routeD does not trust.
    #[error("the run token was signed with an unknown key")]
    UnknownKey,
    /// The signature does not verify.
    #[error("the run token signature is invalid")]
    BadSignature,
    /// `iss` is not the Keeper.
    #[error("the run token was not issued by the Keeper")]
    WrongIssuer,
    /// `use` is not `run`.
    #[error("the token is not a run token")]
    WrongUse,
    /// `aud` is not `routed`.
    #[error("the run token is not for this service")]
    WrongAudience,
    /// `exp` has passed.
    #[error("the run token has expired")]
    Expired,
    /// `nbf` is in the future.
    #[error("the run token is not valid yet")]
    NotYetValid,
    /// The hive is not the one configured.
    #[error("the run token belongs to another hive")]
    WrongHive,
}

impl Denial {
    /// Short stable label for metrics and logs.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Malformed => "malformed",
            Self::UnknownKey => "unknown-key",
            Self::BadSignature => "bad-signature",
            Self::WrongIssuer => "wrong-issuer",
            Self::WrongUse => "wrong-use",
            Self::WrongAudience => "wrong-audience",
            Self::Expired => "expired",
            Self::NotYetValid => "not-yet-valid",
            Self::WrongHive => "wrong-hive",
        }
    }
}

/// The person a Run acts for, identified by `(iss, sub)` everywhere.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Person {
    /// The person's OIDC issuer URL.
    pub issuer: String,
    /// The person's OIDC `sub`.
    pub subject: String,
}

/// The verified claims of a Run token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunClaims {
    /// Issuing hive.
    pub hive: String,
    /// Colony the Run belongs to.
    pub colony: String,
    /// The Run.
    pub run: String,
    /// The Run attempt (at least 1).
    pub attempt: u32,
    /// The agent, when named.
    pub agent: Option<String>,
    /// The agent version, when named.
    pub agent_version: Option<String>,
    /// The person the Run acts for, when the Keeper recorded one.
    pub on_behalf_of: Option<Person>,
    /// Expiry, seconds since the epoch.
    pub expires_at: i64,
}

#[derive(Deserialize)]
struct Footer {
    kid: String,
}

#[derive(Deserialize)]
struct Claims {
    iss: Option<String>,
    aud: Option<String>,
    exp: Option<String>,
    nbf: Option<String>,
    r#use: Option<String>,
    hive: Option<String>,
    colony: Option<String>,
    run: Option<String>,
    attempt: Option<i64>,
    agent: Option<String>,
    #[serde(rename = "agentVersion")]
    agent_version: Option<String>,
    #[serde(rename = "onBehalfOf")]
    on_behalf_of: Option<String>,
    #[serde(rename = "onBehalfOfIss")]
    on_behalf_of_iss: Option<String>,
}

/// Verifies Run tokens against a [`KeyStore`].
#[derive(Clone)]
pub struct RunTokenVerifier {
    keys: Arc<KeyStore>,
    hive: Option<String>,
    skew: Duration,
}

impl RunTokenVerifier {
    /// A verifier trusting `keys`. With `hive` set, tokens from any other hive
    /// are refused too.
    #[must_use]
    pub fn new(keys: Arc<KeyStore>, hive: Option<String>) -> Self {
        Self {
            keys,
            hive,
            skew: CLOCK_SKEW,
        }
    }

    /// Verify `token` as of `now`.
    ///
    /// # Errors
    /// The first reason the token is not acceptable.
    pub fn verify(&self, token: &str, now: SystemTime) -> Result<RunClaims, Denial> {
        let parsed = Parsed::parse(token).map_err(|_| Denial::Malformed)?;
        let footer: Footer =
            serde_json::from_slice(parsed.unverified_footer()).map_err(|_| Denial::Malformed)?;
        let set = self.keys.current();
        let Some(key) = set.get(&footer.kid) else {
            // Possibly a rotation we have not seen yet: have the refresher
            // look, and refuse this request.
            self.keys.request_refresh();
            return Err(Denial::UnknownKey);
        };
        let message = parsed.verify(key).map_err(|_| Denial::BadSignature)?;
        let c: Claims = serde_json::from_slice(message).map_err(|_| Denial::Malformed)?;

        if c.iss.as_deref() != Some(KEEPER_ISSUER) {
            return Err(Denial::WrongIssuer);
        }
        if c.r#use.as_deref() != Some("run") {
            return Err(Denial::WrongUse);
        }
        if c.aud.as_deref() != Some(AUDIENCE) {
            return Err(Denial::WrongAudience);
        }
        let now = unix(now);
        let skew = i64::try_from(self.skew.as_secs()).unwrap_or(0);
        let exp = parse_time(c.exp.as_deref())?;
        let nbf = parse_time(c.nbf.as_deref())?;
        if now > exp.saturating_add(skew) {
            return Err(Denial::Expired);
        }
        if now < nbf.saturating_sub(skew) {
            return Err(Denial::NotYetValid);
        }

        let hive = ident(c.hive)?;
        let colony = ident(c.colony)?;
        let run = ident(c.run)?;
        let attempt = c
            .attempt
            .and_then(|a| u32::try_from(a).ok())
            .filter(|a| *a >= 1)
            .ok_or(Denial::Malformed)?;
        if self.hive.as_ref().is_some_and(|h| *h != hive) {
            return Err(Denial::WrongHive);
        }
        let on_behalf_of = match (c.on_behalf_of_iss, c.on_behalf_of) {
            (None, None) => None,
            (Some(issuer), Some(subject)) => Some(Person {
                issuer: ident(Some(issuer))?,
                subject: ident(Some(subject))?,
            }),
            // A person is `(iss, sub)`; half of one is not a person.
            _ => return Err(Denial::Malformed),
        };
        Ok(RunClaims {
            hive,
            colony,
            run,
            attempt,
            agent: c
                .agent
                .filter(|s| !s.is_empty())
                .map(|s| ident(Some(s)))
                .transpose()?,
            agent_version: c
                .agent_version
                .filter(|s| !s.is_empty())
                .map(|s| ident(Some(s)))
                .transpose()?,
            on_behalf_of,
            expires_at: exp,
        })
    }
}

fn unix(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(e) => -i64::try_from(e.duration().as_secs()).unwrap_or(i64::MAX),
    }
}

fn parse_time(s: Option<&str>) -> Result<i64, Denial> {
    let s = s.ok_or(Denial::Malformed)?;
    OffsetDateTime::parse(s, &Rfc3339)
        .map(OffsetDateTime::unix_timestamp)
        .map_err(|_| Denial::Malformed)
}

/// A claim that will reach logs and telemetry: present, bounded, printable.
fn ident(s: Option<String>) -> Result<String, Denial> {
    match s {
        Some(s)
            if !s.is_empty() && s.len() <= MAX_CLAIM_BYTES && !s.chars().any(char::is_control) =>
        {
            Ok(s)
        }
        _ => Err(Denial::Malformed),
    }
}

/// Token minting for tests in this and dependent crates.
#[cfg(any(test, feature = "test-util"))]
pub mod testing {
    use super::KEEPER_ISSUER;
    use crate::keys::key_id;
    pub use crate::paseto::TestKey;
    use crate::paseto::sign_for_tests;
    use serde_json::{Value, json};

    /// A signing key from a seed byte.
    #[must_use]
    pub fn signing_key(seed: u8) -> TestKey {
        TestKey::from_seed(seed)
    }

    /// Claims of a valid token for `now` (an RFC 3339 pair is derived from it).
    #[must_use]
    pub fn valid_claims(now_unix: i64) -> Value {
        let t = |s: i64| {
            time::OffsetDateTime::from_unix_timestamp(s)
                .unwrap()
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap()
        };
        json!({
            "iss": KEEPER_ISSUER, "sub": "run-1", "aud": "routed", "use": "run",
            "hive": "acme", "colony": "research", "agent": "writer", "agentVersion": "v3",
            "run": "run-1", "attempt": 1,
            "nbf": t(now_unix - 10), "iat": t(now_unix - 10), "exp": t(now_unix + 3600),
        })
    }

    /// Sign `claims` with `key`, naming the key in the footer like the Keeper.
    #[must_use]
    pub fn mint(key: &TestKey, claims: &Value) -> String {
        let footer = json!({ "kid": key_id(&key.public()) }).to_string();
        sign_for_tests(key, claims.to_string().as_bytes(), footer.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{mint, signing_key, valid_claims};
    use super::*;
    use crate::keys::{KeySet, KeyStore};
    use serde_json::json;

    const NOW: i64 = 1_800_000_000;

    fn at(secs: i64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(u64::try_from(secs).unwrap())
    }

    fn verifier(hive: Option<&str>) -> RunTokenVerifier {
        let store = KeyStore::fixed(KeySet::from_keys([signing_key(1).public()]));
        RunTokenVerifier::new(store, hive.map(str::to_owned))
    }

    fn check(claims: &serde_json::Value) -> Result<RunClaims, Denial> {
        verifier(None).verify(&mint(&signing_key(1), claims), at(NOW))
    }

    #[test]
    fn a_valid_token_yields_its_claims() {
        let mut c = valid_claims(NOW);
        c["onBehalfOf"] = json!("user-7");
        c["onBehalfOfIss"] = json!("https://idp.example");
        let got = check(&c).unwrap();
        assert_eq!(got.hive, "acme");
        assert_eq!(got.colony, "research");
        assert_eq!(got.run, "run-1");
        assert_eq!(got.attempt, 1);
        assert_eq!(got.agent.as_deref(), Some("writer"));
        assert_eq!(
            got.on_behalf_of,
            Some(Person {
                issuer: "https://idp.example".into(),
                subject: "user-7".into()
            })
        );
        assert_eq!(got.expires_at, NOW + 3600);
    }

    #[test]
    fn wrong_audience_is_refused() {
        for aud in [
            json!("vibed"),
            json!("tool:research/search"),
            json!("Routed"),
            json!(null),
            json!(["routed"]),
        ] {
            let mut c = valid_claims(NOW);
            c["aud"] = aud;
            assert!(matches!(
                check(&c),
                Err(Denial::WrongAudience | Denial::Malformed)
            ));
        }
        let mut c = valid_claims(NOW);
        c.as_object_mut().unwrap().remove("aud");
        assert_eq!(check(&c), Err(Denial::WrongAudience));
        let mut c = valid_claims(NOW);
        c["aud"] = json!("steward");
        assert_eq!(check(&c), Err(Denial::WrongAudience));
    }

    #[test]
    fn wrong_issuer_and_use_are_refused() {
        let mut c = valid_claims(NOW);
        c["iss"] = json!("mindd");
        assert_eq!(check(&c), Err(Denial::WrongIssuer));
        let mut c = valid_claims(NOW);
        c["use"] = json!("operator");
        assert_eq!(check(&c), Err(Denial::WrongUse));
        let mut c = valid_claims(NOW);
        c["use"] = json!("bootstrap");
        assert_eq!(check(&c), Err(Denial::WrongUse));
    }

    #[test]
    fn expiry_and_not_before_honour_sixty_seconds_of_skew() {
        let v = verifier(None);
        let tok = mint(&signing_key(1), &valid_claims(NOW));
        // exp = NOW + 3600, nbf = NOW - 10.
        assert!(v.verify(&tok, at(NOW + 3600 + 60)).is_ok());
        assert_eq!(v.verify(&tok, at(NOW + 3600 + 61)), Err(Denial::Expired));
        assert!(v.verify(&tok, at(NOW - 10 - 60)).is_ok());
        assert_eq!(v.verify(&tok, at(NOW - 10 - 61)), Err(Denial::NotYetValid));
    }

    #[test]
    fn missing_or_garbled_times_are_refused() {
        for field in ["exp", "nbf"] {
            let mut c = valid_claims(NOW);
            c.as_object_mut().unwrap().remove(field);
            assert_eq!(check(&c), Err(Denial::Malformed), "{field}");
            let mut c = valid_claims(NOW);
            c[field] = json!("tomorrow");
            assert_eq!(check(&c), Err(Denial::Malformed), "{field}");
            let mut c = valid_claims(NOW);
            c[field] = json!(NOW);
            assert_eq!(check(&c), Err(Denial::Malformed), "{field}");
        }
    }

    #[test]
    fn unknown_key_and_foreign_signature_are_refused() {
        let v = verifier(None);
        // Signed by a key we do not trust: its kid is not in the set.
        let tok = mint(&signing_key(2), &valid_claims(NOW));
        assert_eq!(v.verify(&tok, at(NOW)), Err(Denial::UnknownKey));
        // Claims our kid but signed by someone else.
        let ours = crate::keys::key_id(&signing_key(1).public());
        let footer = json!({ "kid": ours }).to_string();
        let forged = crate::paseto::sign_for_tests(
            &signing_key(2),
            valid_claims(NOW).to_string().as_bytes(),
            footer.as_bytes(),
        );
        assert_eq!(v.verify(&forged, at(NOW)), Err(Denial::BadSignature));
    }

    #[test]
    fn a_footer_without_kid_or_a_garbage_token_is_malformed() {
        let v = verifier(None);
        let tok = crate::paseto::sign_for_tests(&signing_key(1), b"{}", b"{}");
        assert_eq!(v.verify(&tok, at(NOW)), Err(Denial::Malformed));
        let tok = crate::paseto::sign_for_tests(&signing_key(1), b"{}", b"");
        assert_eq!(v.verify(&tok, at(NOW)), Err(Denial::Malformed));
        assert_eq!(v.verify("nonsense", at(NOW)), Err(Denial::Malformed));
        assert_eq!(v.verify("", at(NOW)), Err(Denial::Malformed));
    }

    #[test]
    fn incoherent_run_claims_are_refused() {
        for (field, value) in [
            ("hive", json!("")),
            ("colony", json!(null)),
            ("run", json!("a\nb")),
            ("run", json!("x".repeat(300))),
            ("attempt", json!(0)),
            ("attempt", json!(-1)),
            ("attempt", json!("1")),
        ] {
            let mut c = valid_claims(NOW);
            c[field] = value.clone();
            assert_eq!(check(&c), Err(Denial::Malformed), "{field}={value}");
        }
        // Half a person.
        let mut c = valid_claims(NOW);
        c["onBehalfOf"] = json!("user-7");
        assert_eq!(check(&c), Err(Denial::Malformed));
        let mut c = valid_claims(NOW);
        c["onBehalfOfIss"] = json!("https://idp.example");
        assert_eq!(check(&c), Err(Denial::Malformed));
    }

    #[test]
    fn a_configured_hive_must_match() {
        let tok = mint(&signing_key(1), &valid_claims(NOW));
        assert!(verifier(Some("acme")).verify(&tok, at(NOW)).is_ok());
        assert_eq!(
            verifier(Some("other")).verify(&tok, at(NOW)),
            Err(Denial::WrongHive)
        );
    }

    #[test]
    fn an_unknown_key_asks_for_a_refresh() {
        let store = KeyStore::fixed(KeySet::from_keys([signing_key(1).public()]));
        let v = RunTokenVerifier::new(Arc::clone(&store), None);
        let tok = mint(&signing_key(2), &valid_claims(NOW));
        assert_eq!(v.verify(&tok, at(NOW)), Err(Denial::UnknownKey));
        // `notify_one` stores a permit: the refresher wakes once.
        let waited = futures_now(&store);
        assert!(waited);
    }

    /// Whether a refresh request is pending (a stored `Notify` permit).
    fn futures_now(store: &KeyStore) -> bool {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            tokio::time::timeout(Duration::from_millis(50), store.wait_for_refresh_request())
                .await
                .is_ok()
        })
    }

    /// A token minted by `aidanwoods.dev/go-paseto` (the library the Keeper
    /// signs with), claims shaped like hiveD's plus `aud` and `onBehalfOf`.
    /// Keeps the Rust verifier honest about the wire format.
    #[test]
    fn verifies_a_token_minted_by_go_paseto() {
        const PUBLIC_KEY_HEX: &str =
            "1582154d31bd765e171880836f65386a73fe07b5e404a64ceef491552197f757";
        const TOKEN: &str = "v4.public.eyJhZ2VudCI6IndyaXRlciIsImFnZW50VmVyc2lvbiI6InYzIiwiYXR0ZW1wdCI6MSwiYXVkIjoicm91dGVkIiwiY29sb255IjoicmVzZWFyY2giLCJleHAiOiIyMDI3LTAxLTE1VDA5OjAwOjAwWiIsImhpdmUiOiJhY21lIiwiaWF0IjoiMjAyNy0wMS0xNVQwODowMDowMFoiLCJpc3MiOiJoaXZlZC1rZWVwZXIiLCJuYmYiOiIyMDI3LTAxLTE1VDA4OjAwOjAwWiIsIm9uQmVoYWxmT2YiOiJ1c2VyLTciLCJvbkJlaGFsZk9mSXNzIjoiaHR0cHM6Ly9pZHAuZXhhbXBsZSIsInJ1biI6InJ1bi0xIiwic3ViIjoicnVuLTEiLCJ1c2UiOiJydW4ifZyKb4DLLB6J7Z78aAcSxfpk-8zDc19CNuiYCLK6ixfDzUiCEw2sNfbnPhTdpTUrgTGc5GUo96GEXgPrn70ioAc.eyJraWQiOiJrLWFkZTJlYjQ3ZWQzMTdiNTgifQ";
        // 2027-01-15T08:00:00Z, valid for an hour.
        let issued = 1_800_000_000_i64;
        let store = KeyStore::fixed(KeySet::parse(PUBLIC_KEY_HEX).unwrap());
        let v = RunTokenVerifier::new(store, Some("acme".into()));
        let got = v.verify(TOKEN, at(issued + 60)).unwrap();
        assert_eq!(
            (got.hive.as_str(), got.colony.as_str(), got.run.as_str()),
            ("acme", "research", "run-1")
        );
        assert_eq!(got.agent_version.as_deref(), Some("v3"));
        assert_eq!(got.on_behalf_of.unwrap().subject, "user-7");
        assert_eq!(
            v.verify(TOKEN, at(issued + 3600 + 61)),
            Err(Denial::Expired)
        );
    }

    #[test]
    fn denial_text_never_contains_the_token() {
        let tok = mint(&signing_key(2), &valid_claims(NOW));
        let d = verifier(None).verify(&tok, at(NOW)).unwrap_err();
        assert!(!format!("{d} {d:?}").contains(&tok[10..30]));
    }
}
