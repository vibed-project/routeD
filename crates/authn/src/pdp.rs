// SPDX-License-Identifier: Apache-2.0
//! Client for a central policy decision point over the `OpenID` `AuthZEN`
//! Authorization API 1.0 (ADR-0030).
//!
//! One batch call per request asks whether the caller may use each model tier
//! the policy could pick (`POST <base>/access/v1/evaluations`, semantics
//! `execute_all`). The answer is reduced to the set of tiers to remove. Nothing
//! here can add a tier, and anything other than a well-formed answer is a
//! denial of every tier asked about: the client fails closed.
//!
//! What is sent: identifiers from the verified Run token, the tier names and
//! the requested model alias. Never prompt content, never the token.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::runtoken::Person;

const EVALUATIONS_PATH: &str = "/access/v1/evaluations";
const MAX_RESPONSE_BYTES: u64 = 1 << 20;
const MAX_REASON_CHARS: usize = 200;
const MAX_CACHE_ENTRIES: usize = 4096;

/// How the PDP is reached.
#[derive(Clone)]
pub struct PdpConfig {
    /// Base URL of the PDP, without the `/access/v1/...` path.
    pub base_url: String,
    /// Longest wait for an answer. No answer in time is a denial.
    pub timeout: Duration,
    /// How long an answer is reused. Zero disables caching.
    pub cache_ttl: Duration,
    /// Bearer credential routeD presents to the PDP.
    pub credential: Option<String>,
}

impl fmt::Debug for PdpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PdpConfig")
            .field("base_url", &self.base_url)
            .field("timeout", &self.timeout)
            .field("cache_ttl", &self.cache_ttl)
            .field(
                "credential",
                &self.credential.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// The caller, taken from a verified Run token and nowhere else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PdpSubject {
    /// Hive.
    pub hive: String,
    /// Colony.
    pub colony: String,
    /// Run.
    pub run: String,
    /// Run attempt.
    pub attempt: u32,
    /// Agent, when the token names one.
    pub agent: Option<String>,
    /// Agent version, when the token names one.
    pub agent_version: Option<String>,
    /// The person the Run acts for.
    pub on_behalf_of: Option<Person>,
}

/// What to ask.
#[derive(Clone, Copy, Debug)]
pub struct PdpQuery<'a> {
    /// The caller.
    pub subject: &'a PdpSubject,
    /// Tiers the policy could pick (sorted, unique).
    pub tiers: &'a [String],
    /// The `model` alias of the request.
    pub requested_model: &'a str,
    /// The request path.
    pub path: &'a str,
}

/// The PDP's verdict, reduced to what routeD can act on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PdpAnswer {
    /// Tiers to remove.
    pub denied: Vec<String>,
    /// The first denial's reason, sanitised.
    pub reason: Option<String>,
    /// Whether this came from the cache.
    pub cached: bool,
}

/// Why no usable answer was obtained. Every one is a denial.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PdpError {
    /// Connection failure or timeout.
    #[error("the PDP could not be reached in time")]
    Unavailable,
    /// The PDP answered with an error status.
    #[error("the PDP answered with an error status")]
    Status,
    /// The answer is not a well-formed `AuthZEN` evaluations response.
    #[error("the PDP answer is malformed")]
    Malformed,
}

impl PdpError {
    /// Stable label for logs and the decision record.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::Status => "error-status",
            Self::Malformed => "malformed-answer",
        }
    }
}

/// One HTTP exchange; replaceable in tests.
pub trait Transport: Send + Sync {
    /// POST `body` as JSON to `url` and return the response body.
    ///
    /// # Errors
    /// [`PdpError::Unavailable`] or [`PdpError::Status`].
    fn post(&self, url: &str, body: &str, bearer: Option<&str>) -> Result<String, PdpError>;
}

struct UreqTransport {
    agent: ureq::Agent,
}

/// ring, like the rest of routeD: two rustls providers in one process leave
/// rustls without a default.
#[allow(deprecated)]
fn tls() -> ureq::tls::TlsConfig {
    ureq::tls::TlsConfig::builder()
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .build()
}

impl Transport for UreqTransport {
    fn post(&self, url: &str, body: &str, bearer: Option<&str>) -> Result<String, PdpError> {
        use std::io::Read as _;
        let mut req = self
            .agent
            .post(url)
            .header("content-type", "application/json")
            .header("accept", "application/json");
        if let Some(b) = bearer {
            req = req.header("authorization", &format!("Bearer {b}"));
        }
        let resp = req.send(body).map_err(|e| match e {
            ureq::Error::StatusCode(_) => PdpError::Status,
            _ => PdpError::Unavailable,
        })?;
        let mut out = String::new();
        resp.into_body()
            .into_reader()
            .take(MAX_RESPONSE_BYTES)
            .read_to_string(&mut out)
            .map_err(|_| PdpError::Unavailable)?;
        Ok(out)
    }
}

/// The PDP client with its decision cache.
pub struct PdpClient {
    url: String,
    bearer: Option<String>,
    cache_ttl: Duration,
    transport: Box<dyn Transport>,
    cache: Mutex<HashMap<String, (Instant, PdpAnswer)>>,
}

impl PdpClient {
    /// A client for `cfg`.
    ///
    /// # Errors
    /// When the base URL is not `http://` or `https://`.
    pub fn new(cfg: PdpConfig) -> Result<Self, String> {
        let agent = ureq::Agent::config_builder()
            .tls_config(tls())
            .timeout_global(Some(cfg.timeout))
            .build()
            .new_agent();
        Self::with_transport(cfg, Box::new(UreqTransport { agent }))
    }

    /// A client over a given transport (tests).
    ///
    /// # Errors
    /// When the base URL is not `http://` or `https://`.
    pub fn with_transport(cfg: PdpConfig, transport: Box<dyn Transport>) -> Result<Self, String> {
        let base = cfg.base_url.trim_end_matches('/');
        if !(base.starts_with("http://") || base.starts_with("https://")) || base.len() < 9 {
            return Err("the PDP URL must start with http:// or https://".into());
        }
        Ok(Self {
            url: format!("{base}{EVALUATIONS_PATH}"),
            bearer: cfg.credential,
            cache_ttl: cfg.cache_ttl,
            transport,
            cache: Mutex::new(HashMap::new()),
        })
    }

    /// Ask the PDP, or answer from the cache. Blocking: call from
    /// `spawn_blocking`.
    ///
    /// # Errors
    /// [`PdpError`] when there is no usable answer. Errors are not cached.
    pub fn evaluate(&self, q: &PdpQuery<'_>) -> Result<PdpAnswer, PdpError> {
        let body = build_request(q).to_string();
        let key = hex::encode(Sha256::digest(body.as_bytes()));
        if let Some(hit) = self.cached(&key) {
            return Ok(hit);
        }
        let text = self
            .transport
            .post(&self.url, &body, self.bearer.as_deref())?;
        let answer = parse_response(&text, q.tiers)?;
        self.store(key, &answer);
        Ok(answer)
    }

    fn cached(&self, key: &str) -> Option<PdpAnswer> {
        if self.cache_ttl.is_zero() {
            return None;
        }
        let cache = self.cache.lock().ok()?;
        let (at, answer) = cache.get(key)?;
        (at.elapsed() < self.cache_ttl).then(|| PdpAnswer {
            cached: true,
            ..answer.clone()
        })
    }

    fn store(&self, key: String, answer: &PdpAnswer) {
        if self.cache_ttl.is_zero() {
            return;
        }
        let Ok(mut cache) = self.cache.lock() else {
            return;
        };
        if cache.len() >= MAX_CACHE_ENTRIES {
            let ttl = self.cache_ttl;
            cache.retain(|_, (at, _)| at.elapsed() < ttl);
            if cache.len() >= MAX_CACHE_ENTRIES {
                cache.clear();
            }
        }
        cache.insert(key, (Instant::now(), answer.clone()));
    }

    /// Number of cached answers (tests).
    #[must_use]
    pub fn cache_len(&self) -> usize {
        self.cache.lock().map_or(0, |c| c.len())
    }
}

fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

/// The `AuthZEN` batch request for `q`: one subject and action, one evaluation
/// per tier.
#[must_use]
pub fn build_request(q: &PdpQuery<'_>) -> Value {
    let s = q.subject;
    let mut props = json!({
        "hive": s.hive, "colony": s.colony, "run": s.run, "attempt": s.attempt,
    });
    if let Some(a) = &s.agent {
        props["agent"] = json!(a);
    }
    if let Some(v) = &s.agent_version {
        props["agentVersion"] = json!(v);
    }
    if let Some(p) = &s.on_behalf_of {
        props["onBehalfOf"] = json!({ "iss": p.issuer, "sub": p.subject });
    }
    let evaluations: Vec<Value> = q
        .tiers
        .iter()
        .map(|t| json!({ "resource": { "type": "model_tier", "id": t } }))
        .collect();
    json!({
        "subject": {
            "type": "run",
            "id": format!("{}/{}/{}", s.hive, s.colony, s.run),
            "properties": props,
        },
        "action": { "name": "use" },
        "context": {
            "service": "routed",
            "path": q.path,
            "requestedModel": clean(q.requested_model, 128),
        },
        "options": { "evaluations_semantic": "execute_all" },
        "evaluations": evaluations,
    })
}

/// A reason in `AuthZEN`'s shape: a string, or an object of language to string.
fn reason_text(v: &Value) -> Option<String> {
    let raw = match v {
        Value::String(s) => Some(s.as_str()),
        Value::Object(m) => m.values().find_map(Value::as_str),
        _ => None,
    }?;
    let s = clean(raw, MAX_REASON_CHARS);
    (!s.is_empty()).then_some(s)
}

/// Reduce an evaluations response to the tiers to remove. The response must
/// hold exactly one boolean `decision` per tier asked, in order.
///
/// # Errors
/// [`PdpError::Malformed`] for anything else.
pub fn parse_response(text: &str, tiers: &[String]) -> Result<PdpAnswer, PdpError> {
    let v: Value = serde_json::from_str(text).map_err(|_| PdpError::Malformed)?;
    let evals = v
        .get("evaluations")
        .and_then(Value::as_array)
        .ok_or(PdpError::Malformed)?;
    if evals.len() != tiers.len() {
        return Err(PdpError::Malformed);
    }
    let mut denied = Vec::new();
    let mut reason = None;
    for (tier, e) in tiers.iter().zip(evals) {
        let allowed = e
            .get("decision")
            .and_then(Value::as_bool)
            .ok_or(PdpError::Malformed)?;
        if !allowed {
            denied.push(tier.clone());
            if reason.is_none() {
                reason = e.get("context").and_then(|c| {
                    ["reason_user", "reason_admin", "reason"]
                        .iter()
                        .find_map(|k| c.get(k).and_then(reason_text))
                });
            }
        }
    }
    Ok(PdpAnswer {
        denied,
        reason,
        cached: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    type Seen = Arc<Mutex<(String, Option<String>)>>;

    struct Fake {
        reply: Mutex<Result<String, PdpError>>,
        calls: Arc<AtomicUsize>,
        last: Seen,
    }
    impl Transport for Fake {
        fn post(&self, _u: &str, body: &str, bearer: Option<&str>) -> Result<String, PdpError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            *self.last.lock().unwrap() = (body.to_owned(), bearer.map(str::to_owned));
            self.reply.lock().unwrap().clone()
        }
    }

    fn subject() -> PdpSubject {
        PdpSubject {
            hive: "acme".into(),
            colony: "research".into(),
            run: "run-1".into(),
            attempt: 2,
            agent: Some("writer".into()),
            agent_version: None,
            on_behalf_of: Some(Person {
                issuer: "https://idp.example".into(),
                subject: "user-7".into(),
            }),
        }
    }

    fn tiers() -> Vec<String> {
        vec!["eu-small".into(), "us-large".into()]
    }

    fn client(reply: Result<String, PdpError>, ttl: u64) -> (PdpClient, Arc<AtomicUsize>, Seen) {
        let calls = Arc::new(AtomicUsize::new(0));
        let last = Arc::new(Mutex::new((String::new(), None)));
        let c = PdpClient::with_transport(
            PdpConfig {
                base_url: "https://pdp.example/".into(),
                timeout: Duration::from_secs(1),
                cache_ttl: Duration::from_millis(ttl),
                credential: Some("pdp-secret".into()),
            },
            Box::new(Fake {
                reply: Mutex::new(reply),
                calls: Arc::clone(&calls),
                last: Arc::clone(&last),
            }),
        )
        .unwrap();
        (c, calls, last)
    }

    fn ask(c: &PdpClient) -> Result<PdpAnswer, PdpError> {
        let t = tiers();
        c.evaluate(&PdpQuery {
            subject: &subject(),
            tiers: &t,
            requested_model: "auto",
            path: "/v1/chat/completions",
        })
    }

    const ALLOW_DENY: &str = r#"{"evaluations":[{"decision":true},{"decision":false,"context":{"reason_user":{"en":"not cleared for us-large"}}}]}"#;

    #[test]
    fn request_is_a_batch_with_identifiers_only() {
        let (c, _, last) = client(Ok(ALLOW_DENY.into()), 0);
        ask(&c).unwrap();
        let (body, bearer) = last.lock().unwrap().clone();
        assert_eq!(bearer.as_deref(), Some("pdp-secret"));
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["subject"]["id"], "acme/research/run-1");
        assert_eq!(v["subject"]["properties"]["onBehalfOf"]["sub"], "user-7");
        assert_eq!(v["action"]["name"], "use");
        assert_eq!(v["options"]["evaluations_semantic"], "execute_all");
        assert_eq!(v["evaluations"][1]["resource"]["id"], "us-large");
        assert!(!body.contains("pdp-secret"));
    }

    #[test]
    fn denials_are_extracted_in_order_with_a_reason() {
        let (c, _, _) = client(Ok(ALLOW_DENY.into()), 0);
        let a = ask(&c).unwrap();
        assert_eq!(a.denied, vec!["us-large".to_owned()]);
        assert_eq!(a.reason.as_deref(), Some("not cleared for us-large"));
        assert!(!a.cached);
    }

    #[test]
    fn everything_but_a_well_formed_answer_is_an_error() {
        for bad in [
            "",
            "not json",
            "{}",
            r#"{"decision":true}"#,
            r#"{"evaluations":[{"decision":true}]}"#,
            r#"{"evaluations":[{"decision":true},{"decision":true},{"decision":true}]}"#,
            r#"{"evaluations":[{"decision":true},{"decision":"true"}]}"#,
            r#"{"evaluations":[{"decision":true},{}]}"#,
            r#"{"evaluations":[{"decision":true},null]}"#,
        ] {
            let (c, _, _) = client(Ok(bad.into()), 0);
            assert_eq!(ask(&c), Err(PdpError::Malformed), "{bad}");
        }
    }

    #[test]
    fn transport_errors_pass_through_and_are_not_cached() {
        for e in [PdpError::Unavailable, PdpError::Status] {
            let (c, calls, _) = client(Err(e), 60_000);
            assert_eq!(ask(&c), Err(e));
            assert_eq!(ask(&c), Err(e));
            assert_eq!(calls.load(Ordering::SeqCst), 2);
            assert_eq!(c.cache_len(), 0);
        }
    }

    #[test]
    fn answers_are_cached_for_the_ttl_only() {
        let (c, calls, _) = client(Ok(ALLOW_DENY.into()), 60);
        assert!(!ask(&c).unwrap().cached);
        let second = ask(&c).unwrap();
        assert!(second.cached);
        assert_eq!(second.denied, vec!["us-large".to_owned()]);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        std::thread::sleep(Duration::from_millis(80));
        assert!(!ask(&c).unwrap().cached);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_different_request_is_a_different_cache_entry() {
        let (c, calls, _) = client(Ok(ALLOW_DENY.into()), 60_000);
        ask(&c).unwrap();
        let mut s = subject();
        s.run = "run-2".into();
        let t = tiers();
        c.evaluate(&PdpQuery {
            subject: &s,
            tiers: &t,
            requested_model: "auto",
            path: "/v1/chat/completions",
        })
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(c.cache_len(), 2);
    }

    #[test]
    fn zero_ttl_never_caches() {
        let (c, calls, _) = client(Ok(ALLOW_DENY.into()), 0);
        ask(&c).unwrap();
        ask(&c).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(c.cache_len(), 0);
    }

    #[test]
    fn reasons_are_sanitised_and_capped() {
        let long = "x".repeat(500);
        let body = format!(
            r#"{{"evaluations":[{{"decision":false,"context":{{"reason":"a\u0007b\nc{long}"}}}},{{"decision":true}}]}}"#
        );
        let a = parse_response(&body, &tiers()).unwrap();
        let r = a.reason.unwrap();
        assert!(r.starts_with("abc"));
        assert_eq!(r.chars().count(), 200);
    }

    #[test]
    fn url_scheme_is_checked_and_debug_hides_the_credential() {
        let cfg = |u: &str| PdpConfig {
            base_url: u.into(),
            timeout: Duration::from_secs(1),
            cache_ttl: Duration::ZERO,
            credential: Some("pdp-secret".into()),
        };
        assert!(PdpClient::new(cfg("ftp://x")).is_err());
        assert!(PdpClient::new(cfg("pdp.example")).is_err());
        assert!(PdpClient::new(cfg("http://pdp.example:8080")).is_ok());
        assert!(!format!("{:?}", cfg("http://p")).contains("pdp-secret"));
    }
}
