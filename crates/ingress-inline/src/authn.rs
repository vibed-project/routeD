// SPDX-License-Identifier: Apache-2.0
//! Pluggable caller authentication for the decision APIs (ADR-0020).
//!
//! The router itself is credential-agnostic: the default [`AllowAll`]
//! authenticator preserves the historical behaviour (every caller is
//! anonymous and allowed). Deployments that need to authenticate callers of
//! `/v1/decide` and `/v1/feedback` plug an implementation in via
//! [`crate::AppState::with_authenticator`]. An authenticator can only deny a
//! request or attach an identity — it cannot alter the decision itself.

use std::sync::Arc;
use std::time::SystemTime;

use axum::http::{HeaderMap, header};
use routed_authn::{Denial, RunTokenVerifier};
use routed_decision::Caller;

/// The authenticated caller, as established by an [`Authenticator`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Identity {
    /// Stable subject identifier (empty for anonymous).
    pub subject: String,
    /// Group / role memberships, verbatim from the credential source.
    pub groups: Vec<String>,
    /// The hive, Colony and Run behind a verified Run token (ADR-0028).
    pub caller: Option<Caller>,
    /// The full verified Run-token claims (the PDP subject, ADR-0030).
    pub claims: Option<Box<routed_authn::RunClaims>>,
    /// The caller's SPIFFE ID, from a verified X.509-SVID or JWT-SVID (ADR-0029).
    pub spiffe_id: Option<String>,
}

impl Identity {
    /// The anonymous identity used by [`AllowAll`].
    #[must_use]
    pub fn anonymous() -> Self {
        Self::default()
    }
}

/// Facts the transport established about the connection a request arrived on.
///
/// Inserted as a request extension by a TLS accept path (ADR-0029); never
/// built from request headers, so a caller cannot choose it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Peer {
    /// SPIFFE ID of the peer's verified X.509-SVID, if it presented one.
    pub spiffe_id: Option<String>,
}

/// Which surface a request is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// `/v1/decide` and `/v1/feedback`.
    Decision,
    /// The forwarded model API, where `Authorization` belongs to the gateway
    /// (or to a Run token), not to routeD.
    Forwarding,
}

/// Outcome of authenticating one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthDecision {
    /// The request proceeds with this identity.
    Allow(Identity),
    /// The request is rejected before any classification or decision work.
    Deny {
        /// HTTP status to return (401 or 403).
        status: u16,
        /// Short machine-readable reason; never echoes credential material.
        reason: String,
    },
}

/// Authenticates callers of the decision APIs from request headers.
///
/// Implementations must be cheap per call (cache upstream key material) and
/// must never log or propagate credential values.
pub trait Authenticator: Send + Sync {
    /// Authenticate one request from its headers.
    fn authenticate(&self, headers: &HeaderMap) -> AuthDecision;
    /// Authenticate with what the transport knows about the connection too.
    /// The default ignores it, so existing implementations are unchanged.
    fn authenticate_peer(&self, headers: &HeaderMap, _peer: &Peer, _scope: Scope) -> AuthDecision {
        self.authenticate(headers)
    }
    /// Implementation name for logs and diagnostics.
    fn name(&self) -> &'static str;
    /// Whether the credential is the request's `Authorization` header, which
    /// routeD then keeps from the gateway behind it.
    fn consumes_authorization(&self) -> bool {
        false
    }
}

/// Default authenticator: every caller is anonymous and allowed.
pub struct AllowAll;

impl Authenticator for AllowAll {
    fn authenticate(&self, _headers: &HeaderMap) -> AuthDecision {
        AuthDecision::Allow(Identity::anonymous())
    }
    fn name(&self) -> &'static str {
        "allow-all"
    }
}

/// Requires a hiveD Run token for the forwarding path (ADR-0028).
///
/// The token is `Authorization: Bearer <PASETO v4.public>`, signed by the
/// Keeper, with `aud: routed`. Verification is offline against the configured
/// key set. Every failure is a 401; the reason names the class of failure and
/// never echoes the credential.
pub struct RunTokenAuthenticator {
    verifier: RunTokenVerifier,
}

impl RunTokenAuthenticator {
    /// Wrap a verifier.
    #[must_use]
    pub fn new(verifier: RunTokenVerifier) -> Arc<Self> {
        Arc::new(Self { verifier })
    }

    /// Verify the bearer token in `headers` as of `now`.
    ///
    /// # Errors
    /// The reason the request is refused.
    pub fn check(&self, headers: &HeaderMap, now: SystemTime) -> Result<Identity, Denial> {
        let token = bearer_token(headers)?;
        let claims = self.verifier.verify(token, now)?;
        Ok(Identity {
            subject: format!("run:{}/{}/{}", claims.hive, claims.colony, claims.run),
            groups: Vec::new(),
            claims: Some(Box::new(claims.clone())),
            caller: Some(Caller {
                hive: claims.hive,
                colony: claims.colony,
                run: claims.run,
                attempt: claims.attempt,
                agent: claims.agent,
            }),
            spiffe_id: None,
        })
    }
}

impl Authenticator for RunTokenAuthenticator {
    fn authenticate(&self, headers: &HeaderMap) -> AuthDecision {
        match self.check(headers, SystemTime::now()) {
            Ok(identity) => AuthDecision::Allow(identity),
            Err(denial) => AuthDecision::Deny {
                status: 401,
                reason: denial.to_string(),
            },
        }
    }
    fn name(&self) -> &'static str {
        "run-token"
    }
    fn consumes_authorization(&self) -> bool {
        true
    }
}

/// The bearer token of a request: exactly one `Authorization` header with the
/// `Bearer` scheme (case-insensitive).
fn bearer_token(headers: &HeaderMap) -> Result<&str, Denial> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return Err(if headers.contains_key(header::AUTHORIZATION) {
            Denial::Malformed
        } else {
            Denial::Missing
        });
    };
    let value = value.to_str().map_err(|_| Denial::Malformed)?;
    let (scheme, token) = value.split_once(' ').ok_or(Denial::Malformed)?;
    let token = token.trim();
    if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() {
        return Err(Denial::Malformed);
    }
    Ok(token)
}
