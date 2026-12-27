// SPDX-License-Identifier: Apache-2.0
//! Authorizing callers by SPIFFE ID (ADR-0029).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::SystemTime;

use http::{HeaderMap, header};
use routed_ingress_inline::authn::{AuthDecision, Authenticator, Identity, Peer, Scope};

use crate::id::SpiffeId;
use crate::workload::{SpiffeError, SpiffeSource};

/// The audience a JWT-SVID must name to be accepted here.
pub const JWT_AUDIENCE: &str = "routed";

/// Lets in callers whose SPIFFE ID is on an exact-match allowlist.
///
/// The ID comes from the connection's verified client certificate (the
/// [`Peer`], set by the TLS accept path) or, on the decision API only, from a
/// JWT-SVID in `Authorization: Bearer`. It is never read from a header the
/// caller chose. On the forwarded model API `Authorization` belongs to the
/// gateway or a Run token (ADR-0028), so only the certificate counts there:
/// the SVID authenticates the hop, the Run token says for whom.
pub struct SpiffeAuthenticator {
    source: Arc<SpiffeSource>,
    allowed: BTreeSet<SpiffeId>,
}

impl SpiffeAuthenticator {
    /// Build with the allowed IDs, each of which must be valid and in the trust
    /// domain.
    ///
    /// # Errors
    /// [`SpiffeError::NoAllowedIds`] for an empty list, [`SpiffeError::AllowedId`]
    /// for a bad entry.
    pub fn new(
        source: Arc<SpiffeSource>,
        allowed: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> Result<Arc<Self>, SpiffeError> {
        let mut set = BTreeSet::new();
        for raw in allowed {
            let raw = raw.as_ref().trim();
            if raw.is_empty() {
                continue;
            }
            let id = SpiffeId::parse(raw).map_err(|e| SpiffeError::AllowedId {
                id: raw.to_owned(),
                reason: e.to_string(),
            })?;
            if id.trust_domain() != source.trust_domain() {
                return Err(SpiffeError::AllowedId {
                    id: raw.to_owned(),
                    reason: format!("not in trust domain {}", source.trust_domain()),
                });
            }
            set.insert(id);
        }
        if set.is_empty() {
            return Err(SpiffeError::NoAllowedIds);
        }
        Ok(Arc::new(Self {
            source,
            allowed: set,
        }))
    }

    fn admit(&self, id: &SpiffeId) -> AuthDecision {
        if self.allowed.contains(id) {
            AuthDecision::Allow(Identity {
                subject: id.to_string(),
                spiffe_id: Some(id.to_string()),
                ..Identity::default()
            })
        } else {
            AuthDecision::Deny {
                status: 403,
                reason: "the SPIFFE ID is not allowed".into(),
            }
        }
    }

    /// [`Authenticator::authenticate_peer`] as of `now`.
    #[must_use]
    pub fn check(
        &self,
        headers: &HeaderMap,
        peer: &Peer,
        scope: Scope,
        now: SystemTime,
    ) -> AuthDecision {
        if let Some(id) = peer.spiffe_id.as_deref() {
            return match SpiffeId::parse(id) {
                Ok(id) => self.admit(&id),
                Err(_) => deny("the peer certificate carries no valid SPIFFE ID"),
            };
        }
        if scope == Scope::Decision {
            if let Some(token) = bearer(headers) {
                return match self.source.jwt_bundles().verify(
                    token,
                    JWT_AUDIENCE,
                    self.source.trust_domain(),
                    now,
                ) {
                    Ok(id) => self.admit(&id),
                    Err(e) => deny(&e.to_string()),
                };
            }
        }
        deny("a SPIFFE identity is required")
    }
}

fn deny(reason: &str) -> AuthDecision {
    AuthDecision::Deny {
        status: 401,
        reason: reason.to_owned(),
    }
}

/// The single `Authorization: Bearer` token, if there is exactly one.
fn bearer(headers: &HeaderMap) -> Option<&str> {
    let mut all = headers.get_all(header::AUTHORIZATION).iter();
    let (Some(v), None) = (all.next(), all.next()) else {
        return None;
    };
    let (scheme, token) = v.to_str().ok()?.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty()).then(|| token.trim())
}

impl Authenticator for SpiffeAuthenticator {
    fn authenticate(&self, headers: &HeaderMap) -> AuthDecision {
        self.authenticate_peer(headers, &Peer::default(), Scope::Decision)
    }
    fn authenticate_peer(&self, headers: &HeaderMap, peer: &Peer, scope: Scope) -> AuthDecision {
        self.check(headers, peer, scope, SystemTime::now())
    }
    fn name(&self) -> &'static str {
        "spiffe"
    }
}
