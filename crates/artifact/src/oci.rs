// SPDX-License-Identifier: Apache-2.0
//! OCI registry artifact pull by manifest digest (ADR-0019).
//!
//! Trust chain: the URI pins the manifest digest; the fetched manifest bytes
//! must hash to it; the layer blob must hash to the digest the now-trusted
//! manifest names. Tags are never accepted. Multi-layer images are rejected:
//! a routeD model artifact is a single-layer OCI artifact.
//!
//! Auth: on 401 the registry's `WWW-Authenticate` challenge is answered:
//! Bearer via a token request, Basic directly. Credentials come from the
//! `ROUTED_REGISTRY_AUTH_FILE` Docker config when it has an entry for the
//! host (ADR-0023); otherwise the token request is anonymous, which covers
//! public GHCR / Docker Hub. Credentials are never sent over plain HTTP
//! except to loopback, and never forwarded on redirects.
//! Transport is HTTPS except for localhost registries (tests, kind).

use std::io::Read as _;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::auth::Credentials;
use crate::{FetchError, MAX_ARTIFACT_BYTES};

const MANIFEST_ACCEPT: &str = "application/vnd.oci.image.manifest.v1+json, \
     application/vnd.docker.distribution.manifest.v2+json";

/// `registry/repository` split out of an `oci://` location.
struct Reference {
    base: String,
    /// `host[:port]`, the key registry credentials are looked up by.
    host: String,
    repository: String,
}

/// Loopback registries are the only ones reached over plain HTTP (ADR-0019).
fn is_loopback(host: &str) -> bool {
    host.starts_with("localhost") || host.starts_with("127.0.0.1") || host.starts_with("[::1]")
}

fn parse_location(uri: &str, location: &str) -> Result<Reference, FetchError> {
    let rest = location.trim_start_matches("oci://");
    let (host, repository) = rest.split_once('/').ok_or_else(|| FetchError::InvalidUri {
        uri: uri.to_owned(),
        reason: "oci:// needs <registry>/<repository>".to_owned(),
    })?;
    if repository.is_empty() {
        return Err(FetchError::InvalidUri {
            uri: uri.to_owned(),
            reason: "empty repository".to_owned(),
        });
    }
    let scheme = if is_loopback(host) { "http" } else { "https" };
    Ok(Reference {
        base: format!("{scheme}://{host}"),
        host: host.to_owned(),
        repository: repository.to_owned(),
    })
}

/// Per-pull HTTP and authentication state (ADR-0023).
struct Session {
    agent: ureq::Agent,
    /// Registry host, for diagnostics only.
    host: String,
    creds: Option<Credentials>,
    /// `Authorization` header value once a challenge has been answered.
    authorization: Option<String>,
}

impl Session {
    fn new(host: &str, creds: Option<Credentials>) -> Self {
        let agent = ureq::Agent::config_builder()
            // Status codes are handled here, so the 401 challenge is readable.
            .http_status_as_error(false)
            // Never forward credentials or tokens on redirects (blob
            // downloads commonly redirect to object storage).
            .redirect_auth_headers(ureq::config::RedirectAuthHeaders::Never)
            .tls_config(crate::ureq_tls())
            .build()
            .new_agent();
        Self {
            agent,
            host: host.to_owned(),
            creds,
            authorization: None,
        }
    }
}

/// GET with the session's authorization; on the first 401, answer the
/// registry's challenge and retry once.
fn get(uri: &str, url: &str, accept: &str, session: &mut Session) -> Result<Vec<u8>, FetchError> {
    let fetch_err = |reason: String| FetchError::Fetch {
        uri: uri.to_owned(),
        reason,
    };
    for attempt in 0..2 {
        let mut req = session.agent.get(url).header("accept", accept);
        if let Some(a) = session.authorization.as_deref() {
            req = req.header("authorization", a);
        }
        let response = req.call().map_err(|e| fetch_err(e.to_string()))?;
        let status = response.status().as_u16();
        if status == 401 && attempt == 0 && session.authorization.is_none() {
            let challenge = response
                .headers()
                .get("www-authenticate")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_owned();
            session.authorization = Some(answer_challenge(uri, &challenge, session)?);
            continue;
        }
        if status == 401 || status == 403 {
            let who = if session.creds.is_some() {
                "the configured credentials"
            } else {
                "anonymous access"
            };
            return Err(fetch_err(format!(
                "registry {} refused {who} (http status: {status})",
                session.host
            )));
        }
        if !(200..300).contains(&status) {
            return Err(fetch_err(format!("{url}: http status: {status}")));
        }
        let mut body = Vec::new();
        response
            .into_body()
            .into_reader()
            .take(MAX_ARTIFACT_BYTES)
            .read_to_end(&mut body)
            .map_err(|e| fetch_err(e.to_string()))?;
        return Ok(body);
    }
    Err(fetch_err("authentication did not converge".to_owned()))
}

/// The `Authorization` header value answering a `WWW-Authenticate` challenge.
fn answer_challenge(uri: &str, challenge: &str, session: &Session) -> Result<String, FetchError> {
    let fetch_err = |reason: String| FetchError::Fetch {
        uri: uri.to_owned(),
        reason,
    };
    let scheme = challenge.split_whitespace().next().unwrap_or_default();
    if scheme.eq_ignore_ascii_case("basic") {
        return session
            .creds
            .as_ref()
            .map(Credentials::basic_header)
            .ok_or_else(|| {
                fetch_err(format!(
                    "registry {} requires credentials and none are configured for it (ROUTED_REGISTRY_AUTH_FILE, ADR-0023)",
                    session.host
                ))
            });
    }
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(fetch_err(format!(
            "401 without a Basic or Bearer challenge: {challenge:?}"
        )));
    }
    bearer_token(uri, challenge, session).map(|t| format!("Bearer {t}"))
}

/// `Bearer realm="...",service="...",scope="..."` -> token, requested with
/// HTTP Basic credentials when the session has them (else anonymously).
fn bearer_token(uri: &str, challenge: &str, session: &Session) -> Result<String, FetchError> {
    let fetch_err = |reason: String| FetchError::Fetch {
        uri: uri.to_owned(),
        reason,
    };
    let field = |name: &str| {
        challenge
            .split([',', ' '])
            .find_map(|part| part.strip_prefix(&format!("{name}=")))
            .map(|v| v.trim_matches('"').to_owned())
    };
    let realm = field("realm").ok_or_else(|| {
        fetch_err(format!(
            "401 without a Bearer realm challenge: {challenge:?}"
        ))
    })?;
    let mut url = realm.clone();
    let mut sep = '?';
    for key in ["service", "scope"] {
        if let Some(v) = field(key) {
            url.push(sep);
            url.push_str(key);
            url.push('=');
            url.push_str(&urlencode(&v));
            sep = '&';
        }
    }
    let mut req = session.agent.get(&url);
    if let Some(creds) = &session.creds {
        // Credentials only travel over TLS, except to loopback (ADR-0023).
        let realm_host = realm
            .strip_prefix("http://")
            .map(|rest| rest.split('/').next().unwrap_or_default());
        if let Some(host) = realm_host {
            if !is_loopback(host) {
                return Err(fetch_err(format!(
                    "registry {} names a plain-http token realm; credentials are only sent over https",
                    session.host
                )));
            }
        }
        req = req.header("authorization", &creds.basic_header());
    }
    let response = req.call().map_err(|e| fetch_err(e.to_string()))?;
    let status = response.status().as_u16();
    if status == 401 || status == 403 {
        let who = if session.creds.is_some() {
            "the configured credentials"
        } else {
            "an anonymous token request"
        };
        return Err(fetch_err(format!(
            "token service for registry {} refused {who} (http status: {status})",
            session.host
        )));
    }
    if !(200..300).contains(&status) {
        return Err(fetch_err(format!("token request: http status: {status}")));
    }
    let body = response
        .into_body()
        .read_to_string()
        .map_err(|e| fetch_err(e.to_string()))?;
    let v: serde_json::Value = serde_json::from_str(&body)
        .map_err(|_| fetch_err("token endpoint returned invalid JSON".to_owned()))?;
    v.get("token")
        .or_else(|| v.get("access_token"))
        .and_then(|t| t.as_str())
        .map(ToOwned::to_owned)
        .ok_or_else(|| fetch_err("token endpoint returned no token".to_owned()))
}

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                use std::fmt::Write as _;
                let _ = write!(out, "%{b:02X}");
            }
        }
    }
    out
}

/// Pull the single artifact layer named by the pinned manifest into `dest`.
pub(crate) fn fetch_verified(
    uri: &str,
    location: &str,
    manifest_digest_hex: &str,
    dest: &Path,
    cache_dir: &Path,
    cosign: Option<&crate::cosign::CosignVerifier>,
    registry_auth: Option<&Path>,
) -> Result<(), FetchError> {
    let fetch_err = |reason: String| FetchError::Fetch {
        uri: uri.to_owned(),
        reason,
    };
    let r = parse_location(uri, location)?;
    // Read on every pull so rotated Secrets apply without a restart; a
    // configured but broken file fails the pull (ADR-0023).
    let creds = match registry_auth {
        Some(path) => crate::auth::lookup(path, &r.host).map_err(&fetch_err)?,
        None => None,
    };
    let mut session = Session::new(&r.host, creds);

    // 1. Manifest by digest, verified against the pin.
    let manifest_url = format!(
        "{}/v2/{}/manifests/sha256:{manifest_digest_hex}",
        r.base, r.repository
    );
    let manifest_bytes = get(uri, &manifest_url, MANIFEST_ACCEPT, &mut session)?;
    let actual = hex::encode(Sha256::digest(&manifest_bytes));
    if actual != manifest_digest_hex {
        return Err(FetchError::DigestMismatch {
            uri: uri.to_owned(),
            expected: manifest_digest_hex.to_owned(),
            actual,
        });
    }

    // 1b. When a cosign trust root is configured, the pinned manifest must
    // carry a valid signature before any artifact bytes are fetched
    // (ADR-0022). The signature manifest is fetched by its well-known tag;
    // its integrity comes from the signatures themselves, not the tag.
    if let Some(verifier) = cosign {
        let sig_tag = crate::cosign::CosignVerifier::sig_tag(manifest_digest_hex);
        let sig_url = format!("{}/v2/{}/manifests/{sig_tag}", r.base, r.repository);
        let sig_manifest_bytes =
            get(uri, &sig_url, MANIFEST_ACCEPT, &mut session).map_err(|e| {
                FetchError::SignatureVerification {
                    uri: uri.to_owned(),
                    reason: format!("signature manifest {sig_tag} not fetchable: {e}"),
                }
            })?;
        let sig_manifest: serde_json::Value =
            serde_json::from_slice(&sig_manifest_bytes).map_err(|e| {
                FetchError::SignatureVerification {
                    uri: uri.to_owned(),
                    reason: format!("signature manifest is not JSON: {e}"),
                }
            })?;
        let base = r.base.clone();
        let repository = r.repository.clone();
        let mut fetch_blob = |digest: &str| -> Result<Vec<u8>, FetchError> {
            let hex_digest = digest.strip_prefix("sha256:").ok_or_else(|| {
                fetch_err(format!("signature payload digest {digest:?} is not sha256"))
            })?;
            let blob_url = format!("{base}/v2/{repository}/blobs/{digest}");
            let blob = get(uri, &blob_url, "application/octet-stream", &mut session)?;
            let actual = hex::encode(Sha256::digest(&blob));
            if actual != hex_digest {
                return Err(FetchError::DigestMismatch {
                    uri: uri.to_owned(),
                    expected: hex_digest.to_owned(),
                    actual,
                });
            }
            Ok(blob)
        };
        verifier.verify(uri, manifest_digest_hex, &sig_manifest, &mut fetch_blob)?;
        tracing::info!(uri, "cosign signature verified");
    }

    // 2. The single layer the trusted manifest names.
    let manifest: serde_json::Value =
        serde_json::from_slice(&manifest_bytes).map_err(|e| fetch_err(e.to_string()))?;
    let layers = manifest
        .get("layers")
        .and_then(|l| l.as_array())
        .ok_or_else(|| fetch_err("manifest has no layers".to_owned()))?;
    if layers.len() != 1 {
        return Err(fetch_err(format!(
            "expected a single-layer artifact, found {} layers (ADR-0019)",
            layers.len()
        )));
    }
    let layer_digest = layers[0]
        .get("digest")
        .and_then(|d| d.as_str())
        .and_then(|d| d.strip_prefix("sha256:"))
        .ok_or_else(|| fetch_err("layer has no sha256 digest".to_owned()))?
        .to_owned();

    // 3. The blob, verified against the layer digest.
    let blob_url = format!("{}/v2/{}/blobs/sha256:{layer_digest}", r.base, r.repository);
    let blob = get(uri, &blob_url, "application/octet-stream", &mut session)?;
    let actual = hex::encode(Sha256::digest(&blob));
    if actual != layer_digest {
        return Err(FetchError::DigestMismatch {
            uri: uri.to_owned(),
            expected: layer_digest,
            actual,
        });
    }

    let dir = dest.parent().unwrap_or(cache_dir);
    let io_err = |path: &Path| {
        let path = path.to_owned();
        move |source: std::io::Error| FetchError::Io { path, source }
    };
    std::fs::create_dir_all(dir).map_err(io_err(dir))?;
    let tmp = dest.with_extension(format!("tmp.{}", std::process::id()));
    std::fs::write(&tmp, &blob).map_err(io_err(&tmp))?;
    std::fs::rename(&tmp, dest).map_err(io_err(dest))?;
    // Record the layer digest so cache hits can re-verify the file content
    // (the cache key is the manifest digest, which the file does not hash to).
    std::fs::write(dest.with_extension("layer"), &layer_digest).map_err(io_err(dest))?;
    tracing::info!(uri, bytes = blob.len(), path = %dest.display(), "oci artifact pulled and verified");
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn credentials_are_never_sent_to_a_plain_http_realm() {
        let session = Session::new(
            "registry.example",
            Some(Credentials::for_tests("user", "hunter2")),
        );
        let err = bearer_token(
            "oci://registry.example/m@sha256:x",
            r#"Bearer realm="http://auth.example/token",service="reg""#,
            &session,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("only sent over https"), "{err}");
        assert!(!err.contains("hunter2"), "{err}");
    }

    #[test]
    fn unknown_challenge_schemes_are_rejected() {
        let session = Session::new("registry.example", None);
        let err = answer_challenge("oci://x/m@sha256:x", "Negotiate", &session)
            .unwrap_err()
            .to_string();
        assert!(err.contains("Basic or Bearer"), "{err}");
    }
}
