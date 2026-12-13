// SPDX-License-Identifier: Apache-2.0
//! Registry credentials for `oci://` pulls (ADR-0023).
//!
//! Reads a Docker config JSON file (`{"auths": {"<registry>": {...}}}`), the
//! format `docker login` / `podman login` write and the `.dockerconfigjson`
//! key of a `kubernetes.io/dockerconfigjson` Secret holds. Only inline
//! `auth` or `username` + `password` entries are supported; credential
//! helpers are never executed.
//!
//! Nothing in this module logs or formats a secret: errors name the host and
//! the file path only, and [`Credentials`] redacts itself in `Debug`.

use std::path::Path;

use base64ct::{Base64, Encoding as _};

/// Username and password for one registry host.
pub(crate) struct Credentials {
    username: String,
    password: String,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Credentials(<redacted>)")
    }
}

impl Credentials {
    #[cfg(test)]
    pub(crate) fn for_tests(username: &str, password: &str) -> Self {
        Self {
            username: username.to_owned(),
            password: password.to_owned(),
        }
    }

    /// `Basic <base64(user:password)>` header value.
    pub(crate) fn basic_header(&self) -> String {
        let raw = format!("{}:{}", self.username, self.password);
        format!("Basic {}", Base64::encode_string(raw.as_bytes()))
    }
}

/// `https://ghcr.io/v1/` -> `ghcr.io`; `registry:5000` stays as is.
fn normalise_key(key: &str) -> String {
    let no_scheme = key
        .strip_prefix("https://")
        .or_else(|| key.strip_prefix("http://"))
        .unwrap_or(key);
    no_scheme
        .split('/')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
}

/// Hosts a config key may be stored under for `host`. Docker Hub's
/// credentials live under its legacy `index.docker.io` key.
fn candidate_keys(host: &str) -> Vec<String> {
    let host = host.to_ascii_lowercase();
    if matches!(
        host.as_str(),
        "docker.io" | "registry-1.docker.io" | "index.docker.io"
    ) {
        vec![host, "index.docker.io".to_owned(), "docker.io".to_owned()]
    } else {
        vec![host]
    }
}

/// Look up credentials for `host` (`name[:port]`) in the Docker config at
/// `path`.
///
/// `Ok(None)` means the file has no entry for the host, so the pull stays
/// anonymous. Every other problem with a configured file is an error, so a
/// broken configuration fails closed instead of silently going anonymous.
///
/// # Errors
/// A reason naming the file and host (never a secret) when the file cannot
/// be read or parsed, or the host's entry is unusable.
pub(crate) fn lookup(path: &Path, host: &str) -> Result<Option<Credentials>, String> {
    let file = path.display();
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("registry auth file {file} is unreadable: {e}"))?;
    let config: serde_json::Value = serde_json::from_str(&text)
        .map_err(|_| format!("registry auth file {file} is not valid JSON"))?;
    let candidates = candidate_keys(host);

    let auths = config.get("auths").and_then(serde_json::Value::as_object);
    let entry = auths.and_then(|auths| {
        candidates.iter().find_map(|wanted| {
            auths
                .iter()
                .find(|(key, _)| normalise_key(key) == *wanted)
                .map(|(_, v)| v)
        })
    });

    let Some(entry) = entry else {
        // No inline entry. A helper configured for this host would mean the
        // operator expected credentials here; say so instead of going
        // anonymous and failing later with a bare 401.
        let helpers = config
            .get("credHelpers")
            .and_then(serde_json::Value::as_object);
        if helpers.is_some_and(|h| h.keys().any(|k| candidates.contains(&normalise_key(k)))) {
            return Err(format!(
                "registry auth file {file} delegates {host} to credHelpers, which routeD does not run (ADR-0023); store inline credentials"
            ));
        }
        if config.get("credsStore").is_some() {
            tracing::debug!(host, file = %file, "no inline registry credentials; credsStore is not used (ADR-0023)");
        }
        return Ok(None);
    };

    let field = |name: &str| entry.get(name).and_then(serde_json::Value::as_str);
    if let (Some(username), Some(password)) = (field("username"), field("password")) {
        if !username.is_empty() {
            return Ok(Some(Credentials {
                username: username.to_owned(),
                password: password.to_owned(),
            }));
        }
    }
    if let Some(auth) = field("auth").filter(|a| !a.is_empty()) {
        let decoded = Base64::decode_vec(auth.trim())
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .ok_or_else(|| {
                format!("registry auth file {file}: the auth field for {host} is not base64 user:password")
            })?;
        let (username, password) = decoded.split_once(':').ok_or_else(|| {
            format!(
                "registry auth file {file}: the auth field for {host} is not base64 user:password"
            )
        })?;
        return Ok(Some(Credentials {
            username: username.to_owned(),
            password: password.to_owned(),
        }));
    }
    for unsupported in ["identitytoken", "registrytoken"] {
        if field(unsupported).is_some() {
            return Err(format!(
                "registry auth file {file}: the entry for {host} only has {unsupported}, which is not supported (ADR-0023); use username and password"
            ));
        }
    }
    Err(format!(
        "registry auth file {file}: the entry for {host} has no auth or username/password"
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn write(name: &str, content: &str) -> std::path::PathBuf {
        let path =
            std::env::temp_dir().join(format!("routed-regauth-{name}-{}.json", std::process::id()));
        std::fs::write(&path, content).unwrap();
        path
    }

    #[test]
    fn finds_auth_and_username_password_entries() {
        // "user:pass" and "bot:s3cr:et" (a password may contain ':').
        let p = write(
            "ok",
            r#"{"auths":{
                "https://ghcr.io/v1/":{"auth":"dXNlcjpwYXNz"},
                "registry.example:5000":{"username":"u","password":"p"},
                "https://index.docker.io/v1/":{"auth":"Ym90OnMzY3I6ZXQ="}
            }}"#,
        );
        let c = lookup(&p, "ghcr.io").unwrap().unwrap();
        assert_eq!(c.basic_header(), "Basic dXNlcjpwYXNz");
        let c = lookup(&p, "registry.example:5000").unwrap().unwrap();
        assert_eq!(
            c.basic_header(),
            format!("Basic {}", Base64::encode_string(b"u:p"))
        );
        let c = lookup(&p, "registry-1.docker.io").unwrap().unwrap();
        assert_eq!(c.password, "s3cr:et");
        // The port is part of the host: no entry means anonymous.
        assert!(lookup(&p, "registry.example").unwrap().is_none());
        assert!(lookup(&p, "quay.io").unwrap().is_none());
        std::fs::remove_file(p).ok();
    }

    #[test]
    fn broken_or_unsupported_configuration_fails_closed() {
        let missing = std::env::temp_dir().join("routed-regauth-does-not-exist.json");
        assert!(
            lookup(&missing, "ghcr.io")
                .unwrap_err()
                .contains("unreadable")
        );

        let p = write("bad", "{not json");
        assert!(
            lookup(&p, "ghcr.io")
                .unwrap_err()
                .contains("not valid JSON")
        );

        std::fs::write(
            &p,
            r#"{"auths":{"myacr.azurecr.io":{"identitytoken":"x"},"ghcr.io":{"auth":"%%%"}},
               "credHelpers":{"123.dkr.ecr.eu-central-1.amazonaws.com":"ecr-login"}}"#,
        )
        .unwrap();
        assert!(
            lookup(&p, "myacr.azurecr.io")
                .unwrap_err()
                .contains("identitytoken")
        );
        assert!(lookup(&p, "ghcr.io").unwrap_err().contains("not base64"));
        assert!(
            lookup(&p, "123.dkr.ecr.eu-central-1.amazonaws.com")
                .unwrap_err()
                .contains("credHelpers")
        );
        std::fs::remove_file(p).ok();
    }

    #[test]
    fn secrets_never_reach_debug_or_errors() {
        let p = write(
            "secret",
            r#"{"auths":{"ghcr.io":{"username":"u","password":"hunter2"}}}"#,
        );
        let c = lookup(&p, "ghcr.io").unwrap().unwrap();
        assert!(!format!("{c:?}").contains("hunter2"));
        std::fs::write(
            &p,
            r#"{"auths":{"ghcr.io":{"auth":"hunter2-not-base64!"}}}"#,
        )
        .unwrap();
        assert!(!lookup(&p, "ghcr.io").unwrap_err().contains("hunter2"));
        std::fs::remove_file(p).ok();
    }
}
