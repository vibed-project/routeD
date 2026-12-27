// SPDX-License-Identifier: Apache-2.0
//! The Keeper's public keys: parsing, the live set, and fetching.
//!
//! hiveD names a key `k-` plus the first 8 bytes of the SHA-256 of its public
//! key, in hex, and carries that name in every token's footer. routeD derives
//! the name itself and never trusts one a key list advertises.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::Notify;

/// A key set could not be read.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// Not hex, not 32 bytes, or not a curve point.
    #[error("invalid public key: {0}")]
    InvalidKey(&'static str),
    /// The JSON document is not `{"keys":[{"public_key_hex":...}]}`.
    #[error("invalid key set document: {0}")]
    InvalidDocument(String),
    /// No key at all: an empty set would deny everything.
    #[error("the key set is empty")]
    Empty,
    /// The fetch failed.
    #[error("fetching keys failed: {0}")]
    Fetch(String),
    /// A key file could not be read.
    #[error("reading {path}: {source}")]
    Io {
        /// The file.
        path: String,
        /// The cause.
        source: std::io::Error,
    },
}

/// An Ed25519 public key (32 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey([u8; 32]);

impl PublicKey {
    /// From raw bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The raw bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The key name hiveD derives from a public key.
#[must_use]
pub fn key_id(key: &PublicKey) -> String {
    let sum = Sha256::digest(key.as_bytes());
    format!("k-{}", hex::encode(&sum[..8]))
}

fn parse_hex_key(s: &str) -> Result<PublicKey, KeyError> {
    let bytes = hex::decode(s.trim()).map_err(|_| KeyError::InvalidKey("not hex"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| KeyError::InvalidKey("not 32 bytes"))?;
    Ok(PublicKey(arr))
}

/// An immutable set of trusted keys by name.
#[derive(Clone, Debug, Default)]
pub struct KeySet {
    keys: BTreeMap<String, PublicKey>,
}

impl KeySet {
    /// Build from keys.
    #[must_use]
    pub fn from_keys(keys: impl IntoIterator<Item = PublicKey>) -> Self {
        Self {
            keys: keys.into_iter().map(|k| (key_id(&k), k)).collect(),
        }
    }

    /// Parse either the Keeper's `/.well-known/hived-keys.json`
    /// (`{"keys":[{"kid":..., "public_key_hex":...}]}`) or the plain file
    /// format of `HIVED_TRUSTED_KEYS_FILE`: one hex public key per line, blank
    /// lines and `#` comments ignored.
    ///
    /// # Errors
    /// A malformed document or key, or no key at all.
    pub fn parse(text: &str) -> Result<Self, KeyError> {
        #[derive(Deserialize)]
        struct Doc {
            keys: Vec<Entry>,
        }
        #[derive(Deserialize)]
        struct Entry {
            public_key_hex: String,
        }
        let keys: Vec<PublicKey> = if text.trim_start().starts_with('{') {
            let doc: Doc =
                serde_json::from_str(text).map_err(|e| KeyError::InvalidDocument(e.to_string()))?;
            doc.keys
                .iter()
                .map(|e| parse_hex_key(&e.public_key_hex))
                .collect::<Result<_, _>>()?
        } else {
            text.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(parse_hex_key)
                .collect::<Result<_, _>>()?
        };
        if keys.is_empty() {
            return Err(KeyError::Empty);
        }
        Ok(Self::from_keys(keys))
    }

    /// Look a key up by the name in a token's footer.
    #[must_use]
    pub fn get(&self, kid: &str) -> Option<&PublicKey> {
        self.keys.get(kid)
    }

    /// Number of keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether the set has no key.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Union of two sets.
    #[must_use]
    pub fn merged(mut self, other: &Self) -> Self {
        self.keys
            .extend(other.keys.iter().map(|(k, v)| (k.clone(), *v)));
        self
    }
}

/// Where keys come from. Both may be set; the live set is their union.
#[derive(Clone, Debug, Default)]
pub struct KeySources {
    /// A file in either format of [`KeySet::parse`], re-read on every refresh
    /// so a mounted `ConfigMap` can rotate keys without a restart.
    pub file: Option<std::path::PathBuf>,
    /// The Keeper's `/.well-known/hived-keys.json`.
    pub url: Option<String>,
}

impl KeySources {
    /// Read every configured source once.
    ///
    /// # Errors
    /// The first source that cannot be read or parsed. A set with a failing
    /// source is never partially applied.
    pub fn load(&self) -> Result<KeySet, KeyError> {
        let mut set = KeySet::default();
        if let Some(path) = &self.file {
            let text = std::fs::read_to_string(path).map_err(|source| KeyError::Io {
                path: path.display().to_string(),
                source,
            })?;
            set = set.merged(&KeySet::parse(&text)?);
        }
        if let Some(url) = &self.url {
            set = set.merged(&fetch(url)?);
        }
        if set.is_empty() {
            return Err(KeyError::Empty);
        }
        Ok(set)
    }
}

/// Largest key document read.
const MAX_KEY_DOC_BYTES: u64 = 1 << 20;
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// ring, like the rest of routeD: two rustls providers in one process leave
/// rustls without a default.
#[allow(deprecated)]
fn tls() -> ureq::tls::TlsConfig {
    ureq::tls::TlsConfig::builder()
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .build()
}

fn fetch(url: &str) -> Result<KeySet, KeyError> {
    use std::io::Read as _;
    let agent = ureq::Agent::config_builder()
        .tls_config(tls())
        .timeout_global(Some(FETCH_TIMEOUT))
        .build()
        .new_agent();
    let resp = agent
        .get(url)
        .call()
        .map_err(|e| KeyError::Fetch(e.to_string()))?;
    let mut body = String::new();
    resp.into_body()
        .into_reader()
        .take(MAX_KEY_DOC_BYTES)
        .read_to_string(&mut body)
        .map_err(|e| KeyError::Fetch(e.to_string()))?;
    KeySet::parse(&body)
}

/// The live key set, shared between the request path and the refresher.
pub struct KeyStore {
    current: RwLock<Arc<KeySet>>,
    sources: KeySources,
    refresh_wanted: Notify,
}

impl KeyStore {
    /// A store holding a fixed set and no sources (tests, static configuration).
    #[must_use]
    pub fn fixed(set: KeySet) -> Arc<Self> {
        Arc::new(Self {
            current: RwLock::new(Arc::new(set)),
            sources: KeySources::default(),
            refresh_wanted: Notify::new(),
        })
    }

    /// Load the sources once. Startup fails when they cannot be read: a router
    /// that was asked to verify tokens must not start without keys.
    ///
    /// # Errors
    /// See [`KeySources::load`].
    pub fn load(sources: KeySources) -> Result<Arc<Self>, KeyError> {
        let set = sources.load()?;
        Ok(Arc::new(Self {
            current: RwLock::new(Arc::new(set)),
            sources,
            refresh_wanted: Notify::new(),
        }))
    }

    /// The current set.
    #[must_use]
    pub fn current(&self) -> Arc<KeySet> {
        match self.current.read() {
            Ok(g) => Arc::clone(&g),
            Err(p) => Arc::clone(&p.into_inner()),
        }
    }

    /// Ask the refresher for an early fetch (a token named a key we lack).
    pub fn request_refresh(&self) {
        self.refresh_wanted.notify_one();
    }

    /// Resolve once a refresh has been requested (tests).
    #[cfg(test)]
    pub(crate) async fn wait_for_refresh_request(&self) {
        self.refresh_wanted.notified().await;
    }

    /// Re-read the sources. On failure the previous set stays in force: keys
    /// are never dropped because a fetch failed.
    ///
    /// # Errors
    /// See [`KeySources::load`].
    pub fn refresh(&self) -> Result<usize, KeyError> {
        let set = self.sources.load()?;
        let n = set.len();
        match self.current.write() {
            Ok(mut g) => *g = Arc::new(set),
            Err(p) => *p.into_inner() = Arc::new(set),
        }
        Ok(n)
    }

    /// Refresh every `interval`, and sooner (at most once per `min_gap`) when a
    /// request asked. Runs until the task is dropped.
    pub async fn run_refresher(self: Arc<Self>, interval: Duration, min_gap: Duration) {
        if self.sources.file.is_none() && self.sources.url.is_none() {
            return;
        }
        loop {
            tokio::select! {
                () = tokio::time::sleep(interval) => {}
                () = self.refresh_wanted.notified() => {}
            }
            let store = Arc::clone(&self);
            match tokio::task::spawn_blocking(move || store.refresh()).await {
                Ok(Ok(n)) => tracing::debug!(keys = n, "run-token keys refreshed"),
                Ok(Err(e)) => {
                    tracing::warn!(error = %e, "run-token key refresh failed; keeping the previous set");
                }
                Err(e) => tracing::warn!(error = %e, "run-token key refresh task failed"),
            }
            tokio::time::sleep(min_gap).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paseto::TestKey;

    fn vk(seed: u8) -> PublicKey {
        TestKey::from_seed(seed).public()
    }
    fn hex_of(k: &PublicKey) -> String {
        hex::encode(k.as_bytes())
    }

    #[test]
    fn key_id_is_derived_not_advertised() {
        let k = vk(1);
        let doc = format!(
            r#"{{"keys":[{{"kid":"liar","public_key_hex":"{}"}}]}}"#,
            hex_of(&k)
        );
        let set = KeySet::parse(&doc).unwrap();
        assert!(set.get("liar").is_none());
        assert!(set.get(&key_id(&k)).is_some());
        assert!(key_id(&k).starts_with("k-"));
        assert_eq!(key_id(&k).len(), 2 + 16);
    }

    #[test]
    fn plain_file_format_skips_comments() {
        let text = format!(
            "# current\n{}\n\n  # previous\n{}\n",
            hex_of(&vk(1)),
            hex_of(&vk(2))
        );
        assert_eq!(KeySet::parse(&text).unwrap().len(), 2);
    }

    #[test]
    fn bad_input_is_refused() {
        assert!(matches!(KeySet::parse(""), Err(KeyError::Empty)));
        assert!(matches!(
            KeySet::parse("# only a comment"),
            Err(KeyError::Empty)
        ));
        assert!(matches!(KeySet::parse("zz"), Err(KeyError::InvalidKey(_))));
        assert!(matches!(
            KeySet::parse("abcd"),
            Err(KeyError::InvalidKey(_))
        ));
        assert!(matches!(
            KeySet::parse("{\"keys\":1}"),
            Err(KeyError::InvalidDocument(_))
        ));
        assert!(matches!(
            KeySet::parse(r#"{"keys":[]}"#),
            Err(KeyError::Empty)
        ));
    }

    #[test]
    fn a_failed_refresh_keeps_the_previous_keys() {
        let dir = std::env::temp_dir().join(format!("routed-authn-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("keys");
        std::fs::write(&file, hex_of(&vk(1))).unwrap();
        let store = KeyStore::load(KeySources {
            file: Some(file.clone()),
            url: None,
        })
        .unwrap();
        assert!(store.current().get(&key_id(&vk(1))).is_some());
        std::fs::write(&file, "garbage").unwrap();
        assert!(store.refresh().is_err());
        assert!(store.current().get(&key_id(&vk(1))).is_some());
        std::fs::write(&file, hex_of(&vk(2))).unwrap();
        assert_eq!(store.refresh().unwrap(), 1);
        assert!(store.current().get(&key_id(&vk(1))).is_none());
        assert!(store.current().get(&key_id(&vk(2))).is_some());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn startup_without_keys_fails() {
        let err = KeyStore::load(KeySources {
            file: Some("/nonexistent/routed-keys".into()),
            url: None,
        });
        assert!(matches!(err, Err(KeyError::Io { .. })));
        assert!(matches!(
            KeyStore::load(KeySources::default()),
            Err(KeyError::Empty)
        ));
    }
}
