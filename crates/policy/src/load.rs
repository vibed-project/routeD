// SPDX-License-Identifier: Apache-2.0
//! Parse multi-document YAML / JSON into typed routeD resources.

use routed_api::v1alpha1::{DataClass, ModelTier, RouterProfile, RoutingPolicy, api_version};
use serde::Deserialize;

use crate::CompileInput;

/// Any routeD resource.
#[derive(Clone, Debug)]
pub enum Resource {
    /// A `ModelTier`.
    ModelTier(Box<ModelTier>),
    /// A `DataClass`.
    DataClass(Box<DataClass>),
    /// A `RoutingPolicy`.
    RoutingPolicy(Box<RoutingPolicy>),
    /// A `RouterProfile`.
    RouterProfile(Box<RouterProfile>),
}

/// Parse error.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    /// YAML syntax error. The parser reports the line and column; documents
    /// are not separated yet, so there is no index.
    #[error("{0}")]
    Syntax(String),
    /// Schema error: the document parsed but is not a valid resource.
    #[error("document {index}: {source}")]
    Yaml {
        /// Zero-based document index within the input.
        index: usize,
        /// Underlying error.
        #[source]
        source: serde_json::Error,
    },
    /// Unknown `apiVersion` / `kind`.
    #[error("document {index}: unsupported {api_version} {kind}")]
    Unsupported {
        /// Zero-based document index within the input.
        index: usize,
        /// `apiVersion` seen.
        api_version: String,
        /// `kind` seen.
        kind: String,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Head {
    api_version: String,
    kind: String,
}

/// Parser options. Documents go through an untyped value, so scalar
/// resolution must match the YAML 1.2 core schema that the previous parser
/// (`serde_yaml_ng`) used: `yes` / `on` / `no` stay strings, and so do
/// `0755` and `1_000`. The defaults keep the parse budget, alias-expansion
/// limits and the duplicate-key error.
fn options() -> serde_saphyr::Options {
    let mut o = serde_saphyr::Options::default();
    o.strict_booleans = true;
    o.leading_zero_numbers_as_strings = true;
    o.allow_numeric_underscores = false;
    o
}

/// Parse all documents in a YAML stream (a single JSON document also works).
///
/// Empty documents are skipped. `List` kinds are not supported.
///
/// Each document is parsed into a JSON value first (YAML 1.2 core schema:
/// only `true` / `false` are booleans), then into the typed resource, so
/// YAML and JSON input go through the same schema checks.
///
/// # Errors
/// On the first malformed or unsupported document.
pub fn parse_documents(text: &str) -> Result<Vec<Resource>, LoadError> {
    let docs: Vec<serde_json::Value> = serde_saphyr::from_multiple_with_options(text, options())
        .map_err(|e| LoadError::Syntax(e.to_string()))?;
    let mut out = Vec::new();
    for (index, value) in docs.into_iter().enumerate() {
        if value.is_null() {
            continue;
        }
        let head: Head = serde_json::from_value(value.clone())
            .map_err(|source| LoadError::Yaml { index, source })?;
        if head.api_version != api_version() {
            return Err(LoadError::Unsupported {
                index,
                api_version: head.api_version,
                kind: head.kind,
            });
        }
        let parse = |source| LoadError::Yaml { index, source };
        let res = match head.kind.as_str() {
            "ModelTier" => {
                Resource::ModelTier(Box::new(serde_json::from_value(value).map_err(parse)?))
            }
            "DataClass" => {
                Resource::DataClass(Box::new(serde_json::from_value(value).map_err(parse)?))
            }
            "RoutingPolicy" => {
                Resource::RoutingPolicy(Box::new(serde_json::from_value(value).map_err(parse)?))
            }
            "RouterProfile" => {
                Resource::RouterProfile(Box::new(serde_json::from_value(value).map_err(parse)?))
            }
            _ => {
                return Err(LoadError::Unsupported {
                    index,
                    api_version: head.api_version,
                    kind: head.kind,
                });
            }
        };
        out.push(res);
    }
    Ok(out)
}

/// Group parsed resources into a [`CompileInput`].
#[must_use]
pub fn into_input(resources: Vec<Resource>) -> CompileInput {
    let mut input = CompileInput::default();
    for r in resources {
        match r {
            Resource::ModelTier(t) => input.tiers.push(*t),
            Resource::DataClass(d) => input.data_classes.push(*d),
            Resource::RoutingPolicy(p) => input.policies.push(*p),
            Resource::RouterProfile(p) => input.profiles.push(*p),
        }
    }
    input
}
