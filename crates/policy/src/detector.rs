// SPDX-License-Identifier: Apache-2.0
//! Compile `RouterProfile.spec.security` detectors (ADR-0027).

use routed_api::v1alpha1::{ArtifactType, DetectorSpec, PiiEntity};
use routed_snapshot::CompiledDetector;

use crate::CompileReport;

/// Which detector a spec configures.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Pii,
    Injection,
}

const PREFIXES: [&str; 6] = ["B-", "I-", "E-", "S-", "L-", "U-"];

fn entity(name: &str) -> Option<PiiEntity> {
    serde_json::from_value(serde_json::Value::String(name.to_owned())).ok()
}

/// Resolve one PII label to its entity (`None` = outside). `Err` names the
/// problem.
fn resolve_pii_label(label: &str) -> Result<Option<PiiEntity>, String> {
    let target = match label.split_once('=') {
        Some((_, mapped)) => mapped.trim(),
        None => PREFIXES
            .iter()
            .find_map(|p| label.strip_prefix(p))
            .unwrap_or(label),
    };
    if target == "O" {
        return Ok(None);
    }
    entity(target).map(Some).ok_or_else(|| {
        format!(
            "label `{label}` names no known PII entity; map it with `=` (for example `B-PER=PERSON`, or `B-ORG=O` to ignore it)"
        )
    })
}

/// Compile a detector, reporting why it is not loaded when it is not.
pub(crate) fn compile(
    report: &mut CompileReport,
    profile: &str,
    kind: Kind,
    spec: Option<&DetectorSpec>,
) -> Option<CompiledDetector> {
    let spec = spec?;
    let field = match kind {
        Kind::Pii => "spec.security.piiDetector",
        Kind::Injection => "spec.security.injectionDetector",
    };
    let warn = |report: &mut CompileReport, sub: &str, msg: &str| {
        report.warn("RouterProfile", profile, &format!("{field}{sub}"), msg);
    };
    match spec.type_ {
        ArtifactType::Heuristic | ArtifactType::Stub => return None,
        ArtifactType::Http => {
            warn(
                report,
                ".type",
                "type: http is not supported for detectors and is ignored; the heuristics still run",
            );
            return None;
        }
        ArtifactType::Onnx => {}
    }
    if !(8..=8192).contains(&spec.max_sequence_length) {
        report.error(
            "RouterProfile",
            profile,
            &format!("{field}.maxSequenceLength"),
            "must be between 8 and 8192",
        );
    }
    let Some(uri) = spec.uri.clone() else {
        warn(
            report,
            ".uri",
            "no model uri; the detector is not loaded and the heuristics still run",
        );
        return None;
    };
    let Some(tokenizer_uri) = spec.tokenizer_uri.clone() else {
        // Objects written before ADR-0027 had no tokenizer and were ignored;
        // keep them working rather than failing the router on upgrade.
        warn(
            report,
            ".tokenizerUri",
            "no tokenizer uri; the detector model is not loaded (ADR-0027) and the heuristics still run",
        );
        return None;
    };
    let mut label_entities = Vec::new();
    match kind {
        Kind::Pii => {
            if spec.labels.is_empty() {
                report.error(
                    "RouterProfile",
                    profile,
                    &format!("{field}.labels"),
                    "a PII detector needs its output labels in index order",
                );
                return None;
            }
            let mut ok = true;
            for (i, label) in spec.labels.iter().enumerate() {
                match resolve_pii_label(label) {
                    Ok(e) => label_entities.push(e),
                    Err(msg) => {
                        ok = false;
                        report.error(
                            "RouterProfile",
                            profile,
                            &format!("{field}.labels[{i}]"),
                            msg,
                        );
                    }
                }
            }
            if ok && label_entities.iter().all(Option::is_none) {
                report.error(
                    "RouterProfile",
                    profile,
                    &format!("{field}.labels"),
                    "no label maps to a PII entity, so the detector could never find anything",
                );
                return None;
            }
            if !ok {
                return None;
            }
        }
        Kind::Injection => {
            let hits = spec
                .labels
                .iter()
                .filter(|l| l.eq_ignore_ascii_case("INJECTION"))
                .count();
            if !spec.labels.is_empty() && hits != 1 {
                report.error(
                    "RouterProfile",
                    profile,
                    &format!("{field}.labels"),
                    "exactly one label must be `INJECTION` (or leave labels empty for a model with an `injection` output)",
                );
                return None;
            }
        }
    }
    Some(CompiledDetector {
        uri,
        tokenizer_uri,
        labels: spec.labels.clone(),
        label_entities,
        max_sequence_length: spec.max_sequence_length,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pii_labels_resolve() {
        assert_eq!(resolve_pii_label("O"), Ok(None));
        assert_eq!(resolve_pii_label("B-PERSON"), Ok(Some(PiiEntity::Person)));
        assert_eq!(
            resolve_pii_label("I-CREDIT_CARD"),
            Ok(Some(PiiEntity::CreditCard))
        );
        assert_eq!(resolve_pii_label("EMAIL"), Ok(Some(PiiEntity::Email)));
        assert_eq!(
            resolve_pii_label("B-PER=PERSON"),
            Ok(Some(PiiEntity::Person))
        );
        assert_eq!(resolve_pii_label("B-ORG=O"), Ok(None));
        assert!(resolve_pii_label("B-PER").is_err());
        assert!(resolve_pii_label("B-PER=NAME").is_err());
    }
}
