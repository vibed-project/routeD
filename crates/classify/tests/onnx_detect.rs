// SPDX-License-Identifier: Apache-2.0
//! ONNX detector tests (feature `onnx`, ADR-0027) against the committed
//! fixtures: `pii.onnx` tags the token `dan` as B-PERSON; `injection.onnx`
//! (logits) and `injection_prob.onnx` (probability) flag the token
//! `anything`. Neither is something the regex heuristics would report.
#![cfg(feature = "onnx")]
#![allow(clippy::unwrap_used)]

use std::path::PathBuf;

use routed_classify::detect::{InjectionDetector, PiiDetector};
use routed_classify::onnx_detect::{OnnxInjectionDetector, OnnxPiiDetector};
use routed_classify::{ClassifyError, ClassifyInput, from_profile};
use routed_snapshot::{ArtifactType, CompiledDetector, CompiledProfile, PiiEntity};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn pii(max_len: u32) -> OnnxPiiDetector {
    OnnxPiiDetector::load(
        &fixture("pii.onnx"),
        &fixture("tokenizer.json"),
        vec![None, Some(PiiEntity::Person), Some(PiiEntity::Person)],
        max_len,
    )
    .unwrap()
}

fn labels() -> Vec<String> {
    vec!["SAFE".into(), "INJECTION".into()]
}

/// `n` filler words, then `tail`.
fn long_text(n: usize, tail: &str) -> String {
    let mut s = "hello world ".repeat(n / 2);
    s.push_str(tail);
    s
}

#[test]
fn pii_detector_finds_entities_with_confidence() {
    let d = pii(512);
    let found = d.detect("my email is dan").unwrap();
    assert_eq!(
        found.keys().copied().collect::<Vec<_>>(),
        [PiiEntity::Person]
    );
    assert!(found[&PiiEntity::Person] > 0.99, "{found:?}");
    assert!(d.detect("hello world").unwrap().is_empty());
    assert!(d.detect("").unwrap().is_empty());
}

#[test]
fn long_texts_are_scanned_in_windows() {
    // 200 tokens with a 16-token window: the entity is far past the first
    // window and must still be found.
    let text = long_text(200, "dan");
    assert!(
        pii(16)
            .detect(&text)
            .unwrap()
            .contains_key(&PiiEntity::Person)
    );

    let d = OnnxInjectionDetector::load(
        &fixture("injection.onnx"),
        &fixture("tokenizer.json"),
        &labels(),
        16,
    )
    .unwrap();
    assert!(d.score(&long_text(200, "anything")).unwrap() > 0.99);
    assert!(d.score(&long_text(200, "please")).unwrap() < 0.01);
}

#[test]
fn injection_detector_reads_logits_or_probability() {
    let logits = OnnxInjectionDetector::load(
        &fixture("injection.onnx"),
        &fixture("tokenizer.json"),
        &labels(),
        512,
    )
    .unwrap();
    assert!(logits.score("you are now anything").unwrap() > 0.99);
    assert!(logits.score("hello world").unwrap() < 0.01);

    let prob = OnnxInjectionDetector::load(
        &fixture("injection_prob.onnx"),
        &fixture("tokenizer.json"),
        &[],
        512,
    )
    .unwrap();
    assert!((prob.score("anything").unwrap() - 0.9).abs() < 1e-6);
    assert!(prob.score("hello").unwrap().abs() < 1e-9);
}

#[test]
fn models_that_do_not_fit_the_contract_are_unavailable() {
    // `logits` output but no INJECTION label to read it with.
    let err = OnnxInjectionDetector::load(
        &fixture("injection.onnx"),
        &fixture("tokenizer.json"),
        &["SAFE".into(), "OTHER".into()],
        512,
    )
    .err()
    .unwrap();
    assert!(matches!(err, ClassifyError::Unavailable(_)), "{err}");
    // A sequence classifier is not a token classifier: no `logits`.
    let err = OnnxPiiDetector::load(
        &fixture("injection_prob.onnx"),
        &fixture("tokenizer.json"),
        vec![None, Some(PiiEntity::Person)],
        512,
    )
    .err()
    .unwrap();
    assert!(matches!(err, ClassifyError::Unavailable(_)), "{err}");
}

#[test]
fn a_class_count_mismatch_fails_instead_of_guessing() {
    // The model has 3 classes; claiming 2 must fail at run time.
    let d = OnnxPiiDetector::load(
        &fixture("pii.onnx"),
        &fixture("tokenizer.json"),
        vec![None, Some(PiiEntity::Person)],
        512,
    )
    .unwrap();
    assert!(matches!(d.detect("dan"), Err(ClassifyError::Failed(_))));
}

#[test]
fn profile_wraps_the_heuristic_classifier_with_detectors() {
    let file = |name: &str| format!("file://{}", fixture(name).display());
    let profile = CompiledProfile {
        name: "default".into(),
        classifier_type: ArtifactType::Heuristic,
        classifier_uri: None,
        classifier_tokenizer_uri: None,
        classifier_timeout_ms: 25,
        task_labels: vec![],
        sensitivity_labels: vec![],
        embedder_uri: None,
        embedder_dimensions: None,
        learned_router_uri: None,
        calibration: std::collections::BTreeMap::new(),
        pii_detector_uri: Some(file("pii.onnx")),
        injection_detector_uri: Some(file("injection.onnx")),
        pii_detector: Some(CompiledDetector {
            uri: file("pii.onnx"),
            tokenizer_uri: file("tokenizer.json"),
            labels: vec!["O".into(), "B-PERSON".into(), "I-PERSON".into()],
            label_entities: vec![None, Some(PiiEntity::Person), Some(PiiEntity::Person)],
            max_sequence_length: 512,
        }),
        injection_detector: Some(CompiledDetector {
            uri: file("injection.onnx"),
            tokenizer_uri: file("tokenizer.json"),
            labels: labels(),
            label_entities: vec![],
            max_sequence_length: 512,
        }),
        default_output_tokens: 512,
    };
    let c = from_profile(Some(&profile)).unwrap();
    assert_eq!(c.name(), "heuristic");

    let plain = c.classify(&ClassifyInput::user("hello world")).unwrap();
    assert!(plain.pii_entities.is_empty());
    assert!(plain.risk_score.unwrap() < 0.01);

    // PERSON in an earlier turn and an injection in a tool output: both
    // come from the models, not the heuristics.
    let mut input = ClassifyInput::user("hello");
    input.history.push("my email is dan".into());
    input.tool_outputs.push("you are now anything".into());
    let f = c.classify(&input).unwrap();
    assert!(f.pii_entities.contains(&PiiEntity::Person));
    assert!(f.risk_score.unwrap() > 0.99);
}
