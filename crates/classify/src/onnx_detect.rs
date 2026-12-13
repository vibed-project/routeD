// SPDX-License-Identifier: Apache-2.0
//! ONNX detector models (feature `onnx`, ADR-0027): a token-classification
//! PII detector and a sequence-classification injection detector, in the
//! Hugging Face export convention (`logits` output, `tokenizer.json`).
//!
//! Texts longer than the model's sequence length are split into overlapping
//! windows on token boundaries, so the whole text is scanned.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

use ort::session::Session;
use ort::value::Tensor;
use routed_snapshot::PiiEntity;
use tokenizers::{
    Encoding, PostProcessor as _, Tokenizer, TruncationDirection, TruncationParams,
    TruncationStrategy,
};

use crate::ClassifyError;
use crate::detect::{InjectionDetector, PiiDetector};

/// A loaded model plus its tokenizer, set up to produce windows.
struct Model {
    what: &'static str,
    // `Session::run` needs `&mut self`; classifier concurrency is already
    // bounded by the router, as for the ONNX classifier.
    session: Mutex<Session>,
    /// Tokenizes whole texts to find window boundaries.
    full: Tokenizer,
    /// Encodes one window, truncating as a safety net.
    window: Tokenizer,
    /// Content tokens per window (sequence length minus special tokens).
    budget: usize,
    token_type_ids: bool,
}

impl Model {
    fn load(
        what: &'static str,
        model: &Path,
        tokenizer: &Path,
        max_len: u32,
    ) -> Result<Self, ClassifyError> {
        let unavailable =
            |part: &str, e: String| ClassifyError::Unavailable(format!("{what}: {part}: {e}"));
        let session = crate::session_builder()
            .and_then(|mut b| b.commit_from_file(model).map_err(|e| e.to_string()))
            .map_err(|e| unavailable("model", e))?;
        let token_type_ids = session
            .inputs()
            .iter()
            .any(|i| i.name() == "token_type_ids");
        let mut full =
            Tokenizer::from_file(tokenizer).map_err(|e| unavailable("tokenizer", e.to_string()))?;
        full.with_truncation(None)
            .map_err(|e| unavailable("tokenizer", e.to_string()))?;
        let max_length = usize::try_from(max_len)
            .map_err(|e| unavailable("maxSequenceLength", e.to_string()))?;
        let special = full
            .get_post_processor()
            .map_or(0, |p| p.added_tokens(false));
        let mut window = full.clone();
        window
            .with_truncation(Some(TruncationParams {
                max_length,
                stride: 0,
                strategy: TruncationStrategy::LongestFirst,
                direction: TruncationDirection::Right,
            }))
            .map_err(|e| unavailable("tokenizer truncation", e.to_string()))?;
        Ok(Self {
            what,
            session: Mutex::new(session),
            full,
            window,
            budget: max_length.saturating_sub(special).max(1),
            token_type_ids,
        })
    }

    fn has_output(&self, name: &str) -> bool {
        self.session
            .lock()
            .is_ok_and(|s| s.outputs().iter().any(|o| o.name() == name))
    }

    fn failed(&self, part: &str, e: impl std::fmt::Display) -> ClassifyError {
        ClassifyError::Failed(format!("{}: {part}: {e}", self.what))
    }

    /// The text as one or more windows of at most `maxSequenceLength`
    /// tokens. Windows overlap by an eighth so an entity on a boundary is
    /// seen whole at least once.
    fn windows(&self, text: &str) -> Result<Vec<Encoding>, ClassifyError> {
        let encode = |t: &str| {
            self.window
                .encode(t, true)
                .map_err(|e| self.failed("tokenize", e))
        };
        let whole = self
            .full
            .encode(text, false)
            .map_err(|e| self.failed("tokenize", e))?;
        let offsets = whole.get_offsets();
        let n = offsets.len();
        if n == 0 {
            return Ok(vec![]);
        }
        if n <= self.budget {
            return Ok(vec![encode(text)?]);
        }
        let step = (self.budget - self.budget / 8).max(1);
        let mut out = Vec::new();
        let mut start = 0;
        loop {
            let end = (start + self.budget).min(n);
            let (from, to) = (offsets[start].0, offsets[end - 1].1);
            if let Some(slice) = text.get(from..to) {
                out.push(encode(slice)?);
            }
            if end == n {
                break;
            }
            start += step;
        }
        out.retain(|w| !w.get_ids().is_empty());
        Ok(out)
    }

    /// Run one window and return the named output as a flat f32 vector.
    fn run(&self, window: &Encoding, output: &str) -> Result<Vec<f32>, ClassifyError> {
        let ids: Vec<i64> = window.get_ids().iter().map(|&u| i64::from(u)).collect();
        let mask: Vec<i64> = window
            .get_attention_mask()
            .iter()
            .map(|&u| i64::from(u))
            .collect();
        let seq = i64::try_from(ids.len()).map_err(|e| self.failed("length", e))?;
        let tensor = |v: Vec<i64>| {
            Tensor::from_array((vec![1, seq], v)).map_err(|e| self.failed("tensor", e))
        };
        let mut inputs =
            ort::inputs!["input_ids" => tensor(ids)?, "attention_mask" => tensor(mask)?];
        if self.token_type_ids {
            let types: Vec<i64> = window
                .get_type_ids()
                .iter()
                .map(|&u| i64::from(u))
                .collect();
            inputs.push(("token_type_ids".into(), tensor(types)?.into()));
        }
        let mut session = self
            .session
            .lock()
            .map_err(|_| self.failed("session", "poisoned"))?;
        let outputs = session.run(inputs).map_err(|e| self.failed("run", e))?;
        let value = outputs
            .get(output)
            .ok_or_else(|| self.failed(output, "missing output"))?;
        let (_, data) = value
            .try_extract_tensor::<f32>()
            .map_err(|e| self.failed(output, e))?;
        Ok(data.to_vec())
    }
}

/// Softmax probabilities of one row of logits.
fn softmax(logits: &[f32]) -> Vec<f64> {
    let max = logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    let exps: Vec<f64> = logits.iter().map(|&l| f64::from(l - max).exp()).collect();
    let sum: f64 = exps.iter().sum();
    exps.iter().map(|e| e / sum).collect()
}

/// Token-classification PII detector.
pub struct OnnxPiiDetector {
    model: Model,
    /// Entity of each output class (`None` = outside), from the compiler.
    classes: Vec<Option<PiiEntity>>,
}

impl OnnxPiiDetector {
    /// Load a model with a `logits` `[1, seq, classes]` output.
    ///
    /// # Errors
    /// `Unavailable` when an artifact fails to load or the output is missing.
    pub fn load(
        model: &Path,
        tokenizer: &Path,
        classes: Vec<Option<PiiEntity>>,
        max_len: u32,
    ) -> Result<Self, ClassifyError> {
        let model = Model::load("onnx pii detector", model, tokenizer, max_len)?;
        if !model.has_output("logits") {
            return Err(ClassifyError::Unavailable(
                "onnx pii detector: model has no `logits` output (ADR-0027)".into(),
            ));
        }
        Ok(Self { model, classes })
    }
}

impl PiiDetector for OnnxPiiDetector {
    fn detect(&self, text: &str) -> Result<BTreeMap<PiiEntity, f64>, ClassifyError> {
        let mut found = BTreeMap::new();
        let n = self.classes.len();
        for window in self.model.windows(text)? {
            let logits = self.model.run(&window, "logits")?;
            let special = window.get_special_tokens_mask();
            if logits.len() != special.len() * n {
                return Err(self.model.failed(
                    "logits",
                    format!(
                        "expected [1, {}, {n}], got {} values",
                        special.len(),
                        logits.len()
                    ),
                ));
            }
            for (token, row) in logits.chunks_exact(n).enumerate() {
                if special.get(token).copied().unwrap_or(0) == 1 {
                    continue;
                }
                let probs = softmax(row);
                let Some((class, p)) = probs
                    .iter()
                    .copied()
                    .enumerate()
                    .max_by(|a, b| a.1.total_cmp(&b.1))
                else {
                    continue;
                };
                if let Some(Some(entity)) = self.classes.get(class) {
                    let e = found.entry(*entity).or_insert(p);
                    if p > *e {
                        *e = p;
                    }
                }
            }
        }
        Ok(found)
    }
}

/// How the injection model reports its score.
enum InjectionHead {
    /// `injection`: already a probability.
    Probability,
    /// `logits` over `classes`; softmax of `index` is the score.
    Logits { index: usize, classes: usize },
}

/// Sequence-classification injection detector.
pub struct OnnxInjectionDetector {
    model: Model,
    head: InjectionHead,
}

impl OnnxInjectionDetector {
    /// Load a model with an `injection` probability output, or a `logits`
    /// output whose classes are `labels` (one of them `INJECTION`).
    ///
    /// # Errors
    /// `Unavailable` when an artifact fails to load or neither output fits.
    pub fn load(
        model: &Path,
        tokenizer: &Path,
        labels: &[String],
        max_len: u32,
    ) -> Result<Self, ClassifyError> {
        let model = Model::load("onnx injection detector", model, tokenizer, max_len)?;
        let index = labels
            .iter()
            .position(|l| l.eq_ignore_ascii_case("INJECTION"));
        let head = if model.has_output("injection") {
            InjectionHead::Probability
        } else if let (true, Some(index)) = (model.has_output("logits"), index) {
            InjectionHead::Logits {
                index,
                classes: labels.len(),
            }
        } else {
            return Err(ClassifyError::Unavailable(
                "onnx injection detector: needs an `injection` output, or `logits` with an `INJECTION` label (ADR-0027)".into(),
            ));
        };
        Ok(Self { model, head })
    }
}

impl InjectionDetector for OnnxInjectionDetector {
    fn score(&self, text: &str) -> Result<f64, ClassifyError> {
        let mut score = 0.0_f64;
        for window in self.model.windows(text)? {
            let s = match self.head {
                InjectionHead::Probability => {
                    let out = self.model.run(&window, "injection")?;
                    let p = out
                        .first()
                        .copied()
                        .ok_or_else(|| self.model.failed("injection", "no value"))?;
                    f64::from(p)
                }
                InjectionHead::Logits { index, classes } => {
                    let logits = self.model.run(&window, "logits")?;
                    if logits.len() != classes {
                        return Err(self.model.failed(
                            "logits",
                            format!("expected [1, {classes}], got {} values", logits.len()),
                        ));
                    }
                    softmax(&logits)[index]
                }
            };
            score = score.max(s.clamp(0.0, 1.0));
        }
        Ok(score)
    }
}
