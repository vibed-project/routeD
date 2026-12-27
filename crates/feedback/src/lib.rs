// SPDX-License-Identifier: Apache-2.0
//! Feedback persistence (ADR-0018): the decision journal and accepted
//! feedback as two append-only JSONL streams, joined on `decisionId` by the
//! offline trainer.
//!
//! Prompts are never logged or persisted: a [`DecisionRecord`] carries only
//! closed-vocabulary findings (task, complexity, risk, PII entity names) and
//! routing facts. Writes go through a bounded channel to a writer task; the
//! hot path never blocks on disk, and records are dropped (and counted)
//! rather than awaited when the channel is full.
//!
//! Optional size- and age-based rotation (ADR-0025) renames the active file
//! to `<name>.1`, shifts older files up and deletes the oldest beyond
//! [`Rotation::keep`]. A record is never split across files.

use std::path::Path;

use routed_decision::Decision;
use serde::{Deserialize, Serialize};

/// One line of `decisions.jsonl`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecisionRecord {
    /// Decision id (ULID); the join key.
    pub decision_id: String,
    /// UTC timestamp in RFC 3339 (seconds).
    pub ts: String,
    /// `inline`, `extproc`, `decide` or `dry-run`.
    pub mode: String,
    /// Outcome.
    pub outcome: String,
    /// Matched policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    /// Requested model alias.
    pub requested_model: String,
    /// Selected tier (`ROUTE`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_tier: Option<String>,
    /// Gateway model (`ROUTE`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_model: Option<String>,
    /// Effective data class.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_class: Option<String>,
    /// Task label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<String>,
    /// Complexity label (`low` / `medium` / `high`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub complexity: Option<String>,
    /// Risk score.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_score: Option<f64>,
    /// PII entity names (closed vocabulary).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pii_entities: Vec<String>,
    /// Estimated cost in EUR.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_cost_eur: Option<f64>,
    /// Snapshot the decision was made against.
    pub snapshot_hash: String,
    /// Who asked, when the caller presented a Run token (ADR-0028).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller: Option<routed_decision::Caller>,
    /// What the central PDP said, when one is configured (ADR-0030).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pdp: Option<routed_decision::Pdp>,
    /// The caller's SPIFFE ID, when SPIFFE is configured (ADR-0029).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spiffe_id: Option<String>,
}

/// A serde-renamed enum's canonical JSON label (the same string the
/// Decision JSON uses).
fn label<T: Serialize>(v: T) -> Option<String> {
    serde_json::to_value(v)
        .ok()
        .and_then(|j| j.as_str().map(ToOwned::to_owned))
}

impl DecisionRecord {
    /// Build a record from a decision (no request content involved).
    #[must_use]
    pub fn from_decision(d: &Decision, mode: &str, ts: String) -> Self {
        Self {
            decision_id: d.id.clone(),
            ts,
            mode: if d.dry_run {
                "dry-run".into()
            } else {
                mode.into()
            },
            outcome: d.outcome.to_string(),
            policy: d.policy.clone(),
            requested_model: d.requested_model.clone(),
            selected_tier: d.selected_tier.clone(),
            gateway_model: d.gateway_model.clone(),
            data_class: d.data_class.clone(),
            task: d.classification.task.clone(),
            complexity: d.classification.complexity.and_then(label),
            risk_score: d.classification.risk_score,
            pii_entities: d
                .classification
                .pii_entities
                .iter()
                .filter_map(|e| label(*e))
                .collect(),
            estimated_cost_eur: d.estimated_cost_eur,
            snapshot_hash: d.snapshot_hash.clone(),
            caller: d.caller.clone(),
            pdp: d.pdp.clone(),
            spiffe_id: d.spiffe_id.clone(),
        }
    }
}

/// One line of `feedback.jsonl`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FeedbackRecord {
    /// Decision id (ULID); the join key.
    pub decision_id: String,
    /// UTC timestamp in RFC 3339 (seconds).
    pub ts: String,
    /// `user`, `agent`, `gateway` or `unknown`.
    pub source: String,
    /// The caller's outcome object, as sent (bounded by the handler).
    pub outcome: serde_json::Value,
}

/// Where records go (ADR-0004 seam). Implementations must be cheap to call
/// from the request path.
pub trait FeedbackSink: Send + Sync {
    /// Record a made decision.
    fn record_decision(&self, record: DecisionRecord);
    /// Record accepted feedback.
    fn record_feedback(&self, record: FeedbackRecord);
}

/// Discards everything (the default when `--feedback-dir` is unset).
#[derive(Clone, Copy, Debug, Default)]
pub struct NullSink;

impl FeedbackSink for NullSink {
    fn record_decision(&self, _record: DecisionRecord) {}
    fn record_feedback(&self, _record: FeedbackRecord) {}
}

enum Line {
    Decision(String),
    Feedback(String),
}

/// Journal rotation settings (ADR-0025). Rotation is off unless at least one
/// trigger is set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rotation {
    /// Rotate before a write that would take the active file past this many
    /// bytes. `0` disables the size trigger.
    pub max_bytes: u64,
    /// Rotate a non-empty active file once it has been open this long.
    /// `None` disables the age trigger.
    pub max_age: Option<std::time::Duration>,
    /// Rotated files kept per stream (`<name>.1` is the newest); at least 1.
    pub keep: u32,
}

impl Default for Rotation {
    fn default() -> Self {
        Self {
            max_bytes: 0,
            max_age: None,
            keep: 5,
        }
    }
}

impl Rotation {
    /// Whether any trigger is set.
    #[must_use]
    pub fn enabled(&self) -> bool {
        self.max_bytes > 0 || self.max_age.is_some()
    }
}

/// One append-only JSONL stream with optional rotation. Synchronous, and the
/// clock is passed in, so rotation is testable without a runtime.
struct Stream {
    path: std::path::PathBuf,
    file: std::fs::File,
    size: u64,
    opened: std::time::Instant,
    rotation: Rotation,
}

impl Stream {
    fn open(
        path: std::path::PathBuf,
        rotation: Rotation,
        now: std::time::Instant,
    ) -> std::io::Result<Self> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)?;
        let size = file.metadata()?.len();
        Ok(Self {
            path,
            file,
            size,
            opened: now,
            rotation,
        })
    }

    fn rotated_name(&self, n: u32) -> std::path::PathBuf {
        let mut name = self.path.as_os_str().to_owned();
        name.push(format!(".{n}"));
        std::path::PathBuf::from(name)
    }

    fn due(&self, line_len: u64, now: std::time::Instant) -> bool {
        if self.size == 0 {
            return false;
        }
        let by_size = self.rotation.max_bytes > 0
            && self.size.saturating_add(line_len) > self.rotation.max_bytes;
        let by_age = self
            .rotation
            .max_age
            .is_some_and(|age| now.saturating_duration_since(self.opened) >= age);
        by_size || by_age
    }

    /// `<name>` -> `<name>.1`, `<name>.k` -> `<name>.k+1`, dropping anything
    /// past `keep`, then reopen an empty `<name>`.
    fn rotate(&mut self, now: std::time::Instant) -> std::io::Result<()> {
        let keep = self.rotation.keep.max(1);
        match std::fs::remove_file(self.rotated_name(keep)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        for n in (1..keep).rev() {
            match std::fs::rename(self.rotated_name(n), self.rotated_name(n + 1)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        std::fs::rename(&self.path, self.rotated_name(1))?;
        *self = Self::open(self.path.clone(), self.rotation, now)?;
        Ok(())
    }

    fn append(&mut self, line: &str, now: std::time::Instant) -> std::io::Result<()> {
        use std::io::Write as _;
        let len = line.len() as u64 + 1;
        if self.due(len, now) {
            // A failed rotation must not lose records: keep appending to the
            // current file and try again on the next write.
            if let Err(e) = self.rotate(now) {
                tracing::warn!(error = %e, path = %self.path.display(), "feedback journal rotation failed; still appending");
            }
        }
        writeln!(self.file, "{line}")?;
        self.size = self.size.saturating_add(len);
        Ok(())
    }
}

/// Appends `decisions.jsonl` / `feedback.jsonl` under a directory.
pub struct JsonlSink {
    tx: tokio::sync::mpsc::Sender<Line>,
}

impl JsonlSink {
    /// Spawn the writer task without rotation. The directory is created if
    /// missing.
    ///
    /// # Errors
    /// When the directory cannot be created or the files cannot be opened.
    pub fn spawn(dir: &Path) -> std::io::Result<Self> {
        Self::spawn_with_rotation(dir, Rotation::default())
    }

    /// Spawn the writer task with journal rotation (ADR-0025).
    ///
    /// # Errors
    /// When the directory cannot be created or the files cannot be opened.
    pub fn spawn_with_rotation(dir: &Path, rotation: Rotation) -> std::io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let now = std::time::Instant::now();
        let mut decisions = Stream::open(dir.join("decisions.jsonl"), rotation, now)?;
        let mut feedback = Stream::open(dir.join("feedback.jsonl"), rotation, now)?;
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Line>(1024);
        tokio::spawn(async move {
            while let Some(line) = rx.recv().await {
                let now = std::time::Instant::now();
                let result = match line {
                    Line::Decision(l) => decisions.append(&l, now),
                    Line::Feedback(l) => feedback.append(&l, now),
                };
                if let Err(e) = result {
                    tracing::warn!(error = %e, "feedback sink write failed");
                }
            }
        });
        Ok(Self { tx })
    }

    fn send(&self, line: Line) {
        // try_send: a full channel drops the record instead of blocking the
        // request path (ADR-0018).
        if self.tx.try_send(line).is_err() {
            tracing::warn!("feedback sink channel full; record dropped");
        }
    }
}

impl FeedbackSink for JsonlSink {
    fn record_decision(&self, record: DecisionRecord) {
        match serde_json::to_string(&record) {
            Ok(l) => self.send(Line::Decision(l)),
            Err(e) => tracing::warn!(error = %e, "unserialisable decision record"),
        }
    }

    fn record_feedback(&self, record: FeedbackRecord) {
        match serde_json::to_string(&record) {
            Ok(l) => self.send(Line::Feedback(l)),
            Err(e) => tracing::warn!(error = %e, "unserialisable feedback record"),
        }
    }
}

/// UTC now in RFC 3339 with second precision (no chrono dependency).
#[must_use]
pub fn now_rfc3339() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    // Days-to-date conversion (proleptic Gregorian), valid for 1970..9999.
    let days = secs / 86_400;
    let (mut y, mut rem) = (1970u64, days);
    loop {
        let leap = u64::from(y % 4 == 0 && (y % 100 != 0 || y % 400 == 0));
        let len = 365 + leap;
        if rem < len {
            break;
        }
        rem -= len;
        y += 1;
    }
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let months = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut m = 0;
    while rem >= months[m] {
        rem -= months[m];
        m += 1;
    }
    let (h, min, s) = (secs / 3600 % 24, secs / 60 % 60, secs % 60);
    format!("{y:04}-{:02}-{:02}T{h:02}:{min:02}:{s:02}Z", m + 1, rem + 1)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_shape_and_epoch() {
        let s = now_rfc3339();
        assert_eq!(s.len(), 20, "{s}");
        assert!(s.ends_with('Z') && s.contains('T'));
        assert!(s.as_str() >= "2026-01-01T00:00:00Z", "{s}");
    }

    fn tmpdir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("routed-rotate-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn lines(path: &std::path::Path) -> Vec<String> {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(ToOwned::to_owned)
            .collect()
    }

    #[test]
    fn size_rotation_shifts_keeps_and_never_splits_records() {
        let dir = tmpdir("size");
        let path = dir.join("decisions.jsonl");
        let rotation = Rotation {
            max_bytes: 20,
            max_age: None,
            keep: 2,
        };
        let now = std::time::Instant::now();
        let mut s = Stream::open(path.clone(), rotation, now).unwrap();
        // Each record is 9 bytes + newline: two fit in 20 bytes, a third rotates.
        for i in 0..7 {
            s.append(&format!("record-{i:02}"), now).unwrap();
        }
        assert_eq!(lines(&path), vec!["record-06"]);
        assert_eq!(
            lines(&dir.join("decisions.jsonl.1")),
            vec!["record-04", "record-05"]
        );
        assert_eq!(
            lines(&dir.join("decisions.jsonl.2")),
            vec!["record-02", "record-03"]
        );
        // keep = 2: the oldest pair is gone.
        assert!(!dir.join("decisions.jsonl.3").exists());
        for f in ["decisions.jsonl", "decisions.jsonl.1", "decisions.jsonl.2"] {
            assert!(std::fs::metadata(dir.join(f)).unwrap().len() <= 20, "{f}");
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn age_rotation_and_no_rotation_of_empty_files() {
        let dir = tmpdir("age");
        let path = dir.join("feedback.jsonl");
        let rotation = Rotation {
            max_bytes: 0,
            max_age: Some(std::time::Duration::from_mins(1)),
            keep: 3,
        };
        let t0 = std::time::Instant::now();
        let mut s = Stream::open(path.clone(), rotation, t0).unwrap();
        // An empty file is never rotated, however old.
        assert!(!s.due(10, t0 + std::time::Duration::from_hours(1)));
        s.append("a", t0).unwrap();
        s.append("b", t0 + std::time::Duration::from_secs(59))
            .unwrap();
        s.append("c", t0 + std::time::Duration::from_mins(1))
            .unwrap();
        assert_eq!(lines(&dir.join("feedback.jsonl.1")), vec!["a", "b"]);
        assert_eq!(lines(&path), vec!["c"]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rotation_off_by_default_and_existing_size_counts() {
        assert!(!Rotation::default().enabled());
        let dir = tmpdir("existing");
        let path = dir.join("decisions.jsonl");
        std::fs::write(&path, "0123456789012345678\n").unwrap(); // 20 bytes from a previous run
        let rotation = Rotation {
            max_bytes: 25,
            max_age: None,
            keep: 1,
        };
        let now = std::time::Instant::now();
        let mut s = Stream::open(path.clone(), rotation, now).unwrap();
        s.append("next-line", now).unwrap();
        assert_eq!(
            lines(&dir.join("decisions.jsonl.1")),
            vec!["0123456789012345678"]
        );
        assert_eq!(lines(&path), vec!["next-line"]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn failed_rotation_keeps_appending() {
        let dir = tmpdir("fail");
        let path = dir.join("decisions.jsonl");
        let rotation = Rotation {
            max_bytes: 5,
            max_age: None,
            keep: 1,
        };
        let now = std::time::Instant::now();
        let mut s = Stream::open(path.clone(), rotation, now).unwrap();
        s.append("first", now).unwrap();
        // A directory where the rotated file must go makes the rename fail.
        std::fs::create_dir(dir.join("decisions.jsonl.1")).unwrap();
        std::fs::write(dir.join("decisions.jsonl.1").join("blocker"), "x").unwrap();
        s.append("second", now).unwrap();
        assert_eq!(lines(&path), vec!["first", "second"]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn jsonl_sink_writes_both_streams() {
        let dir = std::env::temp_dir().join(format!("routed-feedback-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let sink = JsonlSink::spawn(&dir).unwrap();
        sink.record_feedback(FeedbackRecord {
            decision_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
            ts: now_rfc3339(),
            source: "agent".into(),
            outcome: serde_json::json!({ "success": true, "rating": 4 }),
        });
        // The writer task is async; poll for the line.
        let path = dir.join("feedback.jsonl");
        let mut content = String::new();
        for _ in 0..100 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            content = std::fs::read_to_string(&path).unwrap_or_default();
            if !content.is_empty() {
                break;
            }
        }
        let v: serde_json::Value = serde_json::from_str(content.lines().next().unwrap()).unwrap();
        assert_eq!(v["decisionId"], "01ARZ3NDEKTSV4RRFFQ69G5FAV");
        assert_eq!(v["outcome"]["rating"], 4);
        assert!(dir.join("decisions.jsonl").exists());
        std::fs::remove_dir_all(&dir).ok();
    }
}
