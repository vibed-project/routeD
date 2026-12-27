// SPDX-License-Identifier: Apache-2.0
//! What Run-token authentication writes to the logs (ADR-0028). Its own test
//! binary: it installs a thread-scoped subscriber, and tracing caches callsite
//! interest process-wide, so it must not share a process with other tests.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex};

use common::{setup, token_with};
use http::StatusCode;
use serde_json::json;

/// Collects log output of the current thread.
#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);
impl Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuf {
    type Writer = LogBuf;
    fn make_writer(&'a self) -> LogBuf {
        self.clone()
    }
}

#[tokio::test]
async fn the_decision_log_line_names_the_run_and_no_log_holds_a_token() {
    let logs = LogBuf::default();
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .finish(),
    );
    let s = setup(true, None).await;
    let token = token_with(|_| {});
    assert_eq!(s.chat(Some(&token)).await.0, StatusCode::OK);
    let bad = token_with(|c| c["aud"] = json!("vibed"));
    assert_eq!(s.chat(Some(&bad)).await.0, StatusCode::UNAUTHORIZED);

    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    let line = text
        .lines()
        .find(|l| l.contains("decision") && l.contains("routed.decision"))
        .expect(&text);
    for want in ["hive=\"acme\"", "colony=\"research\"", "run=\"run-1\""] {
        assert!(line.contains(want), "{want} missing from {line}");
    }
    let refusal = text
        .lines()
        .find(|l| l.contains("forwarding request refused"))
        .expect(&text);
    assert!(refusal.contains("not for this service"), "{refusal}");
    // No token, whole or in part, in any log line.
    for t in [&token, &bad] {
        let body = t.split('.').nth(2).unwrap();
        assert!(!text.contains(&body[..40]), "a token reached the logs");
    }
}
