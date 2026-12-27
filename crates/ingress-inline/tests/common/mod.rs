// SPDX-License-Identifier: Apache-2.0
//! Shared harness for the Run-token tests (ADR-0028): routeD in process in
//! front of the mock gateway.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use routed_authn::runtoken::testing::{mint, signing_key, valid_claims};
use routed_authn::{KeySet, KeyStore, RunTokenVerifier};
use routed_classify::HeuristicClassifier;
use routed_feedback::{DecisionRecord, FeedbackRecord, FeedbackSink};
use routed_ingress_inline::authn::RunTokenAuthenticator;
use routed_ingress_inline::{AppState, Config, router};
use routed_mockgateway::MockState;
use routed_policy::load::{into_input, parse_documents};
use routed_snapshot::SnapshotHolder;
use routed_telemetry::Telemetry;
use serde_json::{Value, json};

fn resources() -> routed_snapshot::Snapshot {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/001-route-cost-first-basic/resources.yaml");
    let text = std::fs::read_to_string(p).unwrap();
    routed_policy::compile(&into_input(parse_documents(&text).unwrap()))
        .unwrap()
        .0
}

pub fn now() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

#[derive(Default)]
pub struct Journal(pub Mutex<Vec<DecisionRecord>>);
struct JournalSink(Arc<Journal>);
impl FeedbackSink for JournalSink {
    fn record_decision(&self, record: DecisionRecord) {
        self.0.0.lock().unwrap().push(record);
    }
    fn record_feedback(&self, _record: FeedbackRecord) {}
}

pub struct Setup {
    pub addr: std::net::SocketAddr,
    pub mock: Arc<MockState>,
    pub journal: Arc<Journal>,
    pub client: Client<hyper_util::client::legacy::connect::HttpConnector, Body>,
}

/// `tokens`: require Run tokens signed by key seed 1, hive `acme`.
pub async fn setup(tokens: bool, upstream_key: Option<&str>) -> Setup {
    setup_full(tokens, upstream_key, None).await
}

/// [`setup`] with a central PDP attached.
pub async fn setup_full(
    tokens: bool,
    upstream_key: Option<&str>,
    pdp: Option<Arc<routed_authn::pdp::PdpClient>>,
) -> Setup {
    let (mock_addr, mock) = routed_mockgateway::spawn().await.unwrap();
    let holder = Arc::new(SnapshotHolder::new());
    holder.store(resources());
    let journal = Arc::new(Journal::default());
    let mut state = AppState::new(
        holder,
        Arc::new(HeuristicClassifier::default()),
        Arc::new(Telemetry::for_tests()),
        Config {
            upstream: format!("http://{mock_addr}"),
            classify_timeout: Duration::from_secs(5),
            ..Config::default()
        },
    )
    .unwrap()
    .with_feedback(Arc::new(JournalSink(Arc::clone(&journal))));
    if tokens {
        let keys = KeyStore::fixed(KeySet::from_keys([signing_key(1).public()]));
        let verifier = RunTokenVerifier::new(keys, Some("acme".into()));
        state = state.with_forward_authenticator(RunTokenAuthenticator::new(verifier));
    }
    if let Some(p) = pdp {
        state = state.with_pdp(p);
    }
    if let Some(k) = upstream_key {
        state = state.with_upstream_authorization(format!("Bearer {k}").parse().unwrap());
    }
    let state = Arc::new(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router(state);
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Setup {
        addr,
        mock,
        journal,
        client: Client::builder(TokioExecutor::new()).build_http(),
    }
}

impl Setup {
    pub async fn call(
        &self,
        method: Method,
        path: &str,
        bearer: Option<&str>,
        extra: &[(&str, &str)],
        body: &str,
    ) -> (StatusCode, http::HeaderMap, String) {
        let mut req = Request::builder()
            .method(method)
            .uri(format!("http://{}{}", self.addr, path))
            .header("content-type", "application/json");
        if let Some(b) = bearer {
            req = req.header("authorization", format!("Bearer {b}"));
        }
        for (k, v) in extra {
            req = req.header(*k, *v);
        }
        let resp = self
            .client
            .request(req.body(Body::from(body.to_owned())).unwrap())
            .await
            .unwrap();
        let (status, headers) = (resp.status(), resp.headers().clone());
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            headers,
            String::from_utf8_lossy(&bytes).into_owned(),
        )
    }

    pub async fn chat(&self, bearer: Option<&str>) -> (StatusCode, http::HeaderMap, String) {
        self.call(Method::POST, "/v1/chat/completions", bearer, &[], &chat())
            .await
    }
}

pub fn chat() -> String {
    json!({ "model": "auto", "messages": [{ "role": "user", "content": "Summarize this report." }] })
        .to_string()
}

pub fn token_with(f: impl FnOnce(&mut Value)) -> String {
    let mut c = valid_claims(now());
    f(&mut c);
    mint(&signing_key(1), &c)
}

pub fn authorization_seen_upstream(rec: &routed_mockgateway::Recorded) -> Option<&str> {
    rec.headers
        .iter()
        .find(|(k, _)| k == "authorization")
        .map(|(_, v)| v.as_str())
}
