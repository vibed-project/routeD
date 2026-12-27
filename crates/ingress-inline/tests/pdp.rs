// SPDX-License-Identifier: Apache-2.0
//! The central PDP option (ADR-0030), in process: routeD in front of the mock
//! gateway, asking a fake `AuthZEN` server.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::routing::post;
use common::{authorization_seen_upstream, chat, setup, setup_full, token_with};
use http::{Method, StatusCode};
use routed_authn::pdp::{PdpClient, PdpConfig};
use serde_json::{Value, json};

/// What the fake PDP does with a batch.
#[derive(Clone)]
enum Mode {
    /// Allow every tier except these (with a reason).
    DenyTiers(Vec<&'static str>),
    AllowAll,
    /// Deny all asked tiers.
    DenyAll(&'static str),
    Garbage,
    Status(u16),
    Hang,
}

struct Pdp {
    mode: Mutex<Mode>,
    requests: Mutex<Vec<(Value, Option<String>)>>,
}

async fn evaluations(
    State(p): State<Arc<Pdp>>,
    headers: http::HeaderMap,
    Json(body): Json<Value>,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    let bearer = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    p.requests.lock().unwrap().push((body.clone(), bearer));
    let mode = p.mode.lock().unwrap().clone();
    let tiers: Vec<String> = body["evaluations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["resource"]["id"].as_str().unwrap().to_owned())
        .collect();
    let decide = |deny: &dyn Fn(&str) -> Option<&'static str>| {
        let evals: Vec<Value> = tiers
            .iter()
            .map(|t| match deny(t) {
                Some(r) => json!({"decision": false, "context": {"reason_user": {"en": r}}}),
                None => json!({"decision": true}),
            })
            .collect();
        Json(json!({ "evaluations": evals })).into_response()
    };
    match mode {
        Mode::AllowAll => decide(&|_| None),
        Mode::DenyTiers(d) => {
            decide(&|t| d.contains(&t).then_some("tier not cleared for this colony"))
        }
        Mode::DenyAll(r) => decide(&|_| Some(r)),
        Mode::Garbage => "this is not json".into_response(),
        Mode::Status(c) => StatusCode::from_u16(c).unwrap().into_response(),
        Mode::Hang => {
            tokio::time::sleep(Duration::from_secs(30)).await;
            StatusCode::OK.into_response()
        }
    }
}

async fn fake_pdp(mode: Mode) -> (String, Arc<Pdp>) {
    let state = Arc::new(Pdp {
        mode: Mutex::new(mode),
        requests: Mutex::new(Vec::new()),
    });
    let app = axum::Router::new()
        .route("/access/v1/evaluations", post(evaluations))
        .with_state(Arc::clone(&state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, state)
}

fn client(url: &str, timeout_ms: u64, ttl_ms: u64) -> Arc<PdpClient> {
    Arc::new(
        PdpClient::new(PdpConfig {
            base_url: url.to_owned(),
            timeout: Duration::from_millis(timeout_ms),
            cache_ttl: Duration::from_millis(ttl_ms),
            credential: Some("pdp-secret".into()),
            roots: routed_authn::TrustRoots::default(),
        })
        .unwrap(),
    )
}

async fn dry_run(s: &common::Setup, token: &str) -> (StatusCode, Value) {
    let (status, _, body) = s
        .call(
            Method::POST,
            "/v1/chat/completions",
            Some(token),
            &[("x-routed-dry-run", "true")],
            &chat(),
        )
        .await;
    (status, serde_json::from_str(&body).unwrap_or(Value::Null))
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_pdp_nothing_is_asked_and_decisions_carry_no_pdp() {
    let (url, pdp) = fake_pdp(Mode::DenyAll("never asked")).await;
    let s = setup(true, None).await;
    let (status, d) = dry_run(&s, &token_with(|_| {})).await;
    assert_eq!(status, StatusCode::OK);
    assert!(d.get("pdp").is_none());
    assert!(pdp.requests.lock().unwrap().is_empty());
    drop(url);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_denied_tier_is_removed_and_the_decision_names_the_pdp() {
    let (url, pdp) = fake_pdp(Mode::AllowAll).await;
    let s = setup_full(true, None, Some(client(&url, 2000, 0))).await;
    let token = token_with(|c| {
        c["onBehalfOf"] = json!("user-7");
        c["onBehalfOfIss"] = json!("https://idp.example");
    });
    let (_, allowed) = dry_run(&s, &token).await;
    let chosen = allowed["selectedTier"].as_str().unwrap().to_owned();
    assert_eq!(allowed["pdp"]["result"], "allow");

    // The same request, with the PDP now denying the tier it would have picked.
    *pdp.mode.lock().unwrap() = Mode::DenyTiers(vec![Box::leak(chosen.clone().into_boxed_str())]);
    let (status, d) = dry_run(&s, &token).await;
    assert_eq!(status, StatusCode::OK);
    assert_ne!(d["selectedTier"], json!(chosen));
    assert_eq!(d["pdp"]["result"], "narrowed");
    assert_eq!(d["pdp"]["denied"], json!([chosen]));
    assert_eq!(d["pdp"]["reason"], "tier not cleared for this colony");
    let c = d["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["tier"] == json!(chosen))
        .unwrap();
    assert_eq!(c["eliminatedBy"], "pdp.denied");
    // The journal names the PDP too.
    assert_eq!(
        s.journal
            .0
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .pdp
            .as_ref()
            .unwrap()
            .result,
        "narrowed"
    );

    // What the PDP was sent: identifiers from the token, tiers, no prompt, no token.
    let reqs = pdp.requests.lock().unwrap();
    let (body, bearer) = reqs.last().unwrap();
    assert_eq!(bearer.as_deref(), Some("Bearer pdp-secret"));
    assert_eq!(body["subject"]["id"], "acme/research/run-1");
    assert_eq!(
        body["subject"]["properties"]["onBehalfOf"],
        json!({"iss": "https://idp.example", "sub": "user-7"})
    );
    assert_eq!(body["action"]["name"], "use");
    let text = body.to_string();
    assert!(
        !text.contains("Summarize this report"),
        "prompt content reached the PDP"
    );
    assert!(!text.contains(&token[10..40]), "the token reached the PDP");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pdp_denying_everything_blocks_with_the_reason_in_the_envelope() {
    let (url, _pdp) = fake_pdp(Mode::DenyAll("colony research may not use models")).await;
    let s = setup_full(true, None, Some(client(&url, 2000, 0))).await;
    let token = token_with(|_| {});
    let (status, _, body) = s.chat(Some(&token)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["error"]["code"], "routed_policy_blocked");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("colony research may not use models"),
        "{body}"
    );
    assert!(v["error"]["reasons"].to_string().contains("pdp.denied"));
    assert!(s.mock.recorded().await.is_empty(), "nothing was forwarded");
}

#[tokio::test(flavor = "multi_thread")]
async fn no_usable_answer_fails_closed() {
    for (name, mode, timeout) in [
        ("garbage", Mode::Garbage, 2000),
        ("500", Mode::Status(500), 2000),
        ("timeout", Mode::Hang, 150),
    ] {
        let (url, _pdp) = fake_pdp(mode).await;
        let s = setup_full(true, None, Some(client(&url, timeout, 0))).await;
        let token = token_with(|_| {});
        let (status, _, body) = s.chat(Some(&token)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{name}: {body}");
        assert!(s.mock.recorded().await.is_empty(), "{name}: forwarded");
        let (_, d) = dry_run(&s, &token).await;
        assert_eq!(d["pdp"]["result"], "error", "{name}");
    }
    // A PDP that is down altogether.
    let s = setup_full(true, None, Some(client("http://127.0.0.1:9", 500, 0))).await;
    let (status, _, _) = s.chat(Some(&token_with(|_| {}))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pdp_cannot_widen_what_the_policy_removed() {
    // Personal data removes the US tier by policy; an allow-all PDP leaves that alone.
    let (url, _pdp) = fake_pdp(Mode::AllowAll).await;
    let s = setup_full(true, None, Some(client(&url, 2000, 0))).await;
    let token = token_with(|_| {});
    let (status, _, body) = s
        .call(
            Method::POST,
            "/v1/chat/completions",
            Some(&token),
            &[
                ("x-routed-dry-run", "true"),
                ("x-routed-data-class", "personal"),
            ],
            &chat(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let d: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(d["selectedTier"], "eu-sovereign-small");
    let us = d["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["tier"] == "us-cheap-small")
        .unwrap();
    assert_ne!(us["eliminatedBy"], Value::Null);
    assert_ne!(us["eliminatedBy"], "pdp.denied");
}

#[tokio::test(flavor = "multi_thread")]
async fn answers_are_cached_for_the_ttl() {
    let (url, pdp) = fake_pdp(Mode::AllowAll).await;
    let s = setup_full(true, None, Some(client(&url, 2000, 60_000))).await;
    let token = token_with(|_| {});
    let (_, first) = dry_run(&s, &token).await;
    let (_, second) = dry_run(&s, &token).await;
    assert!(first["pdp"].get("cached").is_none());
    assert_eq!(second["pdp"]["cached"], true);
    assert_eq!(pdp.requests.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_pdp_applies_to_forwarded_requests_only_and_needs_a_run() {
    let (url, pdp) = fake_pdp(Mode::DenyAll("no")).await;
    // The decision API is a service API (ADR-0020): no Run, no PDP call.
    let s = setup_full(true, None, Some(client(&url, 2000, 0))).await;
    let (status, _, _) = s.call(Method::POST, "/v1/decide", None, &[], &chat()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(pdp.requests.lock().unwrap().is_empty());
    // A forwarded request with no verified Run (token auth off) fails closed.
    let s = setup_full(false, None, Some(client(&url, 2000, 0))).await;
    let (status, _, _) = s.chat(None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(pdp.requests.lock().unwrap().is_empty());
    // Pass-through requests have nothing to narrow.
    let s = setup_full(true, None, Some(client(&url, 2000, 0))).await;
    let (status, _, _) = s
        .call(
            Method::POST,
            "/v1/chat/completions",
            Some(&token_with(|_| {})),
            &[],
            &json!({"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]})
                .to_string(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(pdp.requests.lock().unwrap().is_empty());
    let _ = authorization_seen_upstream;
}
