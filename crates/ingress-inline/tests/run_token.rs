// SPDX-License-Identifier: Apache-2.0
//! Run-token authentication on the forwarding path (ADR-0028), in process in
//! front of the mock gateway.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{authorization_seen_upstream, chat, now, setup, token_with};
use http::{Method, StatusCode};
use routed_authn::runtoken::testing::{mint, signing_key, valid_claims};
use serde_json::{Value, json};

#[tokio::test]
async fn default_configuration_is_unchanged() {
    let s = setup(false, None).await;
    // No token needed, and a caller's own Authorization still reaches the gateway.
    let (status, headers, body) = s.chat(Some("sk-for-the-gateway")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(headers.get("x-routed-outcome").unwrap(), "ROUTE");
    let rec = s.mock.recorded().await;
    assert_eq!(
        authorization_seen_upstream(&rec[0]),
        Some("Bearer sk-for-the-gateway")
    );
    let (status, _, _) = s.chat(None).await;
    assert_eq!(status, StatusCode::OK);
    // Decisions carry no caller, in the API or the journal.
    let (_, _, dry) = s
        .call(
            Method::POST,
            "/v1/chat/completions",
            None,
            &[("x-routed-dry-run", "true")],
            &chat(),
        )
        .await;
    assert!(
        serde_json::from_str::<Value>(&dry)
            .unwrap()
            .get("caller")
            .is_none()
    );
    assert!(
        s.journal
            .0
            .lock()
            .unwrap()
            .iter()
            .all(|r| r.caller.is_none())
    );
}

#[tokio::test]
async fn requests_without_a_valid_token_are_refused_before_any_work() {
    let s = setup(true, None).await;
    let good = token_with(|_| {});
    let cases: Vec<(&str, Option<String>)> = vec![
        ("no header", None),
        ("garbage", Some("not-a-token".into())),
        (
            "wrong audience",
            Some(token_with(|c| c["aud"] = json!("vibed"))),
        ),
        (
            "tool audience",
            Some(token_with(|c| c["aud"] = json!("tool:research/search"))),
        ),
        (
            "wrong issuer",
            Some(token_with(|c| c["iss"] = json!("mindd"))),
        ),
        (
            "operator token",
            Some(token_with(|c| c["use"] = json!("operator"))),
        ),
        (
            "expired",
            Some(token_with(|c| {
                let t = |s: i64| {
                    time::OffsetDateTime::from_unix_timestamp(s)
                        .unwrap()
                        .format(&time::format_description::well_known::Rfc3339)
                        .unwrap()
                };
                c["exp"] = json!(t(now() - 3600));
                c["nbf"] = json!(t(now() - 7200));
            })),
        ),
        (
            "another hive",
            Some(token_with(|c| c["hive"] = json!("other"))),
        ),
        (
            "unknown key",
            Some(mint(&signing_key(9), &valid_claims(now()))),
        ),
        ("tampered", Some(format!("{}A", &good[..good.len() - 1]))),
    ];
    for (name, token) in cases {
        let (status, _, body) = s.chat(token.as_deref()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{name}: {body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["error"]["code"], "unauthorized", "{name}");
        assert_eq!(v["error"]["type"], "invalid_request_error", "{name}");
        if let Some(t) = &token {
            assert!(
                !body.contains(t.as_str()),
                "{name}: the error echoed the token"
            );
        }
    }
    // Other schemes and duplicate headers are refused too.
    let (status, _, _) = s
        .call(
            Method::POST,
            "/v1/chat/completions",
            None,
            &[("authorization", &format!("Basic {good}"))],
            &chat(),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(s.mock.recorded().await.is_empty(), "nothing was forwarded");
    assert!(
        s.journal.0.lock().unwrap().is_empty(),
        "no decision was made"
    );
}

#[tokio::test]
async fn a_valid_token_routes_and_names_the_run() {
    let s = setup(true, None).await;
    let token = token_with(|_| {});
    let (status, headers, body) = s
        .call(
            Method::POST,
            "/v1/chat/completions",
            Some(&token),
            &[("x-routed-dry-run", "true")],
            &chat(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let d: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        d["caller"],
        json!({"hive": "acme", "colony": "research", "run": "run-1", "attempt": 1, "agent": "writer"})
    );
    assert_eq!(headers.get("x-routed-outcome").unwrap(), "ROUTE");

    let (status, _, body) = s.chat(Some(&token)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rec = s.mock.recorded().await;
    assert_eq!(rec.len(), 1);
    // The Run token is routeD's credential: the gateway never sees it.
    assert_eq!(authorization_seen_upstream(&rec[0]), None);
    assert!(!format!("{rec:?}").contains(&token));
    // And the journal names the Run.
    let journal = s.journal.0.lock().unwrap();
    let caller = journal.last().unwrap().caller.clone().unwrap();
    assert_eq!(
        (
            caller.hive.as_str(),
            caller.colony.as_str(),
            caller.run.as_str()
        ),
        ("acme", "research", "run-1")
    );
}

#[tokio::test]
async fn routed_presents_its_own_credential_to_the_gateway() {
    let s = setup(true, Some("gateway-key")).await;
    let token = token_with(|_| {});
    let (status, _, body) = s.chat(Some(&token)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rec = s.mock.recorded().await;
    assert_eq!(
        authorization_seen_upstream(&rec[0]),
        Some("Bearer gateway-key")
    );
}

#[tokio::test]
async fn every_forwarded_path_needs_a_token_but_probes_and_the_decision_api_do_not() {
    let s = setup(true, None).await;
    let token = token_with(|_| {});
    let (status, _, _) = s.call(Method::GET, "/v1/models", None, &[], "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = s
        .call(Method::GET, "/v1/models", Some(&token), &[], "")
        .await;
    assert_eq!(status, StatusCode::OK);
    // Health, metrics and the decision API keep their own rules (ADR-0020).
    for path in ["/healthz", "/readyz", "/metrics"] {
        let (status, _, _) = s.call(Method::GET, path, None, &[], "").await;
        assert_eq!(status, StatusCode::OK, "{path}");
    }
    let (status, _, _) = s.call(Method::POST, "/v1/decide", None, &[], &chat()).await;
    assert_eq!(status, StatusCode::OK);
}
