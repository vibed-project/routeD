// SPDX-License-Identifier: Apache-2.0

//! The key-set and PDP clients reach an HTTPS server whose certificate comes
//! from a private CA only when that CA is configured (ADR-0031).

#![allow(clippy::unwrap_used, clippy::expect_used, deprecated)]

use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::Arc,
    time::Duration,
};

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use routed_authn::{
    CaBundle, KeySources, KeyStore,
    pdp::{PdpClient, PdpConfig, PdpQuery, PdpSubject},
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

struct Ca {
    pem: String,
    issuer: Issuer<'static, KeyPair>,
}

fn ca(name: &str) -> Ca {
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    Ca {
        pem: cert.pem(),
        issuer: Issuer::new(params, key),
    }
}

/// An HTTPS server on localhost answering every request with `body`; returns
/// its base URL. One thread, one connection at a time: enough for a test.
fn https_server(ca: &Ca, body: &'static str) -> String {
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .signed_by(&leaf_key, &ca.issuer)
        .unwrap();
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(leaf.der().to_vec())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    )
    .unwrap();
    let cfg = Arc::new(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for tcp in listener.incoming().flatten() {
            let Ok(conn) = rustls::ServerConnection::new(Arc::clone(&cfg)) else {
                continue;
            };
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            // Read the request head (and a small body), then answer.
            let mut buf = [0u8; 4096];
            if tls.read(&mut buf).unwrap_or(0) == 0 {
                continue;
            }
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tls.write_all(resp.as_bytes());
            let _ = tls.flush();
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
    });
    format!("https://localhost:{port}")
}

const KEY_HEX: &str = "1582154d7c1a0b4f6c3f51ab5f3b6f4a9d4f1d9c2e3b7a8c9d0e1f2a3b4c5d6e";

fn sources(url: &str, ca: Option<CaBundle>) -> KeySources {
    KeySources {
        file: None,
        url: Some(format!("{url}/.well-known/hived-keys.json")),
        ca,
    }
}

#[test]
fn the_key_set_is_fetched_from_a_server_with_a_private_ca_once_it_is_configured() {
    let private = ca("test private CA");
    let url = https_server(&private, KEY_HEX);
    let bundle = CaBundle::from_pem(private.pem.as_bytes()).unwrap();
    let store = KeyStore::load(sources(&url, Some(bundle))).unwrap();
    assert_eq!(store.current().len(), 1);
}

#[test]
fn without_the_ca_or_with_the_wrong_one_the_fetch_fails_closed() {
    let private = ca("test private CA");
    let url = https_server(&private, KEY_HEX);
    assert!(KeyStore::load(sources(&url, None)).is_err());
    let other = ca("some other CA");
    let wrong = CaBundle::from_pem(other.pem.as_bytes()).unwrap();
    assert!(KeyStore::load(sources(&url, Some(wrong))).is_err());
}

#[test]
fn the_pdp_is_reached_over_a_private_ca_and_not_without_it() {
    let private = ca("test private CA");
    let url = https_server(
        &private,
        r#"{"evaluations":[{"decision":true},{"decision":false}]}"#,
    );
    let subject = PdpSubject {
        hive: "acme".into(),
        colony: "research".into(),
        run: "run-1".into(),
        attempt: 1,
        agent: None,
        agent_version: None,
        on_behalf_of: None,
    };
    let tiers = vec!["eu-small".to_owned(), "us-large".to_owned()];
    let ask = |ca: Option<CaBundle>| {
        PdpClient::new(PdpConfig {
            base_url: url.clone(),
            timeout: Duration::from_secs(5),
            cache_ttl: Duration::ZERO,
            credential: None,
            ca,
        })
        .unwrap()
        .evaluate(&PdpQuery {
            subject: &subject,
            tiers: &tiers,
            requested_model: "auto",
            path: "/v1/chat/completions",
        })
    };
    assert!(ask(None).is_err());
    let answer = ask(Some(CaBundle::from_pem(private.pem.as_bytes()).unwrap())).unwrap();
    assert_eq!(answer.denied, vec!["us-large".to_owned()]);
}
