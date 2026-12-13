// SPDX-License-Identifier: Apache-2.0
//! mTLS round-trip for `SnapshotService` (ADR-0021): a client with a
//! CA-signed identity streams snapshots; a client without one is refused.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::pin::Pin;

use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use routed_proto::snapshot_service_client::SnapshotServiceClient;
use routed_proto::snapshot_service_server::{SnapshotService, SnapshotServiceServer};
use routed_proto::{SnapshotChunk, WatchRequest};
use tokio_stream::{Stream, wrappers::TcpListenerStream};
use tonic::transport::{Channel, Server};
use tonic::{Request, Response, Status};

struct StaticSnapshot;

#[tonic::async_trait]
impl SnapshotService for StaticSnapshot {
    type WatchStream = Pin<Box<dyn Stream<Item = Result<SnapshotChunk, Status>> + Send>>;

    async fn watch(
        &self,
        _request: Request<WatchRequest>,
    ) -> Result<Response<Self::WatchStream>, Status> {
        let stream = tokio_stream::once(Ok(SnapshotChunk {
            snapshot_json: r#"{"hash":"sha256:test"}"#.to_owned(),
        }));
        Ok(Response::new(Box::pin(stream)))
    }
}

/// Write a CA plus a signed identity into `dir` (`tls.crt`/`tls.key`/`ca.crt`).
fn write_identity(dir: &std::path::Path, sans: &[&str], ca: &CertifiedIssuer<'static, KeyPair>) {
    let key = KeyPair::generate().unwrap();
    let params =
        CertificateParams::new(sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()).unwrap();
    let cert = params.signed_by(&key, ca).unwrap();
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("tls.crt"), cert.pem()).unwrap();
    std::fs::write(dir.join("tls.key"), key.serialize_pem()).unwrap();
    std::fs::write(dir.join("ca.crt"), ca.pem()).unwrap();
}

fn make_ca() -> CertifiedIssuer<'static, KeyPair> {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    CertifiedIssuer::self_signed(params, key).unwrap()
}

/// The operator's server path: the handshake runs in
/// `routed_proto::tls::incoming` with a reloading configuration. The check
/// interval is zero so a rotation applies to the very next connection.
async fn spawn_mtls_server(server_dir: &std::path::Path) -> u16 {
    use routed_proto::tls::{ClientAuth, ReloadingServerTls, incoming};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let tls = ReloadingServerTls::new(server_dir, ClientAuth::Required, &[b"h2"])
        .unwrap()
        .with_check_interval(std::time::Duration::ZERO);
    tokio::spawn(async move {
        Server::builder()
            .add_service(SnapshotServiceServer::new(StaticSnapshot))
            .serve_with_incoming(incoming(listener, std::sync::Arc::new(tls)))
            .await
            .unwrap();
    });
    port
}

/// The static tonic configuration (`server_mtls`) still works for embedders.
async fn spawn_static_mtls_server(server_dir: &std::path::Path) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let tls = routed_proto::tls::server_mtls(server_dir).unwrap();
    tokio::spawn(async move {
        Server::builder()
            .tls_config(tls)
            .unwrap()
            .add_service(SnapshotServiceServer::new(StaticSnapshot))
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await
            .unwrap();
    });
    port
}

/// Connect with the identity in `client_dir` and read one snapshot.
async fn streams(port: u16, client_dir: &std::path::Path) -> bool {
    let tls = routed_proto::tls::client_mtls(client_dir, Some("localhost")).unwrap();
    let Ok(channel) = Channel::from_shared(format!("https://127.0.0.1:{port}"))
        .unwrap()
        .tls_config(tls)
        .unwrap()
        .connect()
        .await
    else {
        return false;
    };
    let Ok(response) = SnapshotServiceClient::new(channel)
        .watch(WatchRequest {
            client: "mtls-test".into(),
        })
        .await
    else {
        return false;
    };
    matches!(response.into_inner().message().await, Ok(Some(chunk)) if chunk.snapshot_json.contains("sha256:test"))
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("routed-mtls-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

#[tokio::test]
async fn mtls_client_streams_and_anonymous_client_is_refused() {
    let ca = make_ca();
    let server_dir = tmp("server");
    let client_dir = tmp("client");
    write_identity(&server_dir, &["localhost"], &ca);
    write_identity(&client_dir, &["routed-client"], &ca);
    let port = spawn_mtls_server(&server_dir).await;

    // With a CA-signed client identity: the stream delivers the snapshot.
    let tls = routed_proto::tls::client_mtls(&client_dir, Some("localhost")).unwrap();
    let channel = Channel::from_shared(format!("https://127.0.0.1:{port}"))
        .unwrap()
        .tls_config(tls)
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client = SnapshotServiceClient::new(channel);
    let mut stream = client
        .watch(WatchRequest {
            client: "mtls-test".into(),
        })
        .await
        .unwrap()
        .into_inner();
    let chunk = stream.message().await.unwrap().unwrap();
    assert!(chunk.snapshot_json.contains("sha256:test"));

    // Without a client identity: the handshake (or first call) is refused.
    let anon = tonic::transport::ClientTlsConfig::new()
        .ca_certificate(tonic::transport::Certificate::from_pem(
            std::fs::read(client_dir.join("ca.crt")).unwrap(),
        ))
        .domain_name("localhost");
    let attempt = Channel::from_shared(format!("https://127.0.0.1:{port}"))
        .unwrap()
        .tls_config(anon)
        .unwrap()
        .connect()
        .await;
    let refused = match attempt {
        Err(_) => true,
        Ok(channel) => SnapshotServiceClient::new(channel)
            .watch(WatchRequest {
                client: "anon".into(),
            })
            .await
            .is_err(),
    };
    assert!(refused, "server must require a client certificate");

    // A wrong CA on the client side must also fail (server not trusted).
    let other_ca = make_ca();
    let wrong_dir = tmp("wrong");
    write_identity(&wrong_dir, &["routed-client"], &other_ca);
    let tls = routed_proto::tls::client_mtls(&wrong_dir, Some("localhost")).unwrap();
    let attempt = Channel::from_shared(format!("https://127.0.0.1:{port}"))
        .unwrap()
        .tls_config(tls)
        .unwrap()
        .connect()
        .await;
    let refused = match attempt {
        Err(_) => true,
        Ok(channel) => SnapshotServiceClient::new(channel)
            .watch(WatchRequest {
                client: "wrong-ca".into(),
            })
            .await
            .is_err(),
    };
    assert!(refused, "client must reject an untrusted server");

    for d in [server_dir, client_dir, wrong_dir] {
        std::fs::remove_dir_all(d).ok();
    }
}

#[test]
fn missing_material_is_a_readable_error() {
    let missing = tmp("missing");
    let err = routed_proto::tls::server_mtls(&missing)
        .unwrap_err()
        .to_string();
    assert!(err.contains("tls.crt"), "{err}");
}

#[tokio::test]
async fn static_server_config_still_works() {
    let ca = make_ca();
    let server_dir = tmp("static-server");
    let client_dir = tmp("static-client");
    write_identity(&server_dir, &["localhost"], &ca);
    write_identity(&client_dir, &["routed-client"], &ca);
    let port = spawn_static_mtls_server(&server_dir).await;
    assert!(streams(port, &client_dir).await);
    for d in [server_dir, client_dir] {
        std::fs::remove_dir_all(d).ok();
    }
}

#[tokio::test]
async fn rotated_certificates_apply_without_a_restart() {
    let old_ca = make_ca();
    let new_ca = make_ca();
    let server_dir = tmp("rotate-server");
    let old_client = tmp("rotate-old-client");
    let new_client = tmp("rotate-new-client");
    write_identity(&server_dir, &["localhost"], &old_ca);
    write_identity(&old_client, &["routed-client"], &old_ca);
    write_identity(&new_client, &["routed-client"], &new_ca);
    let port = spawn_mtls_server(&server_dir).await;

    assert!(streams(port, &old_client).await);
    assert!(!streams(port, &new_client).await, "new CA not trusted yet");

    // Rotate the server to a new CA: the same running server now presents
    // the new identity and only accepts clients signed by the new CA.
    write_identity(&server_dir, &["localhost"], &new_ca);
    assert!(
        streams(port, &new_client).await,
        "rotation must apply without a restart"
    );
    assert!(
        !streams(port, &old_client).await,
        "old CA must no longer be accepted"
    );

    // A broken rotation (half-written certificate) keeps the last good one.
    std::fs::write(
        server_dir.join("tls.crt"),
        "-----BEGIN CERTIFICATE-----\ngarbage\n",
    )
    .unwrap();
    assert!(
        streams(port, &new_client).await,
        "a broken rotation must not take the server down"
    );

    for d in [server_dir, old_client, new_client] {
        std::fs::remove_dir_all(d).ok();
    }
}

#[test]
fn reloading_server_rejects_unusable_material_at_startup() {
    use routed_proto::tls::{ClientAuth, ReloadingServerTls};
    let dir = tmp("unusable");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("tls.crt"), "not pem").unwrap();
    std::fs::write(dir.join("tls.key"), "not pem").unwrap();
    let err = ReloadingServerTls::new(&dir, ClientAuth::None, &[])
        .err()
        .expect("must fail")
        .to_string();
    assert!(err.contains("tls.crt"), "{err}");

    // A key that does not belong to the certificate (a half-applied
    // rotation) is rejected too, so a reload never installs it.
    let ca = make_ca();
    let other = tmp("unusable-other");
    write_identity(&dir, &["localhost"], &ca);
    write_identity(&other, &["localhost"], &ca);
    std::fs::copy(other.join("tls.key"), dir.join("tls.key")).unwrap();
    assert!(ReloadingServerTls::new(&dir, ClientAuth::None, &[]).is_err());
    for d in [dir, other] {
        std::fs::remove_dir_all(d).ok();
    }
}
