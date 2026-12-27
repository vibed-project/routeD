// SPDX-License-Identifier: Apache-2.0
//! SPIFFE mTLS end to end (ADR-0029): a fake Workload API on a unix socket
//! feeds a real `SpiffeSource`, the inline ingress serves over TLS, and
//! clients present rcgen-made SVIDs (certificates with a URI SAN).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64ct::{Base64UrlUnpadded, Encoding};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    SanType,
};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use routed_classify::HeuristicClassifier;
use routed_ingress_inline::{AppState, Config};
use routed_policy::load::{into_input, parse_documents};
use routed_snapshot::SnapshotHolder;
use routed_spiffe::workload::pb::spiffe_workload_api_server::{
    SpiffeWorkloadApi, SpiffeWorkloadApiServer,
};
use routed_spiffe::workload::pb::{
    JwtBundlesRequest, JwtBundlesResponse, X509svid, X509svidRequest, X509svidResponse,
};
use routed_spiffe::{SpiffeAuthenticator, SpiffeSource};
use routed_telemetry::Telemetry;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio_stream::wrappers::{UnixListenerStream, WatchStream};
use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status};

const TD: &str = "example.org";
const ME: &str = "spiffe://example.org/routed/test";
const KEEPER: &str = "spiffe://example.org/hived/acme/keeper";
const STRANGER: &str = "spiffe://example.org/vibed/api";

type Pki = CertifiedIssuer<'static, KeyPair>;

fn make_ca() -> Pki {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    CertifiedIssuer::self_signed(params, key).unwrap()
}

struct Svid {
    cert: Vec<u8>,
    key: Vec<u8>,
}

fn svid(ca: &Pki, id: &str, expired: bool) -> Svid {
    let key = KeyPair::generate().unwrap();
    // The DNS name lets this test's client use ordinary name verification;
    // SPIFFE peers verify by ID instead.
    let mut params = CertificateParams::new(vec!["routed.test".to_owned()]).unwrap();
    params
        .subject_alt_names
        .push(SanType::URI(id.to_owned().try_into().unwrap()));
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    if expired {
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2020, 1, 2);
    }
    let cert = params.signed_by(&key, ca).unwrap();
    Svid {
        cert: cert.der().to_vec(),
        key: key.serialize_der(),
    }
}

fn x509_response(ca: &Pki, me: &str) -> X509svidResponse {
    let s = svid(ca, me, false);
    X509svidResponse {
        svids: vec![X509svid {
            spiffe_id: me.to_owned(),
            x509_svid: s.cert,
            x509_svid_key: s.key,
            bundle: ca.der().to_vec(),
            hint: String::new(),
        }],
        crl: vec![],
        federated_bundles: std::collections::HashMap::default(),
    }
}

/// A JWT-SVID signer with its JWKS.
struct JwtSigner {
    pair: EcdsaKeyPair,
}

impl JwtSigner {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        Self {
            pair: EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
                .unwrap(),
        }
    }
    fn jwks(&self) -> Vec<u8> {
        let pt = self.pair.public_key().as_ref();
        json!({"keys":[{"kty":"EC","crv":"P-256","use":"jwt-svid","kid":"jk",
            "x": Base64UrlUnpadded::encode_string(&pt[1..33]),
            "y": Base64UrlUnpadded::encode_string(&pt[33..])}]})
        .to_string()
        .into_bytes()
    }
    fn token(&self, sub: &str, aud: &str, exp_in: i64) -> String {
        let now = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap();
        let enc = |v: &Value| Base64UrlUnpadded::encode_string(v.to_string().as_bytes());
        let msg = format!(
            "{}.{}",
            enc(&json!({"alg":"ES256","kid":"jk","typ":"JWT"})),
            enc(&json!({"sub": sub, "aud": [aud], "exp": now + exp_in}))
        );
        let sig = self
            .pair
            .sign(&SystemRandom::new(), msg.as_bytes())
            .unwrap();
        format!("{msg}.{}", Base64UrlUnpadded::encode_string(sig.as_ref()))
    }
}

/// The fake Workload API: whatever is pushed into the watch channels is
/// streamed to the router, the current value first.
struct FakeAgent {
    x509: watch::Receiver<X509svidResponse>,
    jwt: watch::Receiver<JwtBundlesResponse>,
}

type Stream_<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send>>;

#[tonic::async_trait]
impl SpiffeWorkloadApi for FakeAgent {
    type FetchX509SVIDStream = Stream_<X509svidResponse>;
    type FetchJWTBundlesStream = Stream_<JwtBundlesResponse>;

    async fn fetch_x509svid(
        &self,
        req: Request<X509svidRequest>,
    ) -> Result<Response<Self::FetchX509SVIDStream>, Status> {
        if req.metadata().get("workload.spiffe.io").is_none() {
            return Err(Status::invalid_argument("missing workload.spiffe.io"));
        }
        Ok(Response::new(Box::pin(
            WatchStream::new(self.x509.clone()).map(Ok),
        )))
    }
    async fn fetch_jwt_bundles(
        &self,
        req: Request<JwtBundlesRequest>,
    ) -> Result<Response<Self::FetchJWTBundlesStream>, Status> {
        if req.metadata().get("workload.spiffe.io").is_none() {
            return Err(Status::invalid_argument("missing workload.spiffe.io"));
        }
        Ok(Response::new(Box::pin(
            WatchStream::new(self.jwt.clone()).map(Ok),
        )))
    }
}

struct Agent {
    socket: std::path::PathBuf,
    x509: watch::Sender<X509svidResponse>,
    jwt: watch::Sender<JwtBundlesResponse>,
}

fn spawn_agent(dir: &Path, first: X509svidResponse, jwks: Vec<u8>) -> Agent {
    let socket = dir.join("agent.sock");
    let (x509, x509_rx) = watch::channel(first);
    let (jwt, jwt_rx) = watch::channel(JwtBundlesResponse {
        bundles: [(TD.to_owned(), jwks)].into(),
    });
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(SpiffeWorkloadApiServer::new(FakeAgent {
                x509: x509_rx,
                jwt: jwt_rx,
            }))
            .serve_with_incoming(UnixListenerStream::new(listener)),
    );
    Agent { socket, x509, jwt }
}

fn resources() -> routed_snapshot::Snapshot {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/001-route-cost-first-basic/resources.yaml");
    let text = std::fs::read_to_string(p).unwrap();
    routed_policy::compile(&into_input(parse_documents(&text).unwrap()))
        .unwrap()
        .0
}

struct Stack {
    addr: std::net::SocketAddr,
    source: Arc<SpiffeSource>,
    agent: Agent,
    mock: Arc<routed_mockgateway::MockState>,
    _dir: tempdir::Dir,
}

mod tempdir {
    pub struct Dir(pub std::path::PathBuf);
    impl Dir {
        pub fn new(tag: &str) -> Self {
            let p =
                std::env::temp_dir().join(format!("routed-spiffe-{tag}-{}", std::process::id()));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }
}

async fn start(tag: &str, ca: &Pki, jwt: &JwtSigner) -> Stack {
    start_with(tag, ca, jwt, false).await
}

/// `run_tokens`: the forwarding path also requires a Run token (ADR-0028).
async fn start_with(tag: &str, ca: &Pki, jwt: &JwtSigner, run_tokens: bool) -> Stack {
    let dir = tempdir::Dir::new(tag);
    let agent = spawn_agent(&dir.0, x509_response(ca, ME), jwt.jwks());
    let source = SpiffeSource::new(&agent.socket, TD).unwrap();
    source.spawn();
    source.wait_ready(Duration::from_secs(10)).await.unwrap();
    let auth = SpiffeAuthenticator::new(Arc::clone(&source), [KEEPER]).unwrap();

    let (mock_addr, mock) = routed_mockgateway::spawn().await.unwrap();
    let holder = Arc::new(SnapshotHolder::new());
    holder.store(resources());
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
    .with_peer_authenticator(auth);
    if run_tokens {
        use routed_authn::runtoken::testing::signing_key;
        let keys = routed_authn::KeyStore::fixed(routed_authn::KeySet::from_keys([
            signing_key(1).public()
        ]));
        let verifier = routed_authn::RunTokenVerifier::new(keys, None);
        state = state.with_forward_authenticator(
            routed_ingress_inline::authn::RunTokenAuthenticator::new(verifier),
        );
    }
    let state = Arc::new(state);
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let tls: Arc<dyn routed_ingress_inline::PeerTls> = Arc::clone(&source) as _;
    tokio::spawn(routed_ingress_inline::serve_tls(
        addr,
        state,
        tls,
        std::future::pending(),
    ));
    tokio::time::sleep(Duration::from_millis(150)).await;
    Stack {
        addr,
        source,
        agent,
        mock,
        _dir: dir,
    }
}

/// What the client presents.
enum Client<'a> {
    None,
    Cert(&'a Svid),
}

/// One HTTPS request. `None` when the TLS connection failed or was cut.
async fn call(
    st: &Stack,
    trust: &Pki,
    client: Client<'_>,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: &str,
) -> Option<(u16, String)> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(trust.der().clone()).unwrap();
    let b = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let cfg = match client {
        Client::None => b.with_no_client_auth(),
        Client::Cert(s) => b
            .with_client_auth_cert(
                vec![CertificateDer::from(s.cert.clone())],
                PrivateKeyDer::from(PrivatePkcs8KeyDer::from(s.key.clone())),
            )
            .unwrap(),
    };
    let tcp = tokio::net::TcpStream::connect(st.addr).await.ok()?;
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("routed.test").unwrap(), tcp)
        .await
        .ok()?;
    let auth = bearer
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: routed.test\r\nConnection: close\r\nContent-Type: application/json\r\n{auth}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    tls.write_all(req.as_bytes()).await.ok()?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match tls.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = text.split_once("\r\n\r\n")?;
    let status = head.split(' ').nth(1)?.parse().ok()?;
    Some((status, body.to_owned()))
}

fn chat() -> String {
    json!({"model": "auto", "messages": [{"role": "user", "content": "Summarize this report."}]})
        .to_string()
}

#[tokio::test]
async fn peers_are_authorized_by_spiffe_id_over_mtls() {
    let ca = make_ca();
    let jwt = JwtSigner::new();
    let st = start("peers", &ca, &jwt).await;
    let keeper = svid(&ca, KEEPER, false);
    let stranger = svid(&ca, STRANGER, false);

    // An allowed peer reaches the decision API and the decision names it.
    let (status, body) = call(
        &st,
        &ca,
        Client::Cert(&keeper),
        "POST",
        "/v1/decide",
        None,
        &chat(),
    )
    .await
    .unwrap();
    assert_eq!(status, 200, "{body}");
    let d: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(d["spiffeId"], KEEPER);
    assert_eq!(d["outcome"], "ROUTE");

    // A valid SVID of the trust domain that is not on the allowlist: 403.
    let (status, body) = call(
        &st,
        &ca,
        Client::Cert(&stranger),
        "POST",
        "/v1/decide",
        None,
        &chat(),
    )
    .await
    .unwrap();
    assert_eq!(status, 403, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["error"]["code"],
        "forbidden"
    );

    // No certificate and no JWT-SVID: 401 with the OpenAI envelope.
    let (status, body) = call(&st, &ca, Client::None, "POST", "/v1/decide", None, &chat())
        .await
        .unwrap();
    assert_eq!(status, 401, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["error"]["code"],
        "unauthorized"
    );

    // Probes need no identity.
    let (status, _) = call(&st, &ca, Client::None, "GET", "/healthz", None, "")
        .await
        .unwrap();
    assert_eq!(status, 200);
}

#[tokio::test]
async fn the_forwarded_api_needs_an_allowed_certificate_not_a_bearer_token() {
    let ca = make_ca();
    let jwt = JwtSigner::new();
    let st = start("fwd", &ca, &jwt).await;
    let keeper = svid(&ca, KEEPER, false);

    // No certificate: refused and nothing forwarded, even with a valid JWT-SVID
    // (on this path Authorization belongs to the gateway or a Run token).
    let t = jwt.token(KEEPER, "routed", 300);
    for bearer in [None, Some(t.as_str())] {
        let (status, _) = call(
            &st,
            &ca,
            Client::None,
            "POST",
            "/v1/chat/completions",
            bearer,
            &chat(),
        )
        .await
        .unwrap();
        assert_eq!(status, 401);
    }
    assert!(st.mock.recorded().await.is_empty());

    // An allowed certificate is forwarded, and its Authorization is left alone.
    let (status, body) = call(
        &st,
        &ca,
        Client::Cert(&keeper),
        "POST",
        "/v1/chat/completions",
        Some("sk-for-gateway"),
        &chat(),
    )
    .await
    .unwrap();
    assert_eq!(status, 200, "{body}");
    let rec = st.mock.recorded().await;
    assert_eq!(rec.len(), 1);
    assert!(
        rec[0]
            .headers
            .iter()
            .any(|(k, v)| k == "authorization" && v == "Bearer sk-for-gateway")
    );
}

#[tokio::test]
async fn jwt_svids_are_accepted_on_the_decision_api() {
    let ca = make_ca();
    let jwt = JwtSigner::new();
    let st = start("jwt", &ca, &jwt).await;

    let ok = jwt.token(KEEPER, "routed", 300);
    let (status, body) = call(
        &st,
        &ca,
        Client::None,
        "POST",
        "/v1/decide",
        Some(&ok),
        &chat(),
    )
    .await
    .unwrap();
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["spiffeId"],
        KEEPER
    );

    for (name, token) in [
        ("wrong audience", jwt.token(KEEPER, "vibed", 300)),
        ("expired", jwt.token(KEEPER, "routed", -3600)),
        ("not allowlisted", jwt.token(STRANGER, "routed", 300)),
        (
            "other trust domain",
            jwt.token("spiffe://other.org/x", "routed", 300),
        ),
        (
            "signed by another key",
            JwtSigner::new().token(KEEPER, "routed", 300),
        ),
        ("garbage", "a.b.c".to_owned()),
    ] {
        let (status, body) = call(
            &st,
            &ca,
            Client::None,
            "POST",
            "/v1/decide",
            Some(&token),
            &chat(),
        )
        .await
        .unwrap();
        assert!(status == 401 || status == 403, "{name}: {status} {body}");
        assert!(!body.contains(&token), "{name}: echoed the token");
    }

    // The bundle rotates without a restart: a new signer is accepted, the old one is not.
    let next = JwtSigner::new();
    st.agent.jwt.send_replace(JwtBundlesResponse {
        bundles: [(TD.to_owned(), next.jwks())].into(),
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (status, _) = call(
        &st,
        &ca,
        Client::None,
        "POST",
        "/v1/decide",
        Some(&next.token(KEEPER, "routed", 300)),
        &chat(),
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    let (status, _) = call(
        &st,
        &ca,
        Client::None,
        "POST",
        "/v1/decide",
        Some(&ok),
        &chat(),
    )
    .await
    .unwrap();
    assert_eq!(status, 401);
}

#[tokio::test]
async fn bad_certificates_never_get_in() {
    let ca = make_ca();
    let jwt = JwtSigner::new();
    let st = start("bad", &ca, &jwt).await;

    // Signed by a CA that is not in the bundle.
    let other = make_ca();
    let forged = svid(&other, KEEPER, false);
    assert!(
        call(
            &st,
            &ca,
            Client::Cert(&forged),
            "POST",
            "/v1/decide",
            None,
            &chat()
        )
        .await
        .is_none()
    );
    // Expired.
    let old = svid(&ca, KEEPER, true);
    assert!(
        call(
            &st,
            &ca,
            Client::Cert(&old),
            "POST",
            "/v1/decide",
            None,
            &chat()
        )
        .await
        .is_none()
    );
    // Right CA, but an ID in another trust domain: the handshake passes, the ID is not accepted.
    let foreign = svid(&ca, "spiffe://other.org/hived/acme/keeper", false);
    let (status, _) = call(
        &st,
        &ca,
        Client::Cert(&foreign),
        "POST",
        "/v1/decide",
        None,
        &chat(),
    )
    .await
    .unwrap();
    assert_eq!(status, 401);
}

#[tokio::test]
async fn svid_and_bundle_rotation_apply_without_a_restart() {
    let ca = make_ca();
    let jwt = JwtSigner::new();
    let st = start("rot", &ca, &jwt).await;
    let keeper = svid(&ca, KEEPER, false);
    assert_eq!(
        call(
            &st,
            &ca,
            Client::Cert(&keeper),
            "POST",
            "/v1/decide",
            None,
            &chat()
        )
        .await
        .unwrap()
        .0,
        200
    );

    // The agent rotates to a new CA and a new SVID for the router.
    let ca2 = make_ca();
    st.agent.x509.send_replace(x509_response(&ca2, ME));
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Peers under the old CA no longer pass; peers under the new one do.
    assert!(
        call(
            &st,
            &ca2,
            Client::Cert(&keeper),
            "POST",
            "/v1/decide",
            None,
            &chat()
        )
        .await
        .is_none()
    );
    let keeper2 = svid(&ca2, KEEPER, false);
    assert_eq!(
        call(
            &st,
            &ca2,
            Client::Cert(&keeper2),
            "POST",
            "/v1/decide",
            None,
            &chat()
        )
        .await
        .unwrap()
        .0,
        200
    );
    // An update for another trust domain is refused and the previous SVID stays.
    st.agent
        .x509
        .send_replace(x509_response(&ca2, "spiffe://evil.org/routed/x"));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(st.source.own_id().unwrap().as_str(), ME);
    assert_eq!(
        call(
            &st,
            &ca2,
            Client::Cert(&keeper2),
            "POST",
            "/v1/decide",
            None,
            &chat()
        )
        .await
        .unwrap()
        .0,
        200
    );
}

#[tokio::test]
async fn without_an_agent_the_router_does_not_become_ready() {
    let dir = tempdir::Dir::new("down");
    let source = SpiffeSource::new(&dir.0.join("nothing.sock"), TD).unwrap();
    source.spawn();
    assert!(source.wait_ready(Duration::from_millis(500)).await.is_err());
    // No identity yet: nothing is served as a peer.
    assert!(source.own_id().is_none());
}

#[test]
fn only_a_single_valid_in_domain_uri_san_names_a_peer() {
    let ca = make_ca();
    let dir = tempdir::Dir::new("san");
    let source = SpiffeSource::new(&dir.0.join("x.sock"), TD).unwrap();
    let id = |c: &Svid| source.peer_id_from_cert(&c.cert).map(|i| i.to_string());
    assert_eq!(id(&svid(&ca, KEEPER, false)).as_deref(), Some(KEEPER));
    assert_eq!(id(&svid(&ca, "spiffe://other.org/x", false)), None);

    let leaf = |sans: Vec<SanType>, is_ca: bool| {
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.subject_alt_names = sans;
        if is_ca {
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        }
        Svid {
            cert: p.signed_by(&key, &ca).unwrap().der().to_vec(),
            key: key.serialize_der(),
        }
    };
    let uri = |s: &str| SanType::URI(s.to_owned().try_into().unwrap());
    // Two URI SANs are ambiguous; none, a non-SPIFFE URI, or a DNS name only name nobody.
    assert_eq!(id(&leaf(vec![uri(KEEPER), uri(STRANGER)], false)), None);
    assert_eq!(id(&leaf(vec![], false)), None);
    assert_eq!(id(&leaf(vec![uri("https://example.org/x")], false)), None);
    assert_eq!(
        id(&leaf(
            vec![SanType::DnsName(
                "a.example.org".to_owned().try_into().unwrap()
            )],
            false
        )),
        None
    );
    // A CA certificate is not a workload identity.
    assert_eq!(id(&leaf(vec![uri(KEEPER)], true)), None);
    assert_eq!(
        id(&Svid {
            cert: vec![1, 2, 3],
            key: vec![]
        }),
        None
    );
}

/// ADR-0003 A.4: the SVID authenticates the hop, the Run token says for whom.
/// With both on, the forwarding path needs both, and the decision names both.
#[tokio::test]
async fn the_forwarded_api_can_require_the_certificate_and_a_run_token() {
    use routed_authn::runtoken::testing::{mint, signing_key, valid_claims};
    let ca = make_ca();
    let jwt = JwtSigner::new();
    let st = start_with("both", &ca, &jwt, true).await;
    let keeper = svid(&ca, KEEPER, false);
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    let token = mint(&signing_key(1), &valid_claims(now));

    // A Run token without the certificate, and the certificate without a token.
    let (s, _) = call(
        &st,
        &ca,
        Client::None,
        "POST",
        "/v1/chat/completions",
        Some(&token),
        &chat(),
    )
    .await
    .unwrap();
    assert_eq!(s, 401);
    let (s, _) = call(
        &st,
        &ca,
        Client::Cert(&keeper),
        "POST",
        "/v1/chat/completions",
        None,
        &chat(),
    )
    .await
    .unwrap();
    assert_eq!(s, 401);
    assert!(st.mock.recorded().await.is_empty());

    // Both: forwarded without the token, and the decision (dry run) names both.
    let (s, body) = call(
        &st,
        &ca,
        Client::Cert(&keeper),
        "POST",
        "/v1/chat/completions",
        Some(&token),
        &chat(),
    )
    .await
    .unwrap();
    assert_eq!(s, 200, "{body}");
    let rec = st.mock.recorded().await;
    assert_eq!(rec.len(), 1);
    assert!(rec[0].headers.iter().all(|(k, _)| k != "authorization"));
    let decide = call(
        &st,
        &ca,
        Client::Cert(&keeper),
        "POST",
        "/v1/decide",
        None,
        &chat(),
    )
    .await
    .unwrap();
    assert_eq!(decide.0, 200);
    let d: serde_json::Value = serde_json::from_str(&decide.1).unwrap();
    assert_eq!(d["spiffeId"], KEEPER);
    assert!(d.get("caller").is_none(), "/v1/decide takes no Run token");
}
