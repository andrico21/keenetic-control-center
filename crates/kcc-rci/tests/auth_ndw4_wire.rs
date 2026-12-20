//! A failed ndw4 exchange is logged with the class of the failure, the status class and the
//! cookie count of the answer that broke it, and the error the caller sees stays the one the
//! failure always gave. A proxy between the client and the fixture changes one answer.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#![expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#![expect(
    clippy::tests_outside_test_module,
    reason = "this integration-test crate contains only tests"
)]

extern crate alloc;

use alloc::sync::Arc;
use core::{
    error::Error,
    net::SocketAddr,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use axum::{
    Router,
    body::{Body, Bytes},
    extract::State,
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header},
    response::Response,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use kcc_rci::{
    AuthError, LocalCause, OutboundPolicy, RciError, TlsMode, TransportCause,
    auth::Credentials,
    auth_options::{Mode, Options},
    crypto,
    session::{HttpTimeouts, Manager},
};
use kcc_testkit::{
    auth_fixture::{self, Hang, Ndw4Header, Options as Fixture},
    log_capture,
};
use reqwest::redirect::Policy;
use secrecy::SecretString;
use tokio::net::TcpListener;

/// How long one request may take before the client gives up on a router that stopped
/// answering.
///
/// Real time on purpose: a paused clock jumps to the timeout whenever the runtime is idle
/// between two loopback answers, which ends the exchange at a different request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(3);

/// Fallible integration-test result.
type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

/// What the proxy changes in the answer of one request.
enum Change {
    /// Removes the `X-NDM-Data` header.
    DropData,
    /// Replaces the `X-NDM-Data` header with this text.
    Data(String),
    /// Replaces the status.
    Status(u16),
    /// Adds a `Set-Cookie` header with these bytes.
    Cookie(Vec<u8>),
    /// Points the offered endpoint at this path.
    Endpoint(&'static str),
}

/// The proxy: forwards every request to the fixture and applies `script` to the answers.
struct Proxy {
    /// Client to the fixture.
    client: reqwest::Client,
    /// The fixture's address.
    upstream: SocketAddr,
    /// Changes by the index of the request they apply to (0 is the probe, 1 the challenge, 2
    /// the proof, 3 the confirmation, 4 the session check).
    script: Vec<(usize, Change)>,
    /// How many requests arrived.
    seen: AtomicUsize,
}

/// A JSON object, base64 encoded as the router sends it.
fn data(json: &serde_json::Value) -> String {
    STANDARD.encode(json.to_string())
}

/// Forwards one request and changes the answer as the script says.
async fn forward(
    State(proxy): State<Arc<Proxy>>,
    (method, uri, headers, body): (Method, Uri, HeaderMap, Bytes),
) -> Result<Response, StatusCode> {
    let index = proxy.seen.fetch_add(1, Ordering::SeqCst);
    let mut request = proxy
        .client
        .request(method, format!("http://{}{uri}", proxy.upstream))
        .body(body);
    for (name, value) in &headers {
        if ![header::HOST, header::CONTENT_LENGTH, header::CONNECTION].contains(name) {
            request = request.header(name, value);
        }
    }
    let answer = request
        .send()
        .await
        .map_err(|_error| StatusCode::BAD_GATEWAY)?;
    let mut status = answer.status();
    let mut kept = HeaderMap::new();
    for (name, value) in answer.headers() {
        if ![
            header::CONTENT_LENGTH,
            header::TRANSFER_ENCODING,
            header::CONNECTION,
        ]
        .contains(name)
        {
            let _: bool = kept.append(name, value.clone());
        }
    }
    let payload = answer
        .bytes()
        .await
        .map_err(|_error| StatusCode::BAD_GATEWAY)?;
    let data_name = HeaderName::from_static("x-ndm-data");
    for change in proxy
        .script
        .iter()
        .filter(|(at, _)| *at == index)
        .map(|(_, change)| change)
    {
        match change {
            Change::DropData => drop(kept.remove(&data_name)),
            Change::Data(text) => {
                drop(
                    kept.insert(
                        data_name.clone(),
                        HeaderValue::from_str(text)
                            .map_err(|_error| StatusCode::INTERNAL_SERVER_ERROR)?,
                    ),
                );
            }
            Change::Status(code) => {
                status = StatusCode::from_u16(*code)
                    .map_err(|_error| StatusCode::INTERNAL_SERVER_ERROR)?;
            }
            Change::Cookie(raw) => {
                let value = HeaderValue::from_bytes(raw)
                    .map_err(|_error| StatusCode::INTERNAL_SERVER_ERROR)?;
                let _: bool = kept.append(header::SET_COOKIE, value);
            }
            Change::Endpoint(path) => {
                let offers: Vec<HeaderValue> = kept
                    .get_all(header::WWW_AUTHENTICATE)
                    .iter()
                    .filter_map(|value| value.to_str().ok())
                    .filter_map(|text| {
                        HeaderValue::from_str(
                            &text.replace("endpoint=\"/auth\"", &format!("endpoint=\"{path}\"")),
                        )
                        .ok()
                    })
                    .collect();
                drop(kept.remove(header::WWW_AUTHENTICATE));
                for offer in offers {
                    let _: bool = kept.append(header::WWW_AUTHENTICATE, offer);
                }
            }
        }
    }
    let mut response = Response::new(Body::from(payload));
    *response.status_mut() = status;
    *response.headers_mut() = kept;
    Ok(response)
}

/// The line of the one failed exchange a sign-in through the proxy logged, and the error.
async fn sign_in(
    script: Vec<(usize, Change)>,
    fixture: Fixture,
) -> Result<(RciError, Vec<String>), Box<dyn Error + Send + Sync>> {
    crypto::install_default()?;
    let (logs, _guard) = log_capture::start();
    let (upstream, handle, _counts) = auth_fixture::spawn(fixture).await?;
    let proxy = Arc::new(Proxy {
        client: reqwest::Client::builder()
            .redirect(Policy::none())
            .build()?,
        upstream,
        script,
        seen: AtomicUsize::new(0),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let app = Router::new()
        .fallback(
            |state: State<Arc<Proxy>>,
             method: Method,
             uri: Uri,
             headers: HeaderMap,
             body: Bytes| { forward(state, (method, uri, headers, body)) },
        )
        .with_state(proxy);
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    let mut options = Options::default();
    options.mode = Mode::Ndw4;
    let router = format!("http://{address}").parse()?;
    let builder = OutboundPolicy::default()
        .with_loopback(true)
        .client_builder(&router, &TlsMode::Verify, HttpTimeouts::default())
        .await?
        .timeout(REQUEST_TIMEOUT);
    let manager = Manager::with_options_and_client_builder(
        router,
        Some(Credentials::new(
            "admin".to_owned(),
            SecretString::from("admin"),
        )),
        options,
        builder,
    )?
    .with_log_id("router-52".to_owned());
    let result = manager.ensure_session().await;
    server.abort();
    handle.shutdown().await?;
    let lines = logs
        .lines_at("WARN")
        .into_iter()
        .filter(|line| line.contains("ndw4 exchange failed"))
        .collect();
    Ok((result.err().ok_or("the sign-in succeeded")?, lines))
}

/// The value of `name` in a log `line`.
fn field<'line>(line: &'line str, name: &str) -> Option<&'line str> {
    let (_, rest) = line.split_once(&format!(" {name}="))?;
    rest.split_whitespace().next()
}

/// One changed answer and what the line and the error must be.
struct Case {
    /// What goes wrong.
    name: &'static str,
    /// The changes.
    script: Vec<(usize, Change)>,
    /// Whether the caller sees the expected error.
    error: fn(&RciError) -> bool,
    /// The request that ended the exchange.
    phase: &'static str,
    /// The status and its class, when an answer arrived.
    status: Option<(&'static str, &'static str)>,
    /// The class of the failure.
    kind: &'static str,
    /// The `Set-Cookie` headers of the answer.
    set_cookies: &'static str,
}

/// The error of every failure that the router's reply causes.
const fn rejected(error: &RciError) -> bool {
    matches!(error, RciError::Auth(AuthError::Rejected))
}

/// The error of every failure of the router's signature.
const fn bad_signature(error: &RciError) -> bool {
    matches!(error, RciError::Auth(AuthError::ServerSignatureMismatch))
}

/// The error of a cookie the client cannot hold.
const fn cookie_header(error: &RciError) -> bool {
    matches!(
        error,
        RciError::Transport(TransportCause::Local(LocalCause::Header))
    )
}

/// A cookie whose value is not ASCII.
fn unusable_cookie() -> Change {
    let mut raw = b"AUTHFIXTURE=caf".to_vec();
    raw.extend_from_slice(&[0xe9]);
    Change::Cookie(raw)
}

/// Every answer of the exchange that the journal must tell apart, changed one at a time.
fn cases() -> Vec<Case> {
    let mut list = vec![
        Case {
            name: "challenge without data",
            script: vec![(1, Change::DropData)],
            error: rejected,
            phase: "1",
            status: Some(("401", "4xx")),
            kind: "no_data",
            set_cookies: "0",
        },
        Case {
            name: "challenge with oversized data",
            script: vec![(1, Change::Data("A".repeat(9000)))],
            error: rejected,
            phase: "1",
            status: Some(("401", "4xx")),
            kind: "data_too_long",
            set_cookies: "0",
        },
        Case {
            name: "signature missing",
            script: vec![(2, Change::Data(data(&serde_json::json!({}))))],
            error: bad_signature,
            phase: "2",
            status: Some(("401", "4xx")),
            kind: "signature_missing",
            set_cookies: "0",
        },
        Case {
            name: "signature not base64",
            script: vec![(
                2,
                Change::Data(data(&serde_json::json!({"signature": "!"}))),
            )],
            error: bad_signature,
            phase: "2",
            status: Some(("401", "4xx")),
            kind: "signature_encoding",
            set_cookies: "0",
        },
        Case {
            name: "server error at the confirmation",
            script: vec![(3, Change::Status(500))],
            error: rejected,
            phase: "3",
            status: Some(("500", "5xx")),
            kind: "status_not_ok",
            set_cookies: "0",
        },
        Case {
            name: "redirect at the confirmation",
            script: vec![(3, Change::Status(302))],
            error: rejected,
            phase: "3",
            status: Some(("302", "3xx")),
            kind: "status_not_ok",
            set_cookies: "0",
        },
        Case {
            name: "a cookie beside the refusal",
            script: vec![
                (3, Change::Status(403)),
                (3, Change::Cookie(b"other=1; Path=/".to_vec())),
            ],
            error: rejected,
            phase: "3",
            status: Some(("403", "4xx")),
            kind: "status_not_ok",
            set_cookies: "1",
        },
        Case {
            name: "endpoint off the router",
            script: vec![(0, Change::Endpoint("//elsewhere.invalid/auth"))],
            error: rejected,
            phase: "1",
            status: None,
            kind: "endpoint_refused",
            set_cookies: "0",
        },
    ];
    for (index, phase, status) in [
        (1, "1", "401"),
        (2, "2", "401"),
        (3, "3", "200"),
        (4, "check", "200"),
    ] {
        list.push(Case {
            name: "a cookie the client cannot hold",
            script: vec![(index, unusable_cookie())],
            error: cookie_header,
            phase,
            status: Some((status, if status == "200" { "2xx" } else { "4xx" })),
            kind: "cookie_unusable",
            set_cookies: "1",
        });
    }
    list
}

/// Each answer that breaks the exchange is named by its class, status class and cookie count, and
/// the caller gets the error the failure has always given.
// NOT cancel-safe: owns a router and a proxy per case.
#[tokio::test]
async fn a_changed_answer_is_named_by_class_status_and_cookies() -> TestResult {
    for case in cases() {
        let mut fixture = Fixture::default();
        fixture.ndw4_header = Ndw4Header::Keenetic52;
        let (error, lines) = sign_in(case.script, fixture).await?;
        assert!((case.error)(&error), "{}: {error:?}", case.name);
        assert_eq!(lines.len(), 1, "{}: {lines:?}", case.name);
        let line = lines.first().map_or_default(String::as_str);
        assert_eq!(
            field(line, "phase"),
            Some(case.phase),
            "{}: {line}",
            case.name
        );
        assert_eq!(
            field(line, "kind"),
            Some(case.kind),
            "{}: {line}",
            case.name
        );
        assert_eq!(
            field(line, "set_cookies"),
            Some(case.set_cookies),
            "{}: {line}",
            case.name
        );
        assert_eq!(
            field(line, "status"),
            case.status.map(|(code, _)| code),
            "{}: {line}",
            case.name
        );
        assert_eq!(
            field(line, "status_class"),
            case.status.map(|(_, class)| class),
            "{}: {line}",
            case.name
        );
    }
    Ok(())
}

/// A router that stops answering ends the exchange with the class of the transport error.
// NOT cancel-safe: owns a router and a proxy.
#[tokio::test]
async fn a_router_that_stops_answering_is_named_by_its_transport_error() -> TestResult {
    let mut fixture = Fixture::default();
    fixture.ndw4_header = Ndw4Header::Keenetic52;
    fixture.hang = Hang::Ndw4Phases;
    let (error, lines) = sign_in(Vec::new(), fixture).await?;
    assert!(matches!(error, RciError::Timeout), "{error:?}");
    let line = lines.first().map_or_default(String::as_str);
    assert_eq!(field(line, "phase"), Some("1"), "{line}");
    assert_eq!(field(line, "kind"), Some("timeout"), "{line}");
    assert_eq!(field(line, "status"), None, "{line}");
    Ok(())
}
