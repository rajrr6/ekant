//! The host side of a sandbox's network: an HTTP proxy on a Unix socket.
//!
//! Plain `http://` requests arrive in absolute form. HTTPS arrives as
//! `CONNECT host:port`; the proxy answers the TLS handshake itself with a
//! certificate from the sandbox's own authority, so it can check the method
//! and path of every request inside, add secrets, and open its own TLS
//! connection to the real server, which it verifies against the public web
//! roots.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1::SendRequest;
use hyper::header::{HOST, HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::{TcpStream, UnixListener};
use tokio::sync::Mutex;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use super::{LogEntry, SandboxNet, is_private, unix_ms};

type Body = BoxBody<Bytes, hyper::Error>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Open proxy connections one sandbox may hold at once.
const MAX_CONNECTIONS: usize = 256;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Headers meant for the proxy, never passed on.
const PROXY_HEADERS: [&str; 3] = ["proxy-authorization", "proxy-connection", "proxy-authenticate"];

/// Binds the sandbox's proxy socket. The folder around it guards access;
/// the socket itself is open so an unprivileged user in the sandbox can
/// connect.
pub fn bind(path: &Path) -> std::io::Result<UnixListener> {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    Ok(listener)
}

/// Serves proxy connections until the task is dropped.
pub async fn serve(listener: UnixListener, net: Arc<SandboxNet>) {
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    loop {
        let stream = match listener.accept().await {
            Ok((s, _)) => s,
            Err(e) => {
                tracing::warn!(sandbox = net.id(), "proxy accept: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
            tracing::warn!(sandbox = net.id(), "too many open proxy connections, refusing one");
            continue;
        };
        let net = Arc::clone(&net);
        tokio::spawn(async move {
            let _slot = slot;
            let svc_net = Arc::clone(&net);
            let svc = service_fn(move |req| handle(Arc::clone(&svc_net), req));
            if let Err(e) = hyper::server::conn::http1::Builder::new()
                .preserve_header_case(true)
                .serve_connection(TokioIo::new(stream), svc)
                .with_upgrades()
                .await
            {
                tracing::debug!(sandbox = net.id(), "proxy connection: {e}");
            }
        });
    }
}

fn text(status: StatusCode, msg: impl Into<String>) -> Response<Body> {
    let mut msg = msg.into();
    msg.push('\n');
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .header("x-ekant-egress", "refused")
        .body(Full::new(Bytes::from(msg)).map_err(|never| match never {}).boxed())
        .expect("valid response")
}

fn empty() -> Body {
    Empty::<Bytes>::new().map_err(|never| match never {}).boxed()
}

fn split_host(host: &str) -> String {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

async fn handle(net: Arc<SandboxNet>, req: Request<Incoming>) -> Result<Response<Body>, Infallible> {
    if req.method() == Method::CONNECT {
        let Some(authority) = req.uri().authority().cloned() else {
            return Ok(text(StatusCode::BAD_REQUEST, "CONNECT needs host:port"));
        };
        let host = split_host(authority.host());
        let port = authority.port_u16().unwrap_or(443);
        if !net.policy().allows_host(&host, port) {
            let reason = format!("{host}:{port} is not allowed by this sandbox's network rules");
            net.record(refused("CONNECT", &host, port, "", &reason));
            return Ok(text(StatusCode::FORBIDDEN, format!("ekant: {reason}")));
        }
        tokio::spawn(async move {
            match hyper::upgrade::on(req).await {
                Ok(upgraded) => intercept(net, upgraded, host, port).await,
                Err(e) => tracing::debug!("CONNECT upgrade: {e}"),
            }
        });
        return Ok(Response::new(empty()));
    }

    // Plain HTTP through the proxy uses an absolute URL.
    let uri = req.uri().clone();
    if uri.scheme_str() != Some("http") {
        return Ok(text(
            StatusCode::BAD_REQUEST,
            "ekant: send http:// requests with an absolute URL and https:// through CONNECT",
        ));
    }
    let Some(authority) = uri.authority() else {
        return Ok(text(StatusCode::BAD_REQUEST, "ekant: the URL has no host"));
    };
    let host = split_host(authority.host());
    let port = authority.port_u16().unwrap_or(80);
    let upstream = Mutex::new(None);
    Ok(forward(&net, req, &host, port, false, &upstream).await)
}

/// Terminates TLS from the sandbox and serves the requests inside it.
async fn intercept(net: Arc<SandboxNet>, upgraded: hyper::upgrade::Upgraded, host: String, port: u16) {
    let tls = match net.server_tls(&host) {
        Ok(cfg) => cfg,
        Err(e) => {
            tracing::warn!(sandbox = net.id(), host, "could not make a certificate: {e}");
            return;
        }
    };
    let accept = TlsAcceptor::from(tls).accept(TokioIo::new(upgraded));
    let stream = match tokio::time::timeout(HANDSHAKE_TIMEOUT, accept).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            net.record(refused(
                "CONNECT",
                &host,
                port,
                "",
                &format!("TLS from the sandbox failed: {e}"),
            ));
            return;
        }
        Err(_) => return,
    };
    // The name inside TLS must be the one the sandbox asked to connect to,
    // so a tunnel to one allowed host cannot carry requests for another.
    if let Some(sni) = stream.get_ref().1.server_name()
        && !sni.trim_end_matches('.').eq_ignore_ascii_case(&host)
    {
        net.record(refused(
            "CONNECT",
            &host,
            port,
            "",
            &format!("TLS asked for {sni}, not {host}"),
        ));
        return;
    }
    let upstream = Arc::new(Mutex::new(None));
    let svc_net = Arc::clone(&net);
    let svc = service_fn(move |req| {
        let net = Arc::clone(&svc_net);
        let host = host.clone();
        let upstream = Arc::clone(&upstream);
        async move { Ok::<_, Infallible>(forward(&net, req, &host, port, true, &upstream).await) }
    });
    if let Err(e) = hyper::server::conn::http1::Builder::new()
        .preserve_header_case(true)
        .serve_connection(TokioIo::new(stream), svc)
        .await
    {
        tracing::debug!(sandbox = net.id(), "tunnel: {e}");
    }
}

fn refused(method: &str, host: &str, port: u16, path: &str, reason: &str) -> LogEntry {
    LogEntry {
        time_ms: unix_ms(),
        method: method.to_string(),
        host: host.to_string(),
        port,
        path: path.to_string(),
        allowed: false,
        status: None,
        reason: Some(reason.to_string()),
        secrets_added: vec![],
        duration_ms: 0,
    }
}

/// Checks one request, adds secrets and sends it upstream.
async fn forward(
    net: &SandboxNet,
    req: Request<Incoming>,
    host: &str,
    port: u16,
    tls: bool,
    upstream: &Mutex<Option<SendRequest<Body>>>,
) -> Response<Body> {
    let started = Instant::now();
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let policy = net.policy();
    if !policy.allows_request(host, port, &method, &path) {
        let reason = format!("{method} {host}{path} is not allowed by this sandbox's network rules");
        net.record(refused(&method, host, port, &path, &reason));
        return text(StatusCode::FORBIDDEN, format!("ekant: {reason}"));
    }

    let (mut parts, body) = req.into_parts();
    let origin_form = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/")
        .to_string();
    parts.uri = match origin_form.parse() {
        Ok(u) => u,
        Err(_) => return text(StatusCode::BAD_REQUEST, "ekant: bad request path"),
    };
    for h in PROXY_HEADERS {
        parts.headers.remove(h);
    }
    let default_port = if tls { 443 } else { 80 };
    let host_header = if port == default_port {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    if let Ok(v) = HeaderValue::from_str(&host_header) {
        parts.headers.insert(HOST, v);
    }
    let mut secrets_added = Vec::new();
    for secret in policy.secrets_for(host) {
        // Validated when the rules were set.
        if let (Ok(name), Ok(mut value)) = (
            HeaderName::from_bytes(secret.header.as_bytes()),
            HeaderValue::from_str(&secret.value),
        ) {
            value.set_sensitive(true);
            parts.headers.insert(name, value);
            secrets_added.push(secret.header.clone());
        }
    }
    let req = Request::from_parts(parts, body.boxed());

    let mut entry = LogEntry {
        time_ms: unix_ms(),
        method,
        host: host.to_string(),
        port,
        path,
        allowed: true,
        status: None,
        reason: None,
        secrets_added,
        duration_ms: 0,
    };

    let mut guard = upstream.lock().await;
    if guard.as_ref().is_none_or(|s| s.is_closed()) {
        match connect(net, host, port, tls).await {
            Ok(sender) => *guard = Some(sender),
            Err(reason) => {
                entry.allowed = !reason.refused;
                entry.reason = Some(reason.message.clone());
                entry.duration_ms = started.elapsed().as_millis() as u64;
                net.record(entry);
                let status = if reason.refused {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::BAD_GATEWAY
                };
                return text(status, format!("ekant: {}", reason.message));
            }
        }
    }
    let sender = guard.as_mut().expect("connected above");
    let result = sender.send_request(req).await;
    drop(guard);
    entry.duration_ms = started.elapsed().as_millis() as u64;
    match result {
        Ok(resp) => {
            entry.status = Some(resp.status().as_u16());
            net.record(entry);
            resp.map(|b| b.boxed())
        }
        Err(e) => {
            entry.reason = Some(format!("upstream: {e}"));
            net.record(entry);
            text(StatusCode::BAD_GATEWAY, format!("ekant: {host} did not answer: {e}"))
        }
    }
}

struct ConnectError {
    /// Refused by a rule, rather than failed.
    refused: bool,
    message: String,
}

fn failed(message: String) -> ConnectError {
    ConnectError {
        refused: false,
        message,
    }
}

async fn connect(net: &SandboxNet, host: &str, port: u16, tls: bool) -> Result<SendRequest<Body>, ConnectError> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| failed(format!("could not resolve {host}: {e}")))?
        .collect();
    let allowed: Vec<SocketAddr> = addrs
        .iter()
        .copied()
        .filter(|a| net.config.allow_private || !is_private(a.ip()))
        .collect();
    if allowed.is_empty() {
        return Err(ConnectError {
            refused: !addrs.is_empty(),
            message: if addrs.is_empty() {
                format!("{host} has no address")
            } else {
                format!("{host} resolves only to private addresses, which this server does not allow")
            },
        });
    }
    let mut last = String::new();
    let mut tcp = None;
    for addr in allowed {
        match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(s)) => {
                tcp = Some(s);
                break;
            }
            Ok(Err(e)) => last = e.to_string(),
            Err(_) => last = "timed out".into(),
        }
    }
    let tcp = tcp.ok_or_else(|| failed(format!("could not connect to {host}:{port}: {last}")))?;
    let _ = tcp.set_nodelay(true);
    if tls {
        let name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|e| failed(format!("bad server name {host}: {e}")))?;
        let connect = TlsConnector::from(Arc::clone(&net.config.client_tls)).connect(name, tcp);
        let stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, connect)
            .await
            .map_err(|_| failed(format!("TLS to {host} timed out")))?
            .map_err(|e| failed(format!("TLS to {host} failed: {e}")))?;
        handshake(TokioIo::new(stream)).await
    } else {
        handshake(TokioIo::new(tcp)).await
    }
}

async fn handshake<I>(io: I) -> Result<SendRequest<Body>, ConnectError>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (sender, conn) = hyper::client::conn::http1::Builder::new()
        .preserve_header_case(true)
        .handshake(io)
        .await
        .map_err(|e| failed(format!("HTTP to upstream failed: {e}")))?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            tracing::debug!("upstream connection: {e}");
        }
    });
    Ok(sender)
}
