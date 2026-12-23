//! A small HTTPS and HTTP server for network tests. It stands in for an
//! outside API: `/auth` answers whether the expected secret arrived, and
//! every other path echoes the method and path.

#![allow(dead_code)]

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::Full;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

pub const SECRET: &str = "Bearer s3cret-value-never-in-the-sandbox";

pub struct Upstream {
    pub https: SocketAddr,
    pub http: SocketAddr,
    /// The CA that signed the HTTPS server's certificate, in PEM.
    pub ca_pem: String,
}

async fn answer(req: Request<hyper::body::Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let body = match req.uri().path() {
        "/auth" => {
            let got = req.headers().get("authorization").and_then(|v| v.to_str().ok());
            if got == Some(SECRET) {
                "authorized".to_string()
            } else {
                "no secret".to_string()
            }
        }
        "/proxy-headers" => {
            if req.headers().contains_key("proxy-authorization") {
                "leaked".into()
            } else {
                "clean".into()
            }
        }
        path => format!("ok {} {path}", req.method()),
    };
    Ok(Response::new(Full::new(Bytes::from(body))))
}

pub async fn start() -> Upstream {
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(ca_params, KeyPair::generate().unwrap()).unwrap();
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .signed_by(&key, &ca)
        .unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));

    let https = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https_addr = https.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = https.accept().await else { continue };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(tcp).await {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), service_fn(answer))
                        .await;
                }
            });
        }
    });
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = http.accept().await else { continue };
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), service_fn(answer))
                    .await;
            });
        }
    });
    Upstream {
        https: https_addr,
        http: http_addr,
        ca_pem: ca.pem(),
    }
}
