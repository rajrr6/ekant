//! The network proxy, end to end with a real client (curl) and a local
//! stand-in for an outside API. No sandbox is needed: the test plays the
//! agent's part by passing a TCP port on 127.0.0.1 to the proxy socket.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use ekant::egress::{AllowRule, EgressConfig, Policy, SandboxNet, SecretRule, proxy};
use tokio::net::{TcpListener, UnixStream};

struct Rig {
    net: Arc<SandboxNet>,
    proxy_port: u16,
    ca_file: PathBuf,
    _dir: tempfile::TempDir,
}

async fn rig(upstream_ca: &str, allow_private: bool) -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let config = EgressConfig::new(Some(upstream_ca.as_bytes()), allow_private).unwrap();
    let net = SandboxNet::new("sb_test", Arc::new(config)).unwrap();
    let sock = dir.path().join("egress.sock");
    let listener = proxy::bind(&sock).unwrap();
    tokio::spawn(proxy::serve(listener, Arc::clone(&net)));

    // What the agent does inside a sandbox: 127.0.0.1 -> proxy socket.
    let bridge = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = bridge.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = bridge.accept().await else {
                continue;
            };
            let sock = sock.clone();
            tokio::spawn(async move {
                if let Ok(mut unix) = UnixStream::connect(&sock).await {
                    let _ = tokio::io::copy_bidirectional(&mut tcp, &mut unix).await;
                }
            });
        }
    });
    let ca_file = dir.path().join("ca.pem");
    std::fs::write(&ca_file, net.ca_pem()).unwrap();
    Rig {
        net,
        proxy_port,
        ca_file,
        _dir: dir,
    }
}

struct Out {
    body: String,
    code: String,
    connect_code: String,
}

async fn curl(rig: &Rig, extra: &[&str], url: &str) -> Out {
    curl_with_ca(rig, &rig.ca_file, extra, url).await
}

async fn curl_with_ca(rig: &Rig, ca: &Path, extra: &[&str], url: &str) -> Out {
    let out = tokio::process::Command::new("curl")
        .args(["-sS", "--max-time", "10", "--noproxy", ""])
        .arg("--proxy")
        .arg(format!("http://127.0.0.1:{}", rig.proxy_port))
        .arg("--cacert")
        .arg(ca)
        .args(["-w", "\n%{http_code} %{http_connect}"])
        .args(extra)
        .arg(url)
        .output()
        .await
        .expect("curl runs");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let (body, codes) = text.rsplit_once('\n').unwrap_or(("", &text));
    let mut codes = codes.split_whitespace();
    Out {
        body: body.to_string(),
        code: codes.next().unwrap_or("").to_string(),
        connect_code: codes.next().unwrap_or("").to_string(),
    }
}

fn have_curl() -> bool {
    let ok = std::process::Command::new("curl").arg("--version").output().is_ok();
    if !ok {
        eprintln!("skipping: curl is not installed");
    }
    ok
}

fn policy(https: u16, http: u16) -> Policy {
    Policy {
        allow: vec![AllowRule {
            host: "localhost".into(),
            methods: vec!["GET".into()],
            paths: vec!["/auth".into(), "/ok/**".into(), "/proxy-headers".into()],
            ports: vec![https, http],
        }],
        secrets: vec![SecretRule {
            host: "localhost".into(),
            header: "Authorization".into(),
            value: common::SECRET.into(),
        }],
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rules_secrets_and_log() {
    if !have_curl() {
        return;
    }
    let up = common::start().await;
    let rig = rig(&up.ca_pem, true).await;
    let (hp, p) = (up.https.port(), up.http.port());

    // No rules yet: nothing goes out.
    let out = curl(&rig, &[], &format!("https://localhost:{hp}/auth")).await;
    assert_eq!(out.connect_code, "403", "{}", out.body);

    rig.net.set_policy(policy(hp, p)).unwrap();

    // The secret is added on the way out; the sandbox never sends it.
    let out = curl(&rig, &[], &format!("https://localhost:{hp}/auth")).await;
    assert_eq!((out.code.as_str(), out.body.as_str()), ("200", "authorized"));
    // It overrides whatever the sandbox puts there.
    let out = curl(
        &rig,
        &["-H", "Authorization: Bearer fake"],
        &format!("https://localhost:{hp}/auth"),
    )
    .await;
    assert_eq!(out.body, "authorized");
    // Plain HTTP gets it too.
    let out = curl(&rig, &[], &format!("http://localhost:{p}/auth")).await;
    assert_eq!((out.code.as_str(), out.body.as_str()), ("200", "authorized"));
    // Proxy credentials are never passed on.
    let out = curl(
        &rig,
        &["--proxy-user", "a:b"],
        &format!("http://localhost:{p}/proxy-headers"),
    )
    .await;
    assert_eq!(out.body, "clean");

    let out = curl(&rig, &[], &format!("https://localhost:{hp}/ok/a/b")).await;
    assert_eq!((out.code.as_str(), out.body.as_str()), ("200", "ok GET /ok/a/b"));

    // Method, path and host rules.
    let out = curl(&rig, &["-X", "POST"], &format!("https://localhost:{hp}/ok/a")).await;
    assert_eq!(out.code, "403", "{}", out.body);
    assert!(out.body.contains("not allowed"), "{}", out.body);
    let out = curl(&rig, &[], &format!("https://localhost:{hp}/admin")).await;
    assert_eq!(out.code, "403");
    let out = curl(&rig, &[], &format!("https://127.0.0.1:{hp}/auth")).await;
    assert_eq!(out.connect_code, "403");
    let out = curl(&rig, &[], &format!("http://127.0.0.1:{p}/auth")).await;
    assert_eq!(out.code, "403");

    // A certificate from any other authority is not trusted by the client,
    // and the proxy's certificate is not trusted by anything but this sandbox.
    let other = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(other.path(), &up.ca_pem).unwrap();
    let out = curl_with_ca(&rig, other.path(), &[], &format!("https://localhost:{hp}/auth")).await;
    assert_eq!(out.code, "000");

    // Rules change on the fly.
    let mut wider = policy(hp, p);
    wider.allow[0].methods.push("POST".into());
    rig.net.set_policy(wider).unwrap();
    let out = curl(&rig, &["-X", "POST"], &format!("https://localhost:{hp}/ok/a")).await;
    assert_eq!((out.code.as_str(), out.body.as_str()), ("200", "ok POST /ok/a"));

    // Every call is logged, without secret values or query strings.
    let log = rig.net.log();
    assert!(log.len() >= 10, "{log:?}");
    let json = serde_json::to_string(&log).unwrap();
    assert!(!json.contains("s3cret"), "{json}");
    assert!(
        log.iter()
            .any(|e| e.allowed && e.path == "/auth" && e.secrets_added == ["Authorization"])
    );
    assert!(log.iter().any(|e| !e.allowed && e.path == "/admin"));
    assert!(log.iter().any(|e| !e.allowed && e.host == "127.0.0.1"));
    let view = serde_json::to_string(&rig.net.policy().view()).unwrap();
    assert!(!view.contains("s3cret"), "{view}");
}

#[tokio::test(flavor = "multi_thread")]
async fn private_addresses_are_refused_by_default() {
    if !have_curl() {
        return;
    }
    let up = common::start().await;
    let rig = rig(&up.ca_pem, false).await;
    let (hp, p) = (up.https.port(), up.http.port());
    rig.net.set_policy(policy(hp, p)).unwrap();
    for url in [
        format!("https://localhost:{hp}/auth"),
        format!("http://localhost:{p}/auth"),
    ] {
        let out = curl(&rig, &[], &url).await;
        assert_eq!(out.code, "403", "{url}: {}", out.body);
        assert!(out.body.contains("private"), "{}", out.body);
    }
    assert!(rig.net.log().iter().all(|e| !e.allowed));
}
