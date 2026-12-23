//! API tests against an in-process backend that hands requests straight to
//! the agent's handler. No isolation; for tests only.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use ekant::api::{AppState, router};
use ekant::backend::{Backend, BackendError, SandboxSpec, TemplateInfo};
use ekant::manager::{Limits, Manager};
use ekant_proto::{Request as AgentRequest, Response as AgentResponse};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

const KEY: &str = "test-key-0123456789";

#[derive(Default)]
struct InProcess {
    live: Mutex<HashSet<String>>,
    destroyed: Mutex<Vec<String>>,
    created: Mutex<Vec<String>>,
    paused: Mutex<HashSet<String>>,
    templates: Mutex<Vec<TemplateInfo>>,
}

#[async_trait]
impl Backend for InProcess {
    fn kind(&self) -> &'static str {
        "in-process"
    }

    async fn create(&self, id: &str, spec: &SandboxSpec) -> Result<(), BackendError> {
        if spec.image.as_deref() == Some("broken") {
            return Err(BackendError::Start("image broken does not exist".into()));
        }
        if !self.live.lock().unwrap().insert(id.to_string()) {
            return Err(BackendError::Start(format!("{id} already exists")));
        }
        self.created.lock().unwrap().push(id.to_string());
        Ok(())
    }

    async fn call(&self, id: &str, req: &AgentRequest, _timeout: Duration) -> Result<AgentResponse, BackendError> {
        if !self.live.lock().unwrap().contains(id) {
            return Err(BackendError::Transport("gone".into()));
        }
        // Here the "sandbox" is this test process: never kill everything.
        if matches!(req, AgentRequest::KillAll) {
            return Ok(AgentResponse::Killed { processes: 0 });
        }
        if matches!(req, AgentRequest::Reseed { .. }) {
            return Ok(AgentResponse::Reseeded { forced: false });
        }
        if self.paused.lock().unwrap().contains(id) {
            return Err(BackendError::Timeout);
        }
        let req = req.clone();
        Ok(tokio::task::spawn_blocking(move || ekant_agent::handle(req))
            .await
            .unwrap())
    }

    async fn pause(&self, id: &str) -> Result<(), BackendError> {
        self.paused.lock().unwrap().insert(id.to_string());
        Ok(())
    }

    async fn resume(&self, id: &str) -> Result<(), BackendError> {
        self.paused.lock().unwrap().remove(id);
        Ok(())
    }

    async fn save(&self, _id: &str, name: &str) -> Result<TemplateInfo, BackendError> {
        let info = TemplateInfo {
            name: name.to_string(),
            cpus: 2,
            memory_mb: 256,
            created_at: 1,
            keeps_processes: true,
        };
        self.templates.lock().unwrap().push(info.clone());
        Ok(info)
    }

    async fn create_from(&self, id: &str, name: &str) -> Result<TemplateInfo, BackendError> {
        let info = self
            .templates
            .lock()
            .unwrap()
            .iter()
            .find(|t| t.name == name)
            .cloned()
            .ok_or_else(|| BackendError::Unsupported(format!("no template named {name}")))?;
        self.live.lock().unwrap().insert(id.to_string());
        self.created.lock().unwrap().push(id.to_string());
        Ok(info)
    }

    async fn templates(&self) -> Vec<TemplateInfo> {
        self.templates
            .lock()
            .unwrap()
            .iter()
            .filter(|t| !t.name.starts_with('_'))
            .cloned()
            .collect()
    }

    async fn delete_template(&self, name: &str) -> Result<(), BackendError> {
        self.templates.lock().unwrap().retain(|t| t.name != name);
        Ok(())
    }

    async fn destroy(&self, id: &str) -> Result<(), BackendError> {
        self.live.lock().unwrap().remove(id);
        self.destroyed.lock().unwrap().push(id.to_string());
        Ok(())
    }
}

fn setup(limits: Limits) -> (Router, Arc<Manager>, Arc<InProcess>) {
    let backend = Arc::new(InProcess::default());
    let manager = Manager::new(backend.clone(), limits);
    let app = router(AppState {
        manager: manager.clone(),
        api_key: Some(Arc::new(KEY.to_string())),
    });
    (app, manager, backend)
}

async fn send(app: &Router, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {KEY}"))
        .header("content-type", "application/json")
        .body(body.map(|b| Body::from(b.to_string())).unwrap_or_else(Body::empty))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, value)
}

async fn new_sandbox(app: &Router) -> String {
    let (status, body) = send(app, "POST", "/v1/sandboxes", None).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn health_needs_no_key() {
    let (app, _, _) = setup(Limits::default());
    let resp = app
        .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn v1_needs_the_key() {
    let (app, _, _) = setup(Limits::default());
    for auth in [None, Some("Bearer wrong-key-000000000"), Some(KEY)] {
        let mut req = Request::get("/v1/sandboxes");
        if let Some(a) = auth {
            req = req.header("authorization", a);
        }
        let resp = app.clone().oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "auth {auth:?}");
    }
}

#[tokio::test]
async fn sandbox_lifecycle() {
    let (app, _, backend) = setup(Limits::default());
    let (status, body) = send(
        &app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"cpus": 2, "memory_mb": 256})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let id = body["id"].as_str().unwrap().to_string();
    assert!(id.starts_with("sb_"));
    assert_eq!(body["cpus"], 2);
    assert_eq!(body["memory_mb"], 256);
    assert_eq!(body["backend"], "in-process");
    assert!(body["expires_at"].as_u64().unwrap() > body["created_at"].as_u64().unwrap());

    let (status, body) = send(&app, "GET", "/v1/sandboxes", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["sandboxes"].as_array().unwrap().len(), 1);

    let (status, body) = send(&app, "GET", &format!("/v1/sandboxes/{id}"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["id"], id.as_str());

    let (status, _) = send(&app, "DELETE", &format!("/v1/sandboxes/{id}"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(backend.destroyed.lock().unwrap().as_slice(), std::slice::from_ref(&id));

    let (status, _) = send(&app, "GET", &format!("/v1/sandboxes/{id}"), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = send(&app, "DELETE", &format!("/v1/sandboxes/{id}"), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn exec_with_argv_and_shell_string() {
    let (app, _, _) = setup(Limits::default());
    let id = new_sandbox(&app).await;

    let (status, body) = send(
        &app,
        "POST",
        &format!("/v1/sandboxes/{id}/exec"),
        Some(json!({"cmd": ["echo", "namaste"]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["exit_code"], 0);
    assert_eq!(body["stdout"], "namaste\n");

    let (status, body) = send(
        &app,
        "POST",
        &format!("/v1/sandboxes/{id}/exec"),
        Some(json!({"cmd": "echo $X; cat; exit 7", "env": {"X": "y"}, "stdin": "in"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["exit_code"], 7);
    assert_eq!(body["stdout"], "y\nin");
}

#[tokio::test]
async fn exec_timeout_is_reported() {
    let (app, _, _) = setup(Limits::default());
    let id = new_sandbox(&app).await;
    let (status, body) = send(
        &app,
        "POST",
        &format!("/v1/sandboxes/{id}/exec"),
        Some(json!({"cmd": "sleep 10", "timeout_secs": 1})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["timed_out"], true);
    assert_eq!(body["exit_code"], Value::Null);
}

#[tokio::test]
async fn bad_requests_are_refused() {
    let (app, _, _) = setup(Limits::default());
    let id = new_sandbox(&app).await;
    let exec = format!("/v1/sandboxes/{id}/exec");
    for body in [
        json!({"cmd": []}),
        json!({"cmd": ""}),
        json!({"cmd": "true", "timeout_secs": 0}),
        json!({"nope": 1}),
    ] {
        let (status, _) = send(&app, "POST", &exec, Some(body.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    let (status, body) = send(&app, "POST", &exec, Some(json!({"cmd": ["/no/such/thing"]}))).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body["error"].as_str().unwrap().contains("could not start"));

    for body in [
        json!({"cpus": 0}),
        json!({"cpus": 99}),
        json!({"memory_mb": 1}),
        json!({"ttl_secs": 0}),
        json!({"image": "-v"}),
    ] {
        let (status, _) = send(&app, "POST", "/v1/sandboxes", Some(body.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    let (status, _) = send(
        &app,
        "POST",
        "/v1/sandboxes/sb_missing/exec",
        Some(json!({"cmd": "true"})),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn failed_start_frees_the_slot() {
    let (app, manager, _) = setup(Limits::default());
    let (status, body) = send(&app, "POST", "/v1/sandboxes", Some(json!({"image": "broken"}))).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(body["error"].as_str().unwrap().contains("broken"));
    assert!(manager.list().await.is_empty());
}

#[tokio::test]
async fn limit_on_sandboxes() {
    let (app, _, _) = setup(Limits {
        max_sandboxes: 2,
        ..Limits::default()
    });
    new_sandbox(&app).await;
    new_sandbox(&app).await;
    let (status, _) = send(&app, "POST", "/v1/sandboxes", None).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn files_roundtrip() {
    let (app, _, _) = setup(Limits::default());
    let id = new_sandbox(&app).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nested/script.sh");
    let uri = format!("/v1/sandboxes/{id}/files?path={}&mode=755", path.display());

    let req = Request::put(&uri)
        .header("authorization", format!("Bearer {KEY}"))
        .body(Body::from("#!/bin/sh\necho from-file\n"))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let req = Request::get(&uri)
        .header("authorization", format!("Bearer {KEY}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["content-type"], "application/octet-stream");
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&bytes[..], b"#!/bin/sh\necho from-file\n");

    let (status, body) = send(
        &app,
        "POST",
        &format!("/v1/sandboxes/{id}/exec"),
        Some(json!({"cmd": ["sh", path.to_str().unwrap()]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["stdout"], "from-file\n");

    let (status, _) = send(&app, "GET", &format!("/v1/sandboxes/{id}/files?path=relative"), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = send(
        &app,
        "GET",
        &format!("/v1/sandboxes/{id}/files?path=/no/such/file"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _) = send(
        &app,
        "PUT",
        &format!("/v1/sandboxes/{id}/files?path=/tmp/x&mode=999"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn expired_sandboxes_are_removed() {
    let (app, manager, backend) = setup(Limits::default());
    let (status, body) = send(&app, "POST", "/v1/sandboxes", Some(json!({"ttl_secs": 1}))).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = body["id"].as_str().unwrap().to_string();
    assert_eq!(manager.reap_expired().await, 0);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(manager.reap_expired().await, 1);
    assert_eq!(backend.destroyed.lock().unwrap().as_slice(), [id]);
    assert!(manager.list().await.is_empty());
}

#[tokio::test]
async fn json_without_content_type_is_accepted() {
    let (app, _, _) = setup(Limits::default());
    let id = new_sandbox(&app).await;
    let req = Request::post(format!("/v1/sandboxes/{id}/exec"))
        .header("authorization", format!("Bearer {KEY}"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(r#"{"cmd": "echo plain-curl"}"#))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["stdout"], "plain-curl\n");
}

#[tokio::test]
async fn warm_pool_hands_out_started_sandboxes() {
    let (app, manager, backend) = setup(Limits {
        warm_pool: 2,
        ..Limits::default()
    });
    let filler = manager.spawn_pool_filler();
    for _ in 0..100 {
        if manager.pool_len().await == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(manager.pool_len().await, 2);
    let prestarted = backend.created.lock().unwrap().clone();

    // A default-size request gets a sandbox that was already started,
    // without starting another one on the request path.
    let id = new_sandbox(&app).await;
    assert!(prestarted.contains(&id), "{id} was not from the pool");
    assert_eq!(backend.created.lock().unwrap().iter().filter(|c| **c == id).count(), 1);
    let (status, body) = send(
        &app,
        "POST",
        &format!("/v1/sandboxes/{id}/exec"),
        Some(json!({"cmd": "echo hi"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["stdout"], "hi\n");

    // A different size is started on demand.
    let (status, body) = send(&app, "POST", "/v1/sandboxes", Some(json!({"cpus": 2}))).await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(!prestarted.contains(&body["id"].as_str().unwrap().to_string()));

    // The pool is topped up again.
    for _ in 0..100 {
        if manager.pool_len().await == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(manager.pool_len().await, 2);
    filler.abort();
}

#[tokio::test]
async fn network_rules_need_a_backend_with_network() {
    let (app, _, _) = setup(Limits::default());
    let (status, body) = send(
        &app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"network": {"allow": [{"host": "api.github.com"}]}})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body["error"].as_str().unwrap().contains("network"), "{body}");

    // Mistakes in rules are reported before anything starts.
    let (status, body) = send(
        &app,
        "POST",
        "/v1/sandboxes",
        Some(
            json!({"network": {"allow": [], "secrets": [{"host": "x.com", "header": "Authorization", "value": "v"}]}}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"].as_str().unwrap().contains("no allow rule"), "{body}");
    let (status, _) = send(
        &app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"network": {"allow": [{"host": "x.com", "nope": 1}]}})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let id = new_sandbox(&app).await;
    let (status, _) = send(&app, "GET", &format!("/v1/sandboxes/{id}/network"), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = send(&app, "GET", "/v1/sandboxes/sb_missing/network/log", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn kill_all_route() {
    let (app, _, _) = setup(Limits::default());
    let id = new_sandbox(&app).await;
    let (status, body) = send(&app, "POST", &format!("/v1/sandboxes/{id}/kill"), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["killed"], 0);
    let (status, _) = send(&app, "POST", "/v1/sandboxes/sb_missing/kill", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn pause_and_resume() {
    let (app, _, _) = setup(Limits::default());
    let id = new_sandbox(&app).await;
    let (status, body) = send(&app, "POST", &format!("/v1/sandboxes/{id}/pause"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["paused"], true);
    let (status, body) = send(
        &app,
        "POST",
        &format!("/v1/sandboxes/{id}/exec"),
        Some(json!({"cmd": "true"})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(body["error"].as_str().unwrap().contains("paused"));
    let (status, body) = send(&app, "POST", &format!("/v1/sandboxes/{id}/resume"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["paused"], false);
    let (status, _) = send(
        &app,
        "POST",
        &format!("/v1/sandboxes/{id}/exec"),
        Some(json!({"cmd": "true"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // Resuming a running sandbox is fine.
    let (status, _) = send(&app, "POST", &format!("/v1/sandboxes/{id}/resume"), None).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn fork_and_templates() {
    let (app, _, backend) = setup(Limits {
        max_sandboxes: 6,
        ..Limits::default()
    });
    let id = new_sandbox(&app).await;
    let (status, body) = send(
        &app,
        "POST",
        &format!("/v1/sandboxes/{id}/fork"),
        Some(json!({"count": 3})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let forks = body["sandboxes"].as_array().unwrap();
    assert_eq!(forks.len(), 3);
    for f in forks {
        assert_eq!(f["forked_from"], id.as_str());
        assert_eq!(f["memory_mb"], 256);
        assert_ne!(f["id"], id.as_str());
    }
    // The fork's snapshot is gone, and never listed.
    let (_, body) = send(&app, "GET", "/v1/templates", None).await;
    assert_eq!(body["templates"], json!([]));
    assert!(backend.templates.lock().unwrap().is_empty());

    // Over the limit: 4 live, room for 2.
    let (status, _) = send(
        &app,
        "POST",
        &format!("/v1/sandboxes/{id}/fork"),
        Some(json!({"count": 3})),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let (status, _) = send(
        &app,
        "POST",
        &format!("/v1/sandboxes/{id}/fork"),
        Some(json!({"count": 0})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Templates.
    let (status, body) = send(
        &app,
        "POST",
        &format!("/v1/sandboxes/{id}/template"),
        Some(json!({"name": "with-deps"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, _) = send(
        &app,
        "POST",
        &format!("/v1/sandboxes/{id}/template"),
        Some(json!({"name": "Bad Name"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, body) = send(&app, "GET", "/v1/templates", None).await;
    assert_eq!(body["templates"][0]["name"], "with-deps");
    let (status, body) = send(&app, "POST", "/v1/sandboxes", Some(json!({"template": "with-deps"}))).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["template"], "with-deps");
    assert_eq!(body["cpus"], 2);
    let (status, _) = send(
        &app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"template": "with-deps", "cpus": 1})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = send(&app, "POST", "/v1/sandboxes", Some(json!({"template": "missing"}))).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert!(body["error"].as_str().unwrap().contains("template"));
    let (status, _) = send(&app, "DELETE", "/v1/templates/with-deps", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = send(&app, "DELETE", "/v1/templates/with-deps", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn dashboard_is_served_with_a_strict_policy() {
    let (app, _, _) = setup(Limits::default());
    for (path, kind) in [
        ("/ui", "text/html"),
        ("/ui/app.js", "text/javascript"),
        ("/ui/app.css", "text/css"),
    ] {
        let resp = app
            .clone()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{path}");
        assert!(resp.headers()["content-type"].to_str().unwrap().starts_with(kind));
        let csp = resp.headers()["content-security-policy"].to_str().unwrap();
        assert!(csp.contains("script-src 'self'") && csp.contains("frame-ancestors 'none'"));
        assert!(!csp.contains("unsafe-inline"));
    }
    let resp = app
        .clone()
        .oneshot(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
    // The page holds no data: everything comes from /v1 with the key.
    let resp = app
        .oneshot(Request::get("/ui").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let html = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(!html.contains("<script>") && !html.contains(KEY));
}

#[tokio::test]
async fn pages_on_other_sites_cannot_call_the_api() {
    let (app, _, _) = setup(Limits::default());
    let call = |origin: Option<&'static str>, host: &'static str| {
        let app = app.clone();
        async move {
            let mut req = Request::post("/v1/sandboxes")
                .header("authorization", format!("Bearer {KEY}"))
                .header("host", host);
            if let Some(o) = origin {
                req = req.header("origin", o);
            }
            app.oneshot(req.body(Body::from("{}")).unwrap()).await.unwrap().status()
        }
    };
    assert_eq!(
        call(Some("https://evil.example"), "127.0.0.1:7070").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(call(Some("null"), "127.0.0.1:7070").await, StatusCode::FORBIDDEN);
    assert_eq!(
        call(Some("http://127.0.0.1:7070"), "127.0.0.1:7070").await,
        StatusCode::CREATED
    );
    assert_eq!(call(None, "ekant.internal:7070").await, StatusCode::CREATED);

    // Without a key, only loopback host names.
    let open = router(AppState {
        manager: Manager::new(Arc::new(InProcess::default()), Limits::default()),
        api_key: None,
    });
    let status = |host: &'static str| {
        let open = open.clone();
        async move {
            let req = Request::get("/v1/sandboxes")
                .header("host", host)
                .body(Body::empty())
                .unwrap();
            open.oneshot(req).await.unwrap().status()
        }
    };
    assert_eq!(status("localhost:7070").await, StatusCode::OK);
    assert_eq!(status("127.0.0.1:7070").await, StatusCode::OK);
    assert_eq!(status("[::1]:7070").await, StatusCode::OK);
    assert_eq!(status("rebind.attacker.example:7070").await, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn only_allowed_images() {
    let (app, _, _) = setup(Limits {
        allowed_images: vec!["alpine:3.20".into(), "registry.internal/agents/*".into()],
        ..Limits::default()
    });
    let (status, _) = send(&app, "POST", "/v1/sandboxes", Some(json!({"image": "alpine:3.20"}))).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = send(
        &app,
        "POST",
        "/v1/sandboxes",
        Some(json!({"image": "registry.internal/agents/py:1"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, body) = send(&app, "POST", "/v1/sandboxes", Some(json!({"image": "evil/miner"}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"].as_str().unwrap().contains("allowed images"));
}
