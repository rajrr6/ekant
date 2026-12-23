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
use ekant::backend::{Backend, BackendError, SandboxSpec};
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
        let req = req.clone();
        Ok(tokio::task::spawn_blocking(move || ekant_agent::handle(req))
            .await
            .unwrap())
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
