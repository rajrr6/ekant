//! A coordinator in front of two real Ekant servers on local ports, each
//! with an in-process backend (no isolation; for tests only).

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use ekant::api::{AppState, router};
use ekant::backend::{Backend, BackendError, SandboxSpec, TemplateInfo};
use ekant::cluster::{self, Cluster};
use ekant::manager::{Limits, Manager};
use ekant_proto::{Request as AgentRequest, Response as AgentResponse};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

const KEY: &str = "cluster-key-0123456789";

#[derive(Default)]
struct InProcess {
    live: Mutex<HashSet<String>>,
    templates: Mutex<Vec<TemplateInfo>>,
}

#[async_trait]
impl Backend for InProcess {
    fn kind(&self) -> &'static str {
        "in-process"
    }

    async fn create(&self, id: &str, _spec: &SandboxSpec) -> Result<(), BackendError> {
        self.live.lock().unwrap().insert(id.to_string());
        Ok(())
    }

    async fn call(&self, id: &str, req: &AgentRequest, _timeout: Duration) -> Result<AgentResponse, BackendError> {
        if !self.live.lock().unwrap().contains(id) {
            return Err(BackendError::Transport("gone".into()));
        }
        match req {
            AgentRequest::KillAll => return Ok(AgentResponse::Killed { processes: 0 }),
            AgentRequest::Reseed { .. } => return Ok(AgentResponse::Reseeded { forced: false }),
            _ => {}
        }
        let req = req.clone();
        Ok(tokio::task::spawn_blocking(move || ekant_agent::handle(req))
            .await
            .unwrap())
    }

    async fn save(&self, _id: &str, name: &str) -> Result<TemplateInfo, BackendError> {
        let info = TemplateInfo {
            name: name.into(),
            cpus: 1,
            memory_mb: 256,
            created_at: 1,
            keeps_processes: true,
        };
        self.templates.lock().unwrap().push(info.clone());
        Ok(info)
    }

    async fn create_from(&self, id: &str, name: &str) -> Result<TemplateInfo, BackendError> {
        let t = self.templates.lock().unwrap().iter().find(|t| t.name == name).cloned();
        let t = t.ok_or_else(|| BackendError::Unsupported(format!("no template named {name}")))?;
        self.live.lock().unwrap().insert(id.to_string());
        Ok(t)
    }

    async fn templates(&self) -> Vec<TemplateInfo> {
        self.templates.lock().unwrap().clone()
    }

    async fn delete_template(&self, name: &str) -> Result<(), BackendError> {
        self.templates.lock().unwrap().retain(|t| t.name != name);
        Ok(())
    }

    async fn destroy(&self, id: &str) -> Result<(), BackendError> {
        self.live.lock().unwrap().remove(id);
        Ok(())
    }
}

/// Starts one node on a local port; returns its URL and the server task.
async fn node(name: &str, max: usize) -> (String, tokio::task::JoinHandle<()>) {
    let manager = Manager::new(
        Arc::new(InProcess::default()),
        Limits {
            max_sandboxes: max,
            node_name: Some(name.into()),
            ..Limits::default()
        },
    );
    let app = router(AppState {
        manager,
        api_key: Some(Arc::new(KEY.into())),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (url, task)
}

async fn send(app: &Router, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value, Option<String>) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {KEY}"))
        .body(body.map(|b| Body::from(b.to_string())).unwrap_or_else(Body::empty))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let node = resp
        .headers()
        .get("x-ekant-node")
        .map(|v| v.to_str().unwrap().to_string());
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null), node)
}

#[tokio::test(flavor = "multi_thread")]
async fn coordinator_spreads_and_routes() {
    let (url_a, _a) = node("a", 2).await;
    let (url_b, b_task) = node("b", 2).await;
    let cluster = Cluster::new(
        vec![("a".into(), url_a.clone()), ("b".into(), url_b.clone())],
        Some(KEY.into()),
        None,
    )
    .unwrap();
    cluster.refresh().await;
    let app = cluster::router(Arc::clone(&cluster), Some(Arc::new(KEY.into())));

    let (status, body, _) = send(&app, "GET", "/v1/nodes", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body["nodes"].as_array().unwrap().iter().all(|n| n["healthy"] == true),
        "{body}"
    );

    // Four sandboxes land two on each node; a fifth has nowhere to go.
    let mut ids = Vec::new();
    for _ in 0..4 {
        let (status, body, _) = send(&app, "POST", "/v1/sandboxes", Some(json!({}))).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        ids.push(body["id"].as_str().unwrap().to_string());
    }
    let on_a = ids.iter().filter(|id| id.starts_with("sb_a-")).count();
    let on_b = ids.iter().filter(|id| id.starts_with("sb_b-")).count();
    assert_eq!((on_a, on_b), (2, 2), "{ids:?}");
    let (status, body, _) = send(&app, "POST", "/v1/sandboxes", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");

    // Calls reach the node that holds the sandbox.
    let on_b = ids.iter().find(|id| id.starts_with("sb_b-")).unwrap().clone();
    let (status, body, node) = send(
        &app,
        "POST",
        &format!("/v1/sandboxes/{on_b}/exec"),
        Some(json!({"cmd": "echo routed"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["stdout"], "routed\n");
    assert_eq!(node.as_deref(), Some("b"));
    let (status, body, _) = send(&app, "GET", &format!("/v1/sandboxes/{on_b}"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["id"], on_b.as_str());

    let (status, body, _) = send(&app, "GET", "/v1/sandboxes", None).await;
    assert_eq!(status, StatusCode::OK);
    let listed = body["sandboxes"].as_array().unwrap();
    assert_eq!(listed.len(), 4);
    assert!(listed.iter().any(|s| s["node"] == "b"));

    // Unknown ids and ids for nodes we do not know.
    let (status, _, _) = send(
        &app,
        "GET",
        "/v1/sandboxes/sb_zz-0123456789abcdef0123456789abcdef",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = send(&app, "GET", "/v1/sandboxes/sb_a-0123456789abcdef0123456789abcdef", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Removing one frees its slot.
    let (status, _, _) = send(&app, "DELETE", &format!("/v1/sandboxes/{on_b}"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body, _) = send(&app, "POST", "/v1/sandboxes", None).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(body["id"].as_str().unwrap().starts_with("sb_b-"));

    // Templates: a sandbox from a template goes where the template is.
    let on_a = ids.iter().find(|id| id.starts_with("sb_a-")).unwrap().clone();
    let (status, body, _) = send(
        &app,
        "POST",
        &format!("/v1/sandboxes/{on_a}/template"),
        Some(json!({"name": "base"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, _, _) = send(&app, "DELETE", &format!("/v1/sandboxes/{on_a}"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    cluster.refresh().await;
    let (_, body, _) = send(&app, "GET", "/v1/templates", None).await;
    assert_eq!(body["templates"][0]["node"], "a", "{body}");
    let (status, body, _) = send(&app, "POST", "/v1/sandboxes", Some(json!({"template": "base"}))).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(body["id"].as_str().unwrap().starts_with("sb_a-"));
    let (status, body, _) = send(&app, "POST", "/v1/sandboxes", Some(json!({"template": "nope"}))).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    let (status, _, _) = send(&app, "DELETE", "/v1/templates/base", None).await;
    assert_eq!(status, StatusCode::OK);

    // A node that goes away is marked unhealthy and skipped.
    b_task.abort();
    let _ = b_task.await;
    cluster.refresh().await;
    let (_, body, _) = send(&app, "GET", "/v1/nodes", None).await;
    let b = body["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["name"] == "b")
        .unwrap()
        .clone();
    assert_eq!(b["healthy"], false, "{body}");
    let (status, body, _) = send(&app, "GET", "/healthz", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["healthy_nodes"], 1);

    // The coordinator checks its own key.
    let req = Request::get("/v1/sandboxes").body(Body::empty()).unwrap();
    assert_eq!(
        app.clone().oneshot(req).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_must_carry_its_listed_name() {
    let (url, _task) = node("a", 2).await;
    let cluster = Cluster::new(vec![("c".into(), url)], Some(KEY.into()), None).unwrap();
    cluster.refresh().await;
    let st = cluster.nodes()[0].state();
    assert!(!st.healthy);
    assert!(st.error.unwrap().contains("--node-name c"));
}
