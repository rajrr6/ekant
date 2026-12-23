//! Coordinator mode: one Ekant in front of several Ekant servers.
//!
//! Each node is an ordinary `ekant serve --node-name NAME`. Its sandbox ids
//! carry its name (`sb_NAME-...`), so the coordinator needs no database: it
//! reads the node from the id and passes the call on. New sandboxes go to the
//! healthy node with the most room, and to one that holds the template when
//! a template is asked for. Clients use the same API as a single server.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use ekant_proto::MAX_FILE_BYTES;
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde::Serialize;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;

use crate::manager::{check_node_name, node_of};

pub(crate) type Https = hyper_rustls::HttpsConnector<HttpConnector>;

/// How long a call to a node may take, beyond a command's own timeout.
const NODE_TIMEOUT: Duration = Duration::from_secs(60 * 60 + 60);
const INFO_TIMEOUT: Duration = Duration::from_secs(5);

/// An HTTP client for http:// and https:// Ekant servers. HTTPS is checked
/// against the public web roots plus `extra_roots_pem`.
pub(crate) fn http_client(extra_roots_pem: Option<&[u8]>) -> Result<Client<Https, Full<Bytes>>, String> {
    let mut roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    if let Some(pem) = extra_roots_pem {
        use rustls::pki_types::CertificateDer;
        use rustls::pki_types::pem::PemObject;
        for cert in CertificateDer::pem_slice_iter(pem) {
            roots.add(cert.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        }
    }
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http()
        .enable_http1()
        .build();
    Ok(Client::builder(TokioExecutor::new()).build(https))
}

/// What the coordinator last learned about a node.
#[derive(Debug, Clone, Default, Serialize)]
pub struct NodeState {
    pub name: String,
    pub url: String,
    pub healthy: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    pub sandboxes: usize,
    pub max_sandboxes: usize,
    pub network: bool,
    pub templates: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub struct Node {
    pub name: String,
    /// Base URL without a trailing slash, such as `http://10.0.0.2:7070`.
    pub url: String,
    state: Mutex<NodeState>,
}

impl Node {
    pub fn state(&self) -> NodeState {
        self.state.lock().expect("node lock").clone()
    }
}

pub struct Cluster {
    nodes: Vec<Arc<Node>>,
    node_key: Option<String>,
    client: Client<Https, Full<Bytes>>,
    next: AtomicUsize,
}

impl Cluster {
    /// `nodes` are `(name, url)` pairs. `node_key` is the API key the nodes
    /// expect. `extra_roots_pem` adds authorities to trust for `https://`
    /// nodes.
    pub fn new(
        nodes: Vec<(String, String)>,
        node_key: Option<String>,
        extra_roots_pem: Option<&[u8]>,
    ) -> Result<Arc<Self>, String> {
        if nodes.is_empty() {
            return Err("a coordinator needs at least one --node".into());
        }
        let mut seen = std::collections::HashSet::new();
        let mut list = Vec::new();
        for (name, url) in nodes {
            check_node_name(&name)?;
            if !seen.insert(name.clone()) {
                return Err(format!("node {name} is listed twice"));
            }
            let url = url.trim_end_matches('/').to_string();
            if !(url.starts_with("http://") || url.starts_with("https://")) {
                return Err(format!("node {name}: the URL must start with http:// or https://"));
            }
            url.parse::<Uri>().map_err(|e| format!("node {name}: {e}"))?;
            list.push(Arc::new(Node {
                state: Mutex::new(NodeState {
                    name: name.clone(),
                    url: url.clone(),
                    ..Default::default()
                }),
                name,
                url,
            }));
        }
        Ok(Arc::new(Self {
            nodes: list,
            node_key,
            client: http_client(extra_roots_pem)?,
            next: AtomicUsize::new(0),
        }))
    }

    pub fn nodes(&self) -> &[Arc<Node>] {
        &self.nodes
    }

    fn node(&self, name: &str) -> Option<&Arc<Node>> {
        self.nodes.iter().find(|n| n.name == name)
    }

    /// One call to a node, with the node's key.
    async fn send(
        &self,
        node: &Node,
        method: Method,
        path_and_query: &str,
        body: Bytes,
        timeout: Duration,
    ) -> Result<hyper::Response<hyper::body::Incoming>, String> {
        let mut req = hyper::Request::builder()
            .method(method)
            .uri(format!("{}{path_and_query}", node.url))
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(key) = &self.node_key {
            req = req.header(header::AUTHORIZATION, format!("Bearer {key}"));
        }
        let req = req.body(Full::new(body)).map_err(|e| e.to_string())?;
        match tokio::time::timeout(timeout, self.client.request(req)).await {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(e)) => Err(format!("node {}: {e}", node.name)),
            Err(_) => Err(format!("node {} did not answer in time", node.name)),
        }
    }

    async fn send_json(
        &self,
        node: &Node,
        method: Method,
        path: &str,
        body: Bytes,
    ) -> Result<(StatusCode, Value), String> {
        let resp = self.send(node, method, path, body, INFO_TIMEOUT).await?;
        let status = resp.status();
        let bytes = resp.into_body().collect().await.map_err(|e| e.to_string())?.to_bytes();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Ok((status, value))
    }

    /// Asks every node how it is doing.
    pub async fn refresh(self: &Arc<Self>) {
        let mut tasks = tokio::task::JoinSet::new();
        for node in &self.nodes {
            let node = Arc::clone(node);
            let this = Arc::clone(self);
            tasks.spawn(async move {
                let result = this.send_json(&node, Method::GET, "/v1/info", Bytes::new()).await;
                let mut st = node.state.lock().expect("node lock");
                match result {
                    Ok((status, v)) if status.is_success() => {
                        let reported = v["node"].as_str().unwrap_or_default();
                        if reported != node.name {
                            st.healthy = false;
                            st.error = Some(format!(
                                "the server at {} calls itself {reported:?}; start it with --node-name {}",
                                node.url, node.name
                            ));
                            return;
                        }
                        st.healthy = true;
                        st.error = None;
                        st.backend = v["backend"].as_str().map(str::to_string);
                        st.sandboxes = v["sandboxes"].as_u64().unwrap_or(0) as usize;
                        st.max_sandboxes = v["max_sandboxes"].as_u64().unwrap_or(0) as usize;
                        st.network = v["network"].as_bool().unwrap_or(false);
                        st.templates = v["templates"]
                            .as_array()
                            .map(|a| a.iter().filter_map(|t| t.as_str().map(str::to_string)).collect())
                            .unwrap_or_default();
                    }
                    Ok((status, v)) => {
                        st.healthy = false;
                        st.error = Some(format!("HTTP {status}: {}", v["error"].as_str().unwrap_or("")));
                    }
                    Err(e) => {
                        st.healthy = false;
                        st.error = Some(e);
                    }
                }
            });
        }
        while tasks.join_next().await.is_some() {}
    }

    /// Checks every node every `every` until the task is dropped.
    pub fn spawn_health(self: &Arc<Self>, every: Duration) -> tokio::task::JoinHandle<()> {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            loop {
                tick.tick().await;
                this.refresh().await;
            }
        })
    }

    /// Healthy nodes with room, least loaded first; ties go round-robin.
    fn candidates(&self, template: Option<&str>) -> Vec<Arc<Node>> {
        let start = self.next.fetch_add(1, Ordering::Relaxed);
        let n = self.nodes.len();
        let mut list: Vec<(f64, usize, Arc<Node>)> = (0..n)
            .filter_map(|i| {
                let node = &self.nodes[(start + i) % n];
                let st = node.state();
                let fits = st.healthy
                    && st.sandboxes < st.max_sandboxes
                    && template.is_none_or(|t| st.templates.iter().any(|x| x == t));
                fits.then(|| {
                    (
                        st.sandboxes as f64 / st.max_sandboxes.max(1) as f64,
                        i,
                        Arc::clone(node),
                    )
                })
            })
            .collect();
        list.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
        list.into_iter().map(|(_, _, n)| n).collect()
    }
}

#[derive(Clone)]
struct CoordState {
    cluster: Arc<Cluster>,
    api_key: Option<Arc<String>>,
}

pub fn router(cluster: Arc<Cluster>, api_key: Option<Arc<String>>) -> Router {
    let state = CoordState { cluster, api_key };
    let v1 = Router::new()
        .route("/nodes", get(nodes))
        .route("/sandboxes", post(create).get(list))
        .route("/sandboxes/{id}", any(pass))
        .route("/sandboxes/{id}/{*rest}", any(pass_rest))
        .route("/templates", get(templates))
        .route("/templates/{name}", axum::routing::delete(delete_template))
        .layer(middleware::from_fn_with_state(state.clone(), auth))
        .layer(DefaultBodyLimit::max(MAX_FILE_BYTES + 1024));
    Router::new()
        .route("/healthz", get(healthz))
        .nest("/v1", v1)
        .merge(crate::ui::routes())
        .with_state(state)
}

fn error(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, axum::Json(json!({ "error": msg.into() }))).into_response()
}

async fn auth(State(state): State<CoordState>, headers: HeaderMap, req: Request, next: Next) -> Response {
    if let Err(why) = crate::api::browser_check(&headers, state.api_key.is_none()) {
        return error(StatusCode::FORBIDDEN, why);
    }
    let Some(key) = &state.api_key else {
        return next.run(req).await;
    };
    let given = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if bool::from(given.as_bytes().ct_eq(key.as_bytes())) {
        next.run(req).await
    } else {
        error(StatusCode::UNAUTHORIZED, "missing or wrong API key")
    }
}

async fn healthz(State(state): State<CoordState>) -> axum::Json<Value> {
    let healthy = state.cluster.nodes.iter().filter(|n| n.state().healthy).count();
    axum::Json(json!({
        "status": "ok",
        "role": "coordinator",
        "nodes": state.cluster.nodes.len(),
        "healthy_nodes": healthy,
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn nodes(State(state): State<CoordState>) -> axum::Json<Value> {
    let list: Vec<NodeState> = state.cluster.nodes.iter().map(|n| n.state()).collect();
    axum::Json(json!({ "nodes": list }))
}

/// Turns a node's answer into ours, body streamed through.
fn relay(resp: hyper::Response<hyper::body::Incoming>) -> Response {
    let (parts, body) = resp.into_parts();
    let mut out = Response::new(Body::new(body));
    *out.status_mut() = parts.status;
    for name in [header::CONTENT_TYPE, header::CONTENT_LENGTH] {
        if let Some(v) = parts.headers.get(&name) {
            out.headers_mut().insert(name, v.clone());
        }
    }
    out
}

async fn create(State(state): State<CoordState>, body: Bytes) -> Response {
    let parsed: Value = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => return error(StatusCode::BAD_REQUEST, format!("bad JSON body: {e}")),
        }
    };
    let template = parsed.get("template").and_then(Value::as_str);
    let candidates = state.cluster.candidates(template);
    if candidates.is_empty() {
        let why = match template {
            Some(t) => format!("no healthy node with room holds template {t}"),
            None => "no healthy node has room for another sandbox".into(),
        };
        return error(StatusCode::SERVICE_UNAVAILABLE, why);
    }
    let mut last = String::new();
    for node in candidates {
        match state
            .cluster
            .send(&node, Method::POST, "/v1/sandboxes", body.clone(), NODE_TIMEOUT)
            .await
        {
            // Full since the last check, or gone: try the next node.
            Ok(resp) if resp.status() == StatusCode::TOO_MANY_REQUESTS => {
                last = format!("node {} is full", node.name);
                node.state.lock().expect("node lock").sandboxes = usize::MAX / 2;
            }
            Ok(resp) => {
                if resp.status().is_success() {
                    node.state.lock().expect("node lock").sandboxes += 1;
                }
                return relay(resp);
            }
            Err(e) => {
                tracing::warn!(node = node.name, "create failed: {e}");
                let mut st = node.state.lock().expect("node lock");
                st.healthy = false;
                st.error = Some(e.clone());
                last = e;
            }
        }
    }
    error(
        StatusCode::SERVICE_UNAVAILABLE,
        format!("no node could start the sandbox: {last}"),
    )
}

async fn list(State(state): State<CoordState>) -> axum::Json<Value> {
    let (sandboxes, errors) = gather(&state.cluster, "/v1/sandboxes", "sandboxes").await;
    axum::Json(json!({ "sandboxes": sandboxes, "errors": errors }))
}

async fn templates(State(state): State<CoordState>) -> axum::Json<Value> {
    let (templates, errors) = gather(&state.cluster, "/v1/templates", "templates").await;
    axum::Json(json!({ "templates": templates, "errors": errors }))
}

/// Calls `path` on every healthy node and joins the `field` lists, each item
/// marked with its node.
async fn gather(cluster: &Cluster, path: &str, field: &str) -> (Vec<Value>, BTreeMap<String, String>) {
    let mut items = Vec::new();
    let mut errors = BTreeMap::new();
    for node in &cluster.nodes {
        if !node.state().healthy {
            errors.insert(node.name.clone(), "not healthy".to_string());
            continue;
        }
        match cluster.send_json(node, Method::GET, path, Bytes::new()).await {
            Ok((status, mut v)) if status.is_success() => {
                if let Some(list) = v[field].as_array_mut() {
                    for item in list.iter_mut() {
                        item["node"] = Value::String(node.name.clone());
                        items.push(item.clone());
                    }
                }
            }
            Ok((status, _)) => {
                errors.insert(node.name.clone(), format!("HTTP {status}"));
            }
            Err(e) => {
                errors.insert(node.name.clone(), e);
            }
        }
    }
    (items, errors)
}

async fn delete_template(State(state): State<CoordState>, Path(name): Path<String>) -> Response {
    let mut deleted = Vec::new();
    for node in &state.cluster.nodes {
        if !node.state().templates.contains(&name) {
            continue;
        }
        let path = format!("/v1/templates/{name}");
        if let Ok((status, _)) = state.cluster.send_json(node, Method::DELETE, &path, Bytes::new()).await
            && status.is_success()
        {
            node.state.lock().expect("node lock").templates.retain(|t| *t != name);
            deleted.push(node.name.clone());
        }
    }
    if deleted.is_empty() {
        error(StatusCode::NOT_FOUND, format!("no template named {name}"))
    } else {
        (StatusCode::OK, axum::Json(json!({ "deleted_on": deleted }))).into_response()
    }
}

async fn pass(state: State<CoordState>, Path(id): Path<String>, method: Method, uri: Uri, body: Bytes) -> Response {
    forward(state, id, method, uri, body).await
}

async fn pass_rest(
    state: State<CoordState>,
    Path((id, _rest)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> Response {
    forward(state, id, method, uri, body).await
}

/// Passes a call about one sandbox to the node that holds it.
async fn forward(State(state): State<CoordState>, id: String, method: Method, uri: Uri, body: Bytes) -> Response {
    let Some(node) = node_of(&id).and_then(|n| state.cluster.node(n)).cloned() else {
        return error(StatusCode::NOT_FOUND, format!("no sandbox with id {id}"));
    };
    let path = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    // Paths under /v1 arrive here without the prefix.
    let path = if path.starts_with("/v1/") {
        path.to_string()
    } else {
        format!("/v1{path}")
    };
    let is_delete = method == Method::DELETE;
    match state.cluster.send(&node, method, &path, body, NODE_TIMEOUT).await {
        Ok(resp) => {
            if is_delete && resp.status().is_success() {
                let mut st = node.state.lock().expect("node lock");
                st.sandboxes = st.sandboxes.saturating_sub(1);
            }
            let mut out = relay(resp);
            if let Ok(v) = HeaderValue::from_str(&node.name) {
                out.headers_mut().insert("x-ekant-node", v);
            }
            out
        }
        Err(e) => error(StatusCode::BAD_GATEWAY, e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bad_node_lists() {
        assert!(Cluster::new(vec![], None, None).is_err());
        assert!(Cluster::new(vec![("A".into(), "http://x".into())], None, None).is_err());
        assert!(Cluster::new(vec![("a".into(), "ftp://x".into())], None, None).is_err());
        assert!(
            Cluster::new(
                vec![("a".into(), "http://x".into()), ("a".into(), "http://y".into())],
                None,
                None
            )
            .is_err()
        );
        assert!(Cluster::new(vec![("a".into(), "http://10.0.0.1:7070/".into())], None, None).is_ok());
    }

    #[test]
    fn ids_name_their_node() {
        assert_eq!(node_of("sb_a1-0123456789abcdef0123456789abcdef"), Some("a1"));
        assert_eq!(node_of("sb_0123456789abcdef0123456789abcdef"), None);
        assert_eq!(node_of("sb_a1-short"), None);
        assert_eq!(node_of("nope"), None);
    }
}
