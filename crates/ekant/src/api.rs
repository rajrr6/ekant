//! HTTP API. Every route under `/v1` needs `Authorization: Bearer <key>`
//! unless the server runs with `--no-auth`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use ekant_proto::{ExecRequest, MAX_FILE_BYTES};
use serde::{Deserialize, Serialize};
use serde_json::json;
use subtle::ConstantTimeEq;

use crate::backend::BackendError;
use crate::egress::Policy;
use crate::manager::{CreateOptions, Manager, ManagerError};

#[derive(Clone)]
pub struct AppState {
    pub manager: Arc<Manager>,
    /// `None` turns authentication off.
    pub api_key: Option<Arc<String>>,
}

pub fn router(state: AppState) -> Router {
    let v1 = Router::new()
        .route("/sandboxes", post(create).get(list))
        .route("/sandboxes/{id}", get(get_one).delete(destroy))
        .route("/sandboxes/{id}/exec", post(exec))
        .route("/sandboxes/{id}/kill", post(kill_all))
        .route("/sandboxes/{id}/pause", post(pause))
        .route("/sandboxes/{id}/resume", post(resume))
        .route("/sandboxes/{id}/fork", post(fork))
        .route("/sandboxes/{id}/template", post(save_template))
        .route("/templates", get(list_templates))
        .route("/info", get(info))
        .route("/templates/{name}", axum::routing::delete(delete_template))
        .route("/sandboxes/{id}/files", get(read_file).put(write_file))
        .route("/sandboxes/{id}/network", get(get_network).put(set_network))
        .route("/sandboxes/{id}/network/log", get(network_log))
        .layer(middleware::from_fn_with_state(state.clone(), auth))
        .layer(DefaultBodyLimit::max(MAX_FILE_BYTES + 1024));
    Router::new()
        .route("/healthz", get(healthz))
        .nest("/v1", v1)
        .merge(crate::ui::routes())
        .with_state(state)
}

pub struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<ManagerError> for ApiError {
    fn from(e: ManagerError) -> Self {
        let status = match &e {
            ManagerError::NotFound(_) | ManagerError::NoTemplate(_) => StatusCode::NOT_FOUND,
            ManagerError::Starting(_) | ManagerError::Paused(_) => StatusCode::CONFLICT,
            ManagerError::Invalid(_) => StatusCode::BAD_REQUEST,
            ManagerError::Full(_) => StatusCode::TOO_MANY_REQUESTS,
            ManagerError::Agent(_) => StatusCode::UNPROCESSABLE_ENTITY,
            ManagerError::Backend(BackendError::Unsupported(_)) => StatusCode::BAD_REQUEST,
            ManagerError::Backend(BackendError::Timeout) => StatusCode::GATEWAY_TIMEOUT,
            ManagerError::Backend(_) => StatusCode::BAD_GATEWAY,
        };
        ApiError(status, e.to_string())
    }
}

/// Refuses calls a web page in a browser sent to another site: a page may
/// not make the browser call this API, which runs code. The dashboard is on
/// the same origin and passes. Without a key, also refuses any host name but
/// a loopback one, so a DNS name pointed at 127.0.0.1 cannot reach it.
pub(crate) fn browser_check(headers: &HeaderMap, open: bool) -> Result<(), &'static str> {
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
    if let Some(origin) = headers.get(header::ORIGIN) {
        let origin = origin.to_str().unwrap_or("");
        let origin_host = origin.split_once("://").map(|(_, h)| h).unwrap_or("");
        if origin_host.is_empty() || !origin_host.eq_ignore_ascii_case(host) {
            return Err("cross-site requests are refused");
        }
    }
    if open {
        let name = host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host);
        let loopback = name.eq_ignore_ascii_case("localhost") || name == "[::1]" || name.starts_with("127.");
        if !loopback {
            return Err("without an API key, only localhost may call this server");
        }
    }
    Ok(())
}

async fn auth(State(state): State<AppState>, headers: HeaderMap, req: Request, next: Next) -> Response {
    if let Err(why) = browser_check(&headers, state.api_key.is_none()) {
        return ApiError(StatusCode::FORBIDDEN, why.into()).into_response();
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
        ApiError(StatusCode::UNAUTHORIZED, "missing or wrong API key".into()).into_response()
    }
}

/// What a coordinator needs to place sandboxes on this server.
async fn info(State(state): State<AppState>) -> Json<serde_json::Value> {
    let m = &state.manager;
    Json(json!({
        "node": m.limits().node_name,
        "backend": m.backend_kind(),
        "version": env!("CARGO_PKG_VERSION"),
        "sandboxes": m.count().await,
        "max_sandboxes": m.limits().max_sandboxes,
        "network": m.has_network(),
        "templates": m.templates().await.into_iter().map(|t| t.name).collect::<Vec<_>>(),
    }))
}

async fn healthz(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(json!({ "status": "ok", "backend": state.manager.backend_kind(), "version": env!("CARGO_PKG_VERSION") }))
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    image: Option<String>,
    cpus: Option<u32>,
    memory_mb: Option<u32>,
    ttl_secs: Option<u64>,
    network: Option<Policy>,
    template: Option<String>,
}

async fn create(State(state): State<AppState>, body: Bytes) -> Result<impl IntoResponse, ApiError> {
    let body: CreateBody = if body.is_empty() {
        CreateBody::default()
    } else {
        json_body(&body)?
    };
    let info = state
        .manager
        .create(CreateOptions {
            image: body.image,
            cpus: body.cpus,
            memory_mb: body.memory_mb,
            ttl: body.ttl_secs.map(Duration::from_secs),
            network: body.network,
            template: body.template,
        })
        .await?;
    Ok((StatusCode::CREATED, Json(info)))
}

async fn list(State(state): State<AppState>) -> impl IntoResponse {
    Json(json!({ "sandboxes": state.manager.list().await }))
}

async fn get_one(State(state): State<AppState>, Path(id): Path<String>) -> Result<impl IntoResponse, ApiError> {
    Ok(Json(state.manager.get(&id).await?))
}

async fn destroy(State(state): State<AppState>, Path(id): Path<String>) -> Result<StatusCode, ApiError> {
    state.manager.destroy(&id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn pause(State(state): State<AppState>, Path(id): Path<String>) -> Result<impl IntoResponse, ApiError> {
    Ok(Json(state.manager.pause(&id).await?))
}

async fn resume(State(state): State<AppState>, Path(id): Path<String>) -> Result<impl IntoResponse, ApiError> {
    Ok(Json(state.manager.resume(&id).await?))
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ForkBody {
    count: Option<usize>,
    ttl_secs: Option<u64>,
}

async fn fork(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let body: ForkBody = if body.is_empty() {
        ForkBody::default()
    } else {
        json_body(&body)?
    };
    let result = state
        .manager
        .fork(&id, body.count.unwrap_or(1), body.ttl_secs.map(Duration::from_secs))
        .await?;
    Ok((StatusCode::CREATED, Json(result)))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TemplateBody {
    name: String,
}

async fn save_template(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let body: TemplateBody = json_body(&body)?;
    Ok((
        StatusCode::CREATED,
        Json(state.manager.save_template(&id, &body.name).await?),
    ))
}

async fn list_templates(State(state): State<AppState>) -> impl IntoResponse {
    Json(json!({ "templates": state.manager.templates().await }))
}

async fn delete_template(State(state): State<AppState>, Path(name): Path<String>) -> Result<StatusCode, ApiError> {
    state.manager.delete_template(&name).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn kill_all(State(state): State<AppState>, Path(id): Path<String>) -> Result<impl IntoResponse, ApiError> {
    Ok(Json(json!({ "killed": state.manager.kill_all(&id).await? })))
}

async fn get_network(State(state): State<AppState>, Path(id): Path<String>) -> Result<impl IntoResponse, ApiError> {
    Ok(Json(state.manager.network(&id).await?))
}

async fn set_network(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let policy: Policy = json_body(&body)?;
    Ok(Json(state.manager.set_network(&id, policy).await?))
}

async fn network_log(State(state): State<AppState>, Path(id): Path<String>) -> Result<impl IntoResponse, ApiError> {
    Ok(Json(json!({ "calls": state.manager.network_log(&id).await? })))
}

/// A command as a list of arguments, or a string run with `sh -c`.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Cmd {
    Argv(Vec<String>),
    Shell(String),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecBody {
    cmd: Cmd,
    #[serde(default)]
    env: BTreeMap<String, String>,
    cwd: Option<String>,
    stdin: Option<String>,
    timeout_secs: Option<u64>,
}

#[derive(Debug, Serialize)]
struct ExecOut {
    exit_code: Option<i32>,
    signal: Option<i32>,
    stdout: String,
    stderr: String,
    stdout_truncated: bool,
    stderr_truncated: bool,
    timed_out: bool,
    duration_ms: u64,
}

/// Parses a JSON body without requiring a `Content-Type` header, so plain
/// `curl -d` works.
fn json_body<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Result<T, ApiError> {
    serde_json::from_slice(body).map_err(|e| ApiError(StatusCode::BAD_REQUEST, format!("bad JSON body: {e}")))
}

async fn exec(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let body: ExecBody = json_body(&body)?;
    let cmd = match body.cmd {
        Cmd::Argv(v) => v,
        Cmd::Shell(s) if s.trim().is_empty() => {
            return Err(ApiError(StatusCode::BAD_REQUEST, "cmd must not be empty".into()));
        }
        Cmd::Shell(s) => vec!["sh".into(), "-c".into(), s],
    };
    let req = ExecRequest {
        cmd,
        env: body.env,
        cwd: body.cwd,
        stdin: body.stdin.map(String::into_bytes),
        timeout_ms: 0,
    };
    let r = state
        .manager
        .exec(&id, req, body.timeout_secs.map(Duration::from_secs))
        .await?;
    Ok(Json(ExecOut {
        exit_code: r.exit_code,
        signal: r.signal,
        stdout: String::from_utf8_lossy(&r.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&r.stderr).into_owned(),
        stdout_truncated: r.stdout_truncated,
        stderr_truncated: r.stderr_truncated,
        timed_out: r.timed_out,
        duration_ms: r.duration_ms,
    }))
}

#[derive(Debug, Deserialize)]
struct FileQuery {
    path: String,
    /// Octal permissions such as `755`, for writes.
    mode: Option<String>,
}

async fn write_file(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<FileQuery>,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let mode = match q.mode.as_deref() {
        None => None,
        Some(m) => Some(
            u32::from_str_radix(m, 8)
                .ok()
                .filter(|m| *m <= 0o7777)
                .ok_or_else(|| ApiError(StatusCode::BAD_REQUEST, format!("mode {m:?} is not an octal mode")))?,
        ),
    };
    let bytes = state.manager.write_file(&id, q.path, body.to_vec(), mode).await?;
    Ok(Json(json!({ "bytes": bytes })))
}

async fn read_file(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<FileQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let data = state.manager.read_file(&id, q.path).await?;
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], data))
}
