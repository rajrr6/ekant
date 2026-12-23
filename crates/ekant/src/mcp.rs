//! `ekant mcp`: a Model Context Protocol server on stdio, so any agent that
//! speaks MCP can use Ekant sandboxes as tools.
//!
//! It is a client of an Ekant server or coordinator (`EKANT_URL`,
//! `EKANT_API_KEY`). It serves both protocol eras: the stateless revision
//! (2026-07-28, with `server/discover` and per-request `_meta`) and the
//! earlier ones that open with `initialize`.
//!
//! The agent cannot change network rules unless the operator allows it with
//! `--allow-network-changes`, and it can never set secrets: those come only
//! from the operator's `--network-file`, applied to every sandbox it creates.

use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Method, StatusCode};
use hyper_util::client::legacy::Client;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::cluster::{Https, http_client};
use crate::egress::Policy;

/// Newest first.
pub const SUPPORTED_VERSIONS: [&str; 4] = ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"];
/// Newest version that opens with `initialize`.
const LEGACY_LATEST: &str = "2025-11-25";
const MODERN: &str = "2026-07-28";

const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_SERVER: &str = "io.modelcontextprotocol/serverInfo";

const INSTRUCTIONS: &str = "Ekant runs code in isolated sandboxes. Create a sandbox, run commands \
and move files in it, and delete it when done. Sandboxes have no network unless the operator \
gave rules; refused calls are in network_log. Fork a sandbox to try several approaches from the \
same point.";

pub struct Options {
    pub url: String,
    pub api_key: Option<String>,
    /// Applied to every sandbox this server creates.
    pub network: Option<Policy>,
    /// Lets the agent replace allow rules (never secrets).
    pub allow_network_changes: bool,
    pub default_ttl_secs: u64,
}

pub struct Mcp {
    opts: Options,
    client: Client<Https, Full<Bytes>>,
}

enum Body {
    Json(Value),
    Raw(Vec<u8>),
}

/// A tool call that failed: shown to the model as a tool error.
struct ToolError(String);

impl Mcp {
    pub fn new(opts: Options) -> Result<Arc<Self>, String> {
        if let Some(p) = &opts.network {
            p.validate().map_err(|e| format!("--network-file: {e}"))?;
        }
        Ok(Arc::new(Self {
            client: http_client(None)?,
            opts: Options {
                url: opts.url.trim_end_matches('/').to_string(),
                ..opts
            },
        }))
    }

    fn server_info() -> Value {
        json!({ "name": "ekant", "title": "Ekant sandboxes", "version": env!("CARGO_PKG_VERSION") })
    }

    fn capabilities() -> Value {
        json!({ "tools": { "listChanged": false } })
    }

    /// Handles one JSON-RPC message. Returns the response, or `None` for a
    /// notification.
    pub async fn handle(&self, msg: Value) -> Option<Value> {
        let id = msg.get("id").cloned();
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("").to_string();
        let params = msg.get("params").cloned().unwrap_or(json!({}));
        let id = id?;
        if method.is_empty() {
            return Some(error(id, -32600, "invalid request", None));
        }
        // Modern requests name their version in _meta; check it first.
        let requested = params
            .get("_meta")
            .and_then(|m| m.get(META_VERSION))
            .and_then(Value::as_str);
        if let Some(v) = requested
            && !SUPPORTED_VERSIONS.contains(&v)
        {
            return Some(error(
                id,
                -32022,
                "Unsupported protocol version",
                Some(json!({ "supported": SUPPORTED_VERSIONS, "requested": v })),
            ));
        }
        let result = match method.as_str() {
            "initialize" => {
                let asked = params.get("protocolVersion").and_then(Value::as_str).unwrap_or("");
                // A legacy handshake gets a legacy version.
                let version = if SUPPORTED_VERSIONS.contains(&asked) && asked != MODERN {
                    asked
                } else {
                    LEGACY_LATEST
                };
                json!({
                    "protocolVersion": version,
                    "capabilities": Self::capabilities(),
                    "serverInfo": Self::server_info(),
                    "instructions": INSTRUCTIONS,
                })
            }
            "server/discover" => json!({
                "supportedVersions": SUPPORTED_VERSIONS,
                "capabilities": Self::capabilities(),
                "instructions": INSTRUCTIONS,
                "ttlMs": 3_600_000,
                "cacheScope": "public",
            }),
            "ping" => json!({}),
            "tools/list" => json!({ "tools": self.tools(), "ttlMs": 3_600_000, "cacheScope": "public" }),
            "tools/call" => {
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or(json!({}));
                match self.call_tool(name, &args).await {
                    Ok(Some((text, structured))) => json!({
                        "content": [{ "type": "text", "text": text }],
                        "structuredContent": structured,
                        "isError": false,
                    }),
                    Ok(None) => return Some(error(id, -32602, &format!("unknown tool {name:?}"), None)),
                    Err(ToolError(e)) => json!({
                        "content": [{ "type": "text", "text": e }],
                        "isError": true,
                    }),
                }
            }
            _ => return Some(error(id, -32601, &format!("method not found: {method}"), None)),
        };
        let mut result = result;
        result["resultType"] = json!("complete");
        if requested.is_some() || method == "server/discover" {
            result["_meta"] = json!({ META_SERVER: Self::server_info() });
        }
        Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
    }

    /// The tools, in a fixed order.
    pub fn tools(&self) -> Vec<Value> {
        let id = json!({ "type": "string", "description": "Sandbox id, from create_sandbox." });
        let mut tools = vec![
            json!({
                "name": "create_sandbox",
                "title": "Create a sandbox",
                "description": "Starts a new isolated sandbox and returns its id. It is removed after ttl_secs.",
                "inputSchema": { "type": "object", "properties": {
                    "template": { "type": "string", "description": "Start from a saved template." },
                    "ttl_secs": { "type": "integer", "minimum": 1, "description": "Lifetime in seconds." },
                    "cpus": { "type": "integer", "minimum": 1 },
                    "memory_mb": { "type": "integer", "minimum": 128 }
                }, "additionalProperties": false },
            }),
            json!({
                "name": "run_command",
                "title": "Run a command",
                "description": "Runs a shell command in a sandbox and returns its exit code, stdout and stderr.",
                "inputSchema": { "type": "object", "properties": {
                    "sandbox_id": id,
                    "command": { "type": "string", "description": "Run with sh -c." },
                    "cwd": { "type": "string" },
                    "timeout_secs": { "type": "integer", "minimum": 1 }
                }, "required": ["sandbox_id", "command"], "additionalProperties": false },
            }),
            json!({
                "name": "write_file",
                "title": "Write a file",
                "description": "Writes text to a file in a sandbox, creating folders as needed.",
                "inputSchema": { "type": "object", "properties": {
                    "sandbox_id": id,
                    "path": { "type": "string", "description": "Absolute path." },
                    "content": { "type": "string" }
                }, "required": ["sandbox_id", "path", "content"], "additionalProperties": false },
            }),
            json!({
                "name": "read_file",
                "title": "Read a file",
                "description": "Reads a file from a sandbox as text.",
                "inputSchema": { "type": "object", "properties": {
                    "sandbox_id": id,
                    "path": { "type": "string", "description": "Absolute path." }
                }, "required": ["sandbox_id", "path"], "additionalProperties": false },
            }),
            json!({
                "name": "list_sandboxes",
                "title": "List sandboxes",
                "description": "Lists live sandboxes.",
                "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
            }),
            json!({
                "name": "fork_sandbox",
                "title": "Fork a sandbox",
                "description": "Copies a running sandbox, with its files (and on microVMs its running processes), into new sandboxes.",
                "inputSchema": { "type": "object", "properties": {
                    "sandbox_id": id,
                    "count": { "type": "integer", "minimum": 1, "maximum": 20 }
                }, "required": ["sandbox_id"], "additionalProperties": false },
            }),
            json!({
                "name": "network_log",
                "title": "Show outbound calls",
                "description": "Lists the sandbox's recent outbound calls and whether each was allowed.",
                "inputSchema": { "type": "object", "properties": { "sandbox_id": id },
                    "required": ["sandbox_id"], "additionalProperties": false },
            }),
            json!({
                "name": "delete_sandbox",
                "title": "Delete a sandbox",
                "description": "Removes a sandbox and everything in it.",
                "inputSchema": { "type": "object", "properties": { "sandbox_id": id },
                    "required": ["sandbox_id"], "additionalProperties": false },
            }),
        ];
        if self.opts.allow_network_changes {
            tools.push(json!({
                "name": "set_network",
                "title": "Set network rules",
                "description": "Replaces which hosts, methods and paths the sandbox may call. Secrets set by the operator stay.",
                "inputSchema": { "type": "object", "properties": {
                    "sandbox_id": id,
                    "allow": { "type": "array", "items": { "type": "object", "properties": {
                        "host": { "type": "string" },
                        "methods": { "type": "array", "items": { "type": "string" } },
                        "paths": { "type": "array", "items": { "type": "string" } },
                        "ports": { "type": "array", "items": { "type": "integer" } }
                    }, "required": ["host"] } }
                }, "required": ["sandbox_id", "allow"], "additionalProperties": false },
            }));
        }
        tools
    }

    async fn api(&self, method: Method, path: &str, body: Option<Body>) -> Result<(StatusCode, Bytes), ToolError> {
        let (content_type, bytes) = match body {
            Some(Body::Json(v)) => ("application/json", Bytes::from(v.to_string())),
            Some(Body::Raw(b)) => ("application/octet-stream", Bytes::from(b)),
            None => ("application/json", Bytes::new()),
        };
        let mut req = hyper::Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.opts.url))
            .header("content-type", content_type);
        if let Some(key) = &self.opts.api_key {
            req = req.header("authorization", format!("Bearer {key}"));
        }
        let req = req.body(Full::new(bytes)).map_err(|e| ToolError(e.to_string()))?;
        let resp = self
            .client
            .request(req)
            .await
            .map_err(|e| ToolError(format!("could not reach Ekant at {}: {e}", self.opts.url)))?;
        let status = resp.status();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| ToolError(e.to_string()))?
            .to_bytes();
        if !status.is_success() {
            let msg = serde_json::from_slice::<Value>(&bytes)
                .ok()
                .and_then(|v| v["error"].as_str().map(str::to_string))
                .unwrap_or_else(|| String::from_utf8_lossy(&bytes).into_owned());
            return Err(ToolError(format!("Ekant refused it ({status}): {msg}")));
        }
        Ok((status, bytes))
    }

    async fn api_json(&self, method: Method, path: &str, body: Option<Value>) -> Result<Value, ToolError> {
        let (_, bytes) = self.api(method, path, body.map(Body::Json)).await?;
        if bytes.is_empty() {
            return Ok(json!({}));
        }
        serde_json::from_slice(&bytes).map_err(|e| ToolError(e.to_string()))
    }

    async fn call_tool(&self, name: &str, a: &Value) -> Result<Option<(String, Value)>, ToolError> {
        let s = |k: &str| a.get(k).and_then(Value::as_str);
        let need = |k: &str| s(k).ok_or_else(|| ToolError(format!("{k} is required")));
        let sandbox = |k: &str| -> Result<String, ToolError> {
            let id = need(k)?;
            if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
                return Err(ToolError(format!("invalid sandbox id {id:?}")));
            }
            Ok(id.to_string())
        };
        let out = match name {
            "create_sandbox" => {
                let mut body = json!({});
                for k in ["template", "ttl_secs", "cpus", "memory_mb"] {
                    if let Some(v) = a.get(k) {
                        body[k] = v.clone();
                    }
                }
                if body.get("ttl_secs").is_none() {
                    body["ttl_secs"] = json!(self.opts.default_ttl_secs);
                }
                if let Some(p) = &self.opts.network {
                    body["network"] = serde_json::to_value(p).map_err(|e| ToolError(e.to_string()))?;
                    // Policy hides secret values when serialized; send them.
                    body["network"]["secrets"] = json!(
                        p.secrets
                            .iter()
                            .map(|x| json!({ "host": x.host, "header": x.header, "value": x.value }))
                            .collect::<Vec<_>>()
                    );
                }
                let info = self.api_json(Method::POST, "/v1/sandboxes", Some(body)).await?;
                let text = format!(
                    "Sandbox {} is ready ({} CPU, {} MB, network {}).",
                    info["id"].as_str().unwrap_or("?"),
                    info["cpus"],
                    info["memory_mb"],
                    if self.opts.network.is_some() {
                        "by operator rules"
                    } else {
                        "off"
                    }
                );
                (text, info)
            }
            "run_command" => {
                let id = sandbox("sandbox_id")?;
                let mut body = json!({ "cmd": need("command")? });
                if let Some(cwd) = s("cwd") {
                    body["cwd"] = json!(cwd);
                }
                if let Some(t) = a.get("timeout_secs") {
                    body["timeout_secs"] = t.clone();
                }
                let r = self
                    .api_json(Method::POST, &format!("/v1/sandboxes/{id}/exec"), Some(body))
                    .await?;
                let mut text = match (r["exit_code"].as_i64(), r["timed_out"].as_bool()) {
                    (_, Some(true)) => "Timed out.\n".to_string(),
                    (Some(c), _) => format!("Exit code {c}.\n"),
                    _ => format!("Killed by signal {}.\n", r["signal"]),
                };
                for (label, key) in [("stdout", "stdout"), ("stderr", "stderr")] {
                    let v = r[key].as_str().unwrap_or("");
                    if !v.is_empty() {
                        text.push_str(&format!("--- {label} ---\n{v}"));
                        if !v.ends_with('\n') {
                            text.push('\n');
                        }
                    }
                }
                (text, r)
            }
            "write_file" => {
                let id = sandbox("sandbox_id")?;
                let path = need("path")?;
                let content = need("content")?;
                let q = format!("/v1/sandboxes/{id}/files?path={}", urlencode(path));
                self.api(Method::PUT, &q, Some(Body::Raw(content.as_bytes().to_vec())))
                    .await?;
                (
                    format!("Wrote {} bytes to {path}.", content.len()),
                    json!({ "path": path, "bytes": content.len() }),
                )
            }
            "read_file" => {
                let id = sandbox("sandbox_id")?;
                let path = need("path")?;
                let q = format!("/v1/sandboxes/{id}/files?path={}", urlencode(path));
                let (_, bytes) = self.api(Method::GET, &q, None).await?;
                let text = String::from_utf8_lossy(&bytes).into_owned();
                let structured = json!({ "path": path, "bytes": bytes.len(), "content": text });
                (text, structured)
            }
            "list_sandboxes" => {
                let v = self.api_json(Method::GET, "/v1/sandboxes", None).await?;
                let ids: Vec<String> = v["sandboxes"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|s| s["id"].as_str().map(str::to_string)).collect())
                    .unwrap_or_default();
                let text = if ids.is_empty() {
                    "No live sandboxes.".to_string()
                } else {
                    ids.join("\n")
                };
                (text, v)
            }
            "fork_sandbox" => {
                let id = sandbox("sandbox_id")?;
                let count = a.get("count").and_then(Value::as_u64).unwrap_or(1);
                let v = self
                    .api_json(
                        Method::POST,
                        &format!("/v1/sandboxes/{id}/fork"),
                        Some(json!({ "count": count, "ttl_secs": self.opts.default_ttl_secs })),
                    )
                    .await?;
                let ids: Vec<&str> = v["sandboxes"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|s| s["id"].as_str()).collect())
                    .unwrap_or_default();
                (format!("Forked {id} into: {}", ids.join(", ")), v)
            }
            "network_log" => {
                let id = sandbox("sandbox_id")?;
                let v = self
                    .api_json(Method::GET, &format!("/v1/sandboxes/{id}/network/log"), None)
                    .await?;
                let lines: Vec<String> = v["calls"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .map(|c| {
                                format!(
                                    "{} {} {}{} {}",
                                    if c["allowed"] == true { "allowed" } else { "refused" },
                                    c["method"].as_str().unwrap_or(""),
                                    c["host"].as_str().unwrap_or(""),
                                    c["path"].as_str().unwrap_or(""),
                                    c["reason"].as_str().unwrap_or("")
                                )
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let text = if lines.is_empty() {
                    "No outbound calls.".to_string()
                } else {
                    lines.join("\n")
                };
                (text, v)
            }
            "delete_sandbox" => {
                let id = sandbox("sandbox_id")?;
                self.api(Method::DELETE, &format!("/v1/sandboxes/{id}"), None).await?;
                (format!("Deleted {id}."), json!({ "deleted": id }))
            }
            "set_network" if self.opts.allow_network_changes => {
                let id = sandbox("sandbox_id")?;
                let allow = a.get("allow").cloned().unwrap_or(json!([]));
                // Keep the operator's secrets; the agent never sets them.
                let secrets: Vec<Value> = self
                    .opts
                    .network
                    .as_ref()
                    .map(|p| {
                        p.secrets
                            .iter()
                            .map(|x| json!({ "host": x.host, "header": x.header, "value": x.value }))
                            .collect()
                    })
                    .unwrap_or_default();
                let v = self
                    .api_json(
                        Method::PUT,
                        &format!("/v1/sandboxes/{id}/network"),
                        Some(json!({ "allow": allow, "secrets": secrets })),
                    )
                    .await?;
                ("Network rules replaced.".to_string(), v)
            }
            _ => return Ok(None),
        };
        Ok(Some(out))
    }
}

fn error(id: Value, code: i64, message: &str, data: Option<Value>) -> Value {
    let mut e = json!({ "code": code, "message": message });
    if let Some(d) = data {
        e["data"] = d;
    }
    json!({ "jsonrpc": "2.0", "id": id, "error": e })
}

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Serves MCP on stdin and stdout until stdin closes. Requests run
/// concurrently, so a long command does not hold up a quick one.
pub async fn serve_stdio(mcp: Arc<Mcp>) -> Result<(), String> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Value>();
    let writer = tokio::spawn(async move {
        let mut out = tokio::io::stdout();
        while let Some(msg) = rx.recv().await {
            let mut line = msg.to_string();
            line.push('\n');
            if out.write_all(line.as_bytes()).await.is_err() || out.flush().await.is_err() {
                break;
            }
        }
    });
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Some(line) = lines.next_line().await.map_err(|e| e.to_string())? {
        if line.trim().is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                let _ = tx.send(error(Value::Null, -32700, &format!("parse error: {e}"), None));
                continue;
            }
        };
        let mcp = Arc::clone(&mcp);
        let tx = tx.clone();
        tokio::spawn(async move {
            if let Some(resp) = mcp.handle(msg).await {
                let _ = tx.send(resp);
            }
        });
    }
    drop(tx);
    let _ = writer.await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mcp(allow: bool) -> Arc<Mcp> {
        Mcp::new(Options {
            url: "http://127.0.0.1:1".into(),
            api_key: None,
            network: None,
            allow_network_changes: allow,
            default_ttl_secs: 600,
        })
        .unwrap()
    }

    #[tokio::test]
    async fn legacy_handshake() {
        let m = mcp(false);
        let r = m
            .handle(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}))
            .await
            .unwrap();
        assert_eq!(r["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(r["result"]["serverInfo"]["name"], "ekant");
        let r = m
            .handle(
                json!({"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"protocolVersion": "2099-01-01"}}),
            )
            .await
            .unwrap();
        assert_eq!(r["result"]["protocolVersion"], LEGACY_LATEST);
        assert!(
            m.handle(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
                .await
                .is_none()
        );
        let r = m
            .handle(json!({"jsonrpc": "2.0", "id": 3, "method": "ping"}))
            .await
            .unwrap();
        assert_eq!(r["result"]["resultType"], "complete");
    }

    #[tokio::test]
    async fn modern_requests() {
        let m = mcp(false);
        let meta = json!({ META_VERSION: MODERN });
        let r = m
            .handle(json!({"jsonrpc": "2.0", "id": "d", "method": "server/discover", "params": {"_meta": meta}}))
            .await
            .unwrap();
        assert_eq!(r["result"]["supportedVersions"][0], MODERN);
        assert_eq!(r["result"]["_meta"][META_SERVER]["name"], "ekant");
        let r = m
            .handle(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": meta}}))
            .await
            .unwrap();
        let names: Vec<&str> = r["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(names[0], "create_sandbox");
        assert!(!names.contains(&"set_network"));
        assert_eq!(r["result"]["cacheScope"], "public");
        let r = m
            .handle(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {"_meta": {META_VERSION: "1900-01-01"}}}))
            .await
            .unwrap();
        assert_eq!(r["error"]["code"], -32022);
        assert_eq!(r["error"]["data"]["requested"], "1900-01-01");
        let r = m
            .handle(json!({"jsonrpc": "2.0", "id": 3, "method": "nope"}))
            .await
            .unwrap();
        assert_eq!(r["error"]["code"], -32601);
    }

    #[tokio::test]
    async fn network_tool_needs_the_operator() {
        let names = |m: &Mcp| {
            m.tools()
                .iter()
                .map(|t| t["name"].as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        };
        assert!(!names(&mcp(false)).contains(&"set_network".to_string()));
        assert!(names(&mcp(true)).contains(&"set_network".to_string()));
        let r = mcp(false)
            .handle(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "set_network", "arguments": {}}}))
            .await
            .unwrap();
        assert_eq!(r["error"]["code"], -32602);
    }

    #[tokio::test]
    async fn tool_errors_are_reported_to_the_model() {
        let r = mcp(false)
            .handle(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "run_command", "arguments": {"sandbox_id": "../x", "command": "ls"}}}))
            .await
            .unwrap();
        assert_eq!(r["result"]["isError"], true);
        assert!(
            r["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("invalid sandbox id")
        );
    }

    #[test]
    fn encodes_paths() {
        assert_eq!(urlencode("/tmp/a b&c.txt"), "/tmp/a%20b%26c.txt");
    }
}
