//! Docker backend. Each sandbox is a container with no network, with the
//! static agent copied in as its PID 1. Calls go through `docker exec`.
//!
//! Containers share the host kernel, so this backend is for development and
//! for machines without KVM. Use Firecracker for code you do not trust.

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use ekant_proto::{Request, Response};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use super::{Backend, BackendError, SandboxSpec, check_id, read_response};

/// Label put on every container Ekant creates, so leftovers can be found.
pub const LABEL: &str = "dev.ekant.sandbox";

/// Where the agent is copied inside each container.
const AGENT_IN_CONTAINER: &str = "/.ekant-agent";

#[derive(Debug, Clone)]
pub struct DockerConfig {
    /// The `docker` command (or a compatible one such as `podman`).
    pub docker_bin: String,
    /// A statically linked `ekant-agent` binary for the container's architecture.
    pub agent_path: PathBuf,
    pub default_image: String,
    /// Upper bound on processes inside one container.
    pub pids_limit: u32,
}

pub struct DockerBackend {
    config: DockerConfig,
}

impl DockerBackend {
    pub fn new(config: DockerConfig) -> Self {
        Self { config }
    }

    fn name(id: &str) -> String {
        format!("ekant-{id}")
    }

    async fn docker(&self, args: &[&str]) -> Result<String, String> {
        let out = Command::new(&self.config.docker_bin)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .await
            .map_err(|e| format!("could not run {}: {e}", self.config.docker_bin))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }
}

#[async_trait]
impl Backend for DockerBackend {
    fn kind(&self) -> &'static str {
        "docker"
    }

    async fn cleanup_stale(&self) {
        let filter = format!("label={LABEL}");
        match self.docker(&["ps", "-aq", "--filter", &filter]).await {
            Ok(ids) => {
                for cid in ids.split_whitespace() {
                    tracing::info!(container = cid, "removing a sandbox left from an earlier run");
                    let _ = self.docker(&["rm", "-f", cid]).await;
                }
            }
            Err(e) => tracing::warn!("could not list old sandboxes: {e}"),
        }
    }

    async fn create(&self, id: &str, spec: &SandboxSpec) -> Result<(), BackendError> {
        check_id(id)?;
        let name = Self::name(id);
        let image = spec.image.as_deref().unwrap_or(&self.config.default_image);
        let label = format!("{LABEL}={id}");
        let memory = format!("{}m", spec.memory_mb);
        let cpus = spec.cpus.to_string();
        let pids = self.config.pids_limit.to_string();
        let create = [
            "create",
            "--name",
            &name,
            "--label",
            &label,
            "--hostname",
            "ekant",
            "--network",
            "none",
            "--memory",
            &memory,
            "--memory-swap",
            &memory,
            "--cpus",
            &cpus,
            "--pids-limit",
            &pids,
            "--security-opt",
            "no-new-privileges",
            "--entrypoint",
            AGENT_IN_CONTAINER,
            image,
            "init",
        ];
        self.docker(&create).await.map_err(BackendError::Start)?;
        let agent = self.config.agent_path.to_string_lossy().into_owned();
        let target = format!("{name}:{AGENT_IN_CONTAINER}");
        let started = async {
            self.docker(&["cp", &agent, &target]).await?;
            self.docker(&["start", &name]).await
        }
        .await;
        if let Err(e) = started {
            let _ = self.docker(&["rm", "-f", &name]).await;
            return Err(BackendError::Start(e));
        }
        match self.call(id, &Request::Ping, Duration::from_secs(15)).await {
            Ok(Response::Pong { .. }) => Ok(()),
            Ok(other) => {
                let _ = self.docker(&["rm", "-f", &name]).await;
                Err(BackendError::Start(format!("unexpected answer from agent: {other:?}")))
            }
            Err(e) => {
                let _ = self.docker(&["rm", "-f", &name]).await;
                Err(BackendError::Start(e.to_string()))
            }
        }
    }

    async fn call(&self, id: &str, req: &Request, timeout: Duration) -> Result<Response, BackendError> {
        check_id(id)?;
        let name = Self::name(id);
        let mut child = Command::new(&self.config.docker_bin)
            .args(["exec", "-i", &name, AGENT_IN_CONTAINER, "stdio"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| BackendError::Transport(format!("could not run {}: {e}", self.config.docker_bin)))?;

        let mut frame = serde_json::to_vec(req).map_err(|e| BackendError::Transport(e.to_string()))?;
        frame.push(b'\n');
        let mut stdin = child.stdin.take().expect("piped");
        let stdout = child.stdout.take().expect("piped");
        let mut stderr = child.stderr.take().expect("piped");

        let work = async {
            stdin
                .write_all(&frame)
                .await
                .map_err(|e| BackendError::Transport(e.to_string()))?;
            drop(stdin);
            let resp = read_response(stdout).await;
            if resp.is_err() {
                let mut err = String::new();
                let _ = tokio::io::AsyncReadExt::read_to_string(&mut stderr, &mut err).await;
                if !err.trim().is_empty() {
                    return Err(BackendError::Transport(err.trim().to_string()));
                }
            }
            resp
        };
        let result = tokio::time::timeout(timeout, work)
            .await
            .map_err(|_| BackendError::Timeout)?;
        let _ = child.wait().await;
        result
    }

    async fn destroy(&self, id: &str) -> Result<(), BackendError> {
        check_id(id)?;
        match self.docker(&["rm", "-f", &Self::name(id)]).await {
            Ok(_) => Ok(()),
            Err(e) if e.contains("No such container") => Ok(()),
            Err(e) => Err(BackendError::Transport(e)),
        }
    }
}
