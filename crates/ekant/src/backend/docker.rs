//! Docker backend. Each sandbox is a container with no network, with the
//! static agent copied in as its PID 1. Calls reach the agent on a Unix
//! socket in a folder mounted into the container, or through `docker exec`.
//!
//! Containers share the host kernel, so this backend is for development and
//! for machines without KVM. Use Firecracker for code you do not trust.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ekant_proto::{Request, Response};
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;
use tokio::process::Command;

use super::{
    Backend, BackendError, FORK_PREFIX, SandboxSpec, TemplateInfo, check_id, check_template_name, exchange,
    read_response,
};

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
    /// Absolute directory for per-sandbox folders. When set, each folder is
    /// mounted into its container and the agent answers on a Unix socket
    /// there, which is about a hundred times faster than `docker exec`.
    /// Needs a Docker engine on the same Linux host; leave unset for Docker
    /// Desktop, and every call goes through `docker exec`.
    pub socket_dir: Option<PathBuf>,
}

/// Socket path inside the container, in the mounted folder.
const SOCKET_IN_CONTAINER: &str = "/run/ekant/agent.sock";
/// Outbound connections go here, in the same folder.
const EGRESS_IN_CONTAINER: &str = "/run/ekant/egress.sock";

/// Repository for saved templates: `ekant-template:<name>`.
const TEMPLATE_REPO: &str = "ekant-template";
const TEMPLATE_LABEL: &str = "dev.ekant.template";

pub struct DockerBackend {
    config: DockerConfig,
    /// CPUs and memory of each live container, which a template keeps.
    sizes: std::sync::Mutex<std::collections::HashMap<String, (u32, u32)>>,
}

impl DockerBackend {
    pub fn new(config: DockerConfig) -> Self {
        Self {
            config,
            sizes: Default::default(),
        }
    }

    fn template_image(name: &str) -> String {
        format!("{TEMPLATE_REPO}:{name}")
    }

    async fn template_info(&self, name: &str) -> Result<TemplateInfo, BackendError> {
        let labels = self
            .docker(&[
                "image",
                "inspect",
                "--format",
                "{{json .Config.Labels}}",
                &Self::template_image(name),
            ])
            .await
            .map_err(|_| BackendError::Unsupported(format!("no template named {name}")))?;
        let labels: std::collections::HashMap<String, String> = serde_json::from_str(&labels).unwrap_or_default();
        let num = |k: &str| {
            labels
                .get(&format!("{TEMPLATE_LABEL}.{k}"))
                .and_then(|v| v.parse::<u64>().ok())
        };
        match (labels.get(TEMPLATE_LABEL), num("cpus"), num("memory_mb")) {
            (Some(n), Some(cpus), Some(mem)) if n == name => Ok(TemplateInfo {
                name: name.to_string(),
                cpus: cpus as u32,
                memory_mb: mem as u32,
                created_at: num("created_at").unwrap_or(0),
                keeps_processes: false,
            }),
            _ => Err(BackendError::Unsupported(format!("no template named {name}"))),
        }
    }

    fn name(id: &str) -> String {
        format!("ekant-{id}")
    }

    fn sandbox_dir(&self, id: &str) -> Option<PathBuf> {
        self.config.socket_dir.as_ref().map(|d| d.join(id))
    }

    async fn exec_call(&self, id: &str, req: &Request, timeout: Duration) -> Result<Response, BackendError> {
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
        // Forks that did not finish.
        let filter = format!("reference={TEMPLATE_REPO}:{FORK_PREFIX}*");
        if let Ok(images) = self.docker(&["images", "-q", "--filter", &filter]).await {
            for image in images.split_whitespace() {
                let _ = self.docker(&["rmi", "-f", image]).await;
            }
        }
        if let Some(dir) = &self.config.socket_dir
            && let Ok(mut entries) = tokio::fs::read_dir(dir).await
        {
            while let Ok(Some(entry)) = entries.next_entry().await {
                if entry.file_name().to_string_lossy().starts_with("sb_") {
                    let _ = tokio::fs::remove_dir_all(entry.path()).await;
                }
            }
        }
    }

    fn egress_socket(&self, id: &str) -> Option<PathBuf> {
        self.sandbox_dir(id).map(|d| d.join("egress.sock"))
    }

    async fn warm_up(&self, default: &SandboxSpec) {
        let image = default.image.as_deref().unwrap_or(&self.config.default_image);
        if self.docker(&["image", "inspect", image]).await.is_err() {
            tracing::info!(image, "pulling the default image");
            if let Err(e) = self.docker(&["pull", image]).await {
                tracing::warn!(image, "could not pull the default image: {e}");
            }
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
        let mut create: Vec<String> = [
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
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let dir = self.sandbox_dir(id);
        if let Some(dir) = &dir {
            let _ = tokio::fs::remove_dir_all(dir).await;
            tokio::fs::create_dir_all(dir)
                .await
                .map_err(|e| BackendError::Start(format!("{}: {e}", dir.display())))?;
            // The folder above keeps other host users out. This one is open
            // so a container running as an unprivileged user can still make
            // its sockets and read its files here.
            if let Some(parent) = dir.parent() {
                let _ = tokio::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).await;
            }
            tokio::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o777))
                .await
                .map_err(|e| BackendError::Start(e.to_string()))?;
            create.push("--volume".into());
            create.push(format!("{}:/run/ekant", dir.display()));
        }
        create.push(image.to_string());
        create.push("init".into());
        if dir.is_some() {
            create.push("--listen".into());
            create.push(SOCKET_IN_CONTAINER.into());
            create.push("--egress".into());
            create.push(EGRESS_IN_CONTAINER.into());
        }
        let create: Vec<&str> = create.iter().map(String::as_str).collect();
        if let Err(e) = self.docker(&create).await {
            let _ = self.destroy(id).await;
            return Err(BackendError::Start(e));
        }
        let agent = self.config.agent_path.to_string_lossy().into_owned();
        let target = format!("{name}:{AGENT_IN_CONTAINER}");
        let started = async {
            self.docker(&["cp", &agent, &target]).await?;
            self.docker(&["start", &name]).await
        }
        .await;
        if let Err(e) = started {
            let _ = self.destroy(id).await;
            return Err(BackendError::Start(e));
        }
        // The agent's socket appears a moment after the container starts.
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            match self.call(id, &Request::Ping, Duration::from_secs(5)).await {
                Ok(Response::Pong { .. }) => {
                    self.sizes
                        .lock()
                        .expect("sizes lock")
                        .insert(id.to_string(), (spec.cpus, spec.memory_mb));
                    return Ok(());
                }
                Ok(other) => {
                    let _ = self.destroy(id).await;
                    return Err(BackendError::Start(format!("unexpected answer from agent: {other:?}")));
                }
                Err(e) if Instant::now() >= deadline => {
                    let _ = self.destroy(id).await;
                    return Err(BackendError::Start(e.to_string()));
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
    }

    async fn call(&self, id: &str, req: &Request, timeout: Duration) -> Result<Response, BackendError> {
        check_id(id)?;
        match self.sandbox_dir(id) {
            Some(dir) => {
                let sock = dir.join("agent.sock");
                let work = async {
                    let stream = UnixStream::connect(&sock)
                        .await
                        .map_err(|e| BackendError::Transport(format!("{}: {e}", sock.display())))?;
                    exchange(stream, req).await
                };
                tokio::time::timeout(timeout, work)
                    .await
                    .map_err(|_| BackendError::Timeout)?
            }
            None => self.exec_call(id, req, timeout).await,
        }
    }

    async fn pause(&self, id: &str) -> Result<(), BackendError> {
        check_id(id)?;
        self.docker(&["pause", &Self::name(id)])
            .await
            .map(|_| ())
            .map_err(BackendError::Transport)
    }

    async fn resume(&self, id: &str) -> Result<(), BackendError> {
        check_id(id)?;
        self.docker(&["unpause", &Self::name(id)])
            .await
            .map(|_| ())
            .map_err(BackendError::Transport)
    }

    /// Saves the container's files as an image. Running processes are not
    /// kept: sandboxes started from it begin with the files only.
    async fn save(&self, id: &str, name: &str) -> Result<TemplateInfo, BackendError> {
        check_id(id)?;
        if !name.starts_with(FORK_PREFIX) {
            check_template_name(name)?;
        }
        if self.template_info(name).await.is_ok() {
            return Err(BackendError::Unsupported(format!(
                "a template named {name} already exists"
            )));
        }
        let (cpus, memory_mb) = *self
            .sizes
            .lock()
            .expect("sizes lock")
            .get(id)
            .ok_or_else(|| BackendError::Transport(format!("no container for {id}")))?;
        let created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let labels = [
            format!("LABEL {TEMPLATE_LABEL}={name}"),
            format!("LABEL {TEMPLATE_LABEL}.cpus={cpus}"),
            format!("LABEL {TEMPLATE_LABEL}.memory_mb={memory_mb}"),
            format!("LABEL {TEMPLATE_LABEL}.created_at={created_at}"),
        ];
        let image = Self::template_image(name);
        let mut args = vec!["commit", "--pause=true"];
        for l in &labels {
            args.push("--change");
            args.push(l);
        }
        let container = Self::name(id);
        args.push(&container);
        args.push(&image);
        self.docker(&args).await.map_err(BackendError::Transport)?;
        Ok(TemplateInfo {
            name: name.to_string(),
            cpus,
            memory_mb,
            created_at,
            keeps_processes: false,
        })
    }

    async fn create_from(&self, id: &str, name: &str) -> Result<TemplateInfo, BackendError> {
        let info = self.template_info(name).await?;
        let spec = SandboxSpec {
            image: Some(Self::template_image(name)),
            cpus: info.cpus,
            memory_mb: info.memory_mb,
        };
        self.create(id, &spec).await?;
        Ok(info)
    }

    async fn templates(&self) -> Vec<TemplateInfo> {
        let filter = format!("label={TEMPLATE_LABEL}");
        let Ok(out) = self
            .docker(&["images", "--filter", &filter, "--format", "{{.Repository}}:{{.Tag}}"])
            .await
        else {
            return Vec::new();
        };
        let mut list = Vec::new();
        for image in out.lines() {
            let Some(name) = image.strip_prefix(&format!("{TEMPLATE_REPO}:")) else {
                continue;
            };
            if name.starts_with(FORK_PREFIX) {
                continue;
            }
            if let Ok(info) = self.template_info(name).await {
                list.push(info);
            }
        }
        list.sort_by(|a, b| a.name.cmp(&b.name));
        list
    }

    async fn delete_template(&self, name: &str) -> Result<(), BackendError> {
        if !name.starts_with(FORK_PREFIX) {
            check_template_name(name)?;
            self.template_info(name).await?;
        }
        // Containers started from it keep their layers.
        self.docker(&["rmi", "-f", &Self::template_image(name)])
            .await
            .map(|_| ())
            .map_err(BackendError::Transport)
    }

    async fn destroy(&self, id: &str) -> Result<(), BackendError> {
        check_id(id)?;
        self.sizes.lock().expect("sizes lock").remove(id);
        let removed = match self.docker(&["rm", "-f", &Self::name(id)]).await {
            Ok(_) => Ok(()),
            Err(e) if e.contains("No such container") => Ok(()),
            Err(e) => Err(BackendError::Transport(e)),
        };
        if let Some(dir) = self.sandbox_dir(id) {
            let _ = tokio::fs::remove_dir_all(&dir).await;
        }
        removed
    }
}
