//! Tracks live sandboxes, applies limits and removes sandboxes whose time
//! is up.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ekant_proto::{EGRESS_CA_PATH, ExecRequest, ExecResult, MAX_FILE_BYTES, Request, Response};
use serde::Serialize;
use tokio::sync::{Mutex, Notify};
use tokio::time::Instant;

use crate::backend::{Backend, BackendError, SandboxSpec};
use crate::egress::{self, EgressConfig, LogEntry, Policy, PolicyView, SandboxNet};

/// Extra time a backend call gets beyond the command's own timeout.
const CALL_SLACK: Duration = Duration::from_secs(15);
/// Time limit for file and ping calls.
const SHORT_CALL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct Limits {
    pub max_sandboxes: usize,
    pub default_cpus: u32,
    pub max_cpus: u32,
    pub default_memory_mb: u32,
    pub max_memory_mb: u32,
    pub default_ttl: Duration,
    pub max_ttl: Duration,
    pub default_exec_timeout: Duration,
    pub max_exec_timeout: Duration,
    /// Sandboxes of the default size kept started and ready to hand out.
    pub warm_pool: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_sandboxes: 32,
            default_cpus: 1,
            max_cpus: 4,
            default_memory_mb: 512,
            max_memory_mb: 4096,
            default_ttl: Duration::from_secs(10 * 60),
            max_ttl: Duration::from_secs(24 * 60 * 60),
            default_exec_timeout: Duration::from_secs(60),
            max_exec_timeout: Duration::from_secs(60 * 60),
            warm_pool: 0,
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct CreateOptions {
    pub image: Option<String>,
    pub cpus: Option<u32>,
    pub memory_mb: Option<u32>,
    pub ttl: Option<Duration>,
    /// Network rules. Without them the sandbox has no network access.
    pub network: Option<Policy>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SandboxInfo {
    pub id: String,
    pub backend: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    pub cpus: u32,
    pub memory_mb: u32,
    /// Unix seconds.
    pub created_at: u64,
    /// Unix seconds. The sandbox is removed at this time.
    pub expires_at: u64,
    /// Whether this sandbox can be given network rules.
    pub network: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ManagerError {
    #[error("no sandbox with id {0}")]
    NotFound(String),
    #[error("sandbox {0} is still starting")]
    Starting(String),
    #[error("{0}")]
    Invalid(String),
    #[error("the limit of {0} sandboxes is reached")]
    Full(usize),
    #[error(transparent)]
    Backend(#[from] BackendError),
    /// The agent inside the sandbox refused the request.
    #[error("{0}")]
    Agent(String),
}

struct Entry {
    info: SandboxInfo,
    ready: bool,
    deadline: Instant,
    net: Option<Net>,
}

/// A sandbox's network state and the task serving its proxy socket.
struct Net {
    state: Arc<SandboxNet>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Net {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub struct Manager {
    backend: Arc<dyn Backend>,
    limits: Limits,
    sandboxes: Mutex<HashMap<String, Entry>>,
    /// Started sandboxes of the default size, oldest first.
    pool: Mutex<Vec<(String, Option<Net>)>>,
    pool_wanted: Notify,
    egress: Arc<EgressConfig>,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Manager {
    pub fn new(backend: Arc<dyn Backend>, limits: Limits) -> Arc<Self> {
        Self::with_egress(backend, limits, Arc::new(EgressConfig::default()))
    }

    pub fn with_egress(backend: Arc<dyn Backend>, limits: Limits, egress: Arc<EgressConfig>) -> Arc<Self> {
        Arc::new(Self {
            backend,
            limits,
            sandboxes: Mutex::new(HashMap::new()),
            pool: Mutex::new(Vec::new()),
            pool_wanted: Notify::new(),
            egress,
        })
    }

    /// Starts a sandbox and, where the backend allows it, its network
    /// proxy and certificate authority. Network rules start empty.
    async fn start(&self, id: &str, spec: &SandboxSpec) -> Result<Option<Net>, ManagerError> {
        self.backend.create(id, spec).await?;
        match self.start_net(id).await {
            Ok(net) => Ok(net),
            Err(e) => {
                let _ = self.backend.destroy(id).await;
                Err(e)
            }
        }
    }

    async fn start_net(&self, id: &str) -> Result<Option<Net>, ManagerError> {
        let Some(path) = self.backend.egress_socket(id) else {
            return Ok(None);
        };
        let state = SandboxNet::new(id, Arc::clone(&self.egress)).map_err(ManagerError::Invalid)?;
        let listener = egress::proxy::bind(&path).map_err(|e| {
            ManagerError::Backend(BackendError::Start(format!(
                "could not open the network socket {}: {e}",
                path.display()
            )))
        })?;
        let task = tokio::spawn(egress::proxy::serve(listener, Arc::clone(&state)));
        let net = Net { state, task };
        let ca = net.state.ca_pem().into_bytes();
        match self
            .backend
            .call(
                id,
                &Request::WriteFile {
                    path: EGRESS_CA_PATH.into(),
                    data: ca,
                    mode: Some(0o644),
                },
                SHORT_CALL,
            )
            .await?
        {
            Response::Written { .. } => Ok(Some(net)),
            Response::Error { message } => Err(ManagerError::Agent(format!(
                "could not install the sandbox's certificate authority: {message}"
            ))),
            other => Err(unexpected(other)),
        }
    }

    /// The size used when a request does not ask for one.
    pub fn default_spec(&self) -> SandboxSpec {
        SandboxSpec {
            image: None,
            cpus: self.limits.default_cpus,
            memory_mb: self.limits.default_memory_mb,
        }
    }

    /// Number of started sandboxes waiting in the warm pool.
    pub async fn pool_len(&self) -> usize {
        self.pool.lock().await.len()
    }

    /// Keeps the warm pool full until the task is dropped.
    pub fn spawn_pool_filler(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let spec = this.default_spec();
            loop {
                while this.pool.lock().await.len() < this.limits.warm_pool {
                    let id = new_id();
                    match this.start(&id, &spec).await {
                        Ok(net) => this.pool.lock().await.push((id, net)),
                        Err(e) => {
                            tracing::warn!("could not start a warm sandbox: {e}");
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        }
                    }
                }
                this.pool_wanted.notified().await;
            }
        })
    }

    async fn take_from_pool(&self) -> Option<(String, Option<Net>)> {
        if self.limits.warm_pool == 0 {
            return None;
        }
        let mut pool = self.pool.lock().await;
        let id = if pool.is_empty() { None } else { Some(pool.remove(0)) };
        drop(pool);
        self.pool_wanted.notify_one();
        id
    }

    /// Whether sandboxes on this server can be given network access.
    pub fn has_network(&self) -> bool {
        self.backend.egress_socket(&new_id()).is_some()
    }

    pub fn backend_kind(&self) -> &'static str {
        self.backend.kind()
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    pub async fn create(&self, opts: CreateOptions) -> Result<SandboxInfo, ManagerError> {
        let l = &self.limits;
        let cpus = opts.cpus.unwrap_or(l.default_cpus);
        if cpus == 0 || cpus > l.max_cpus {
            return Err(ManagerError::Invalid(format!(
                "cpus must be between 1 and {}",
                l.max_cpus
            )));
        }
        let memory_mb = opts.memory_mb.unwrap_or(l.default_memory_mb);
        if !(128..=l.max_memory_mb).contains(&memory_mb) {
            return Err(ManagerError::Invalid(format!(
                "memory_mb must be between 128 and {}",
                l.max_memory_mb
            )));
        }
        let ttl = opts.ttl.unwrap_or(l.default_ttl);
        if ttl.is_zero() || ttl > l.max_ttl {
            return Err(ManagerError::Invalid(format!(
                "ttl_secs must be between 1 and {}",
                l.max_ttl.as_secs()
            )));
        }
        if let Some(policy) = &opts.network {
            policy
                .validate()
                .map_err(|e| ManagerError::Invalid(format!("network: {e}")))?;
            if !policy.allow.is_empty() && !self.has_network() {
                return Err(no_network());
            }
        }
        if let Some(image) = &opts.image
            && (image.is_empty() || image.starts_with('-') || image.chars().any(char::is_whitespace))
        {
            return Err(ManagerError::Invalid(format!("invalid image name {image:?}")));
        }

        let spec = SandboxSpec {
            image: opts.image.clone(),
            cpus,
            memory_mb,
        };
        let mut pooled = if spec == self.default_spec() {
            self.take_from_pool().await
        } else {
            None
        };
        let from_pool = pooled.is_some();
        let id = pooled.as_ref().map(|(id, _)| id.clone()).unwrap_or_else(new_id);
        let now = unix_now();
        let info = SandboxInfo {
            id: id.clone(),
            backend: self.backend.kind(),
            image: opts.image.clone(),
            cpus,
            memory_mb,
            created_at: now,
            expires_at: now + ttl.as_secs(),
            network: self.backend.egress_socket(&id).is_some(),
        };
        {
            let mut map = self.sandboxes.lock().await;
            if map.len() >= l.max_sandboxes {
                drop(map);
                if let Some(p) = pooled {
                    // Put it back for the next request.
                    self.pool.lock().await.insert(0, p);
                }
                return Err(ManagerError::Full(l.max_sandboxes));
            }
            map.insert(
                id.clone(),
                Entry {
                    info: info.clone(),
                    ready: from_pool,
                    deadline: Instant::now() + ttl,
                    net: pooled.take().and_then(|(_, net)| net),
                },
            );
        }
        if from_pool {
            tracing::info!(id, "sandbox handed out from the warm pool");
        } else {
            match self.start(&id, &spec).await {
                Ok(net) => {
                    if let Some(e) = self.sandboxes.lock().await.get_mut(&id) {
                        e.ready = true;
                        e.net = net;
                    }
                    tracing::info!(id, backend = self.backend.kind(), "sandbox created");
                }
                Err(e) => {
                    self.sandboxes.lock().await.remove(&id);
                    tracing::warn!(id, "sandbox failed to start: {e}");
                    return Err(e);
                }
            }
        }
        if let Some(policy) = opts.network
            && let Err(e) = self.set_network(&id, policy).await
        {
            let _ = self.destroy(&id).await;
            return Err(e);
        }
        Ok(info)
    }

    async fn net(&self, id: &str) -> Result<Arc<SandboxNet>, ManagerError> {
        match self.sandboxes.lock().await.get(id) {
            None => Err(ManagerError::NotFound(id.to_string())),
            Some(e) if !e.ready => Err(ManagerError::Starting(id.to_string())),
            Some(e) => e.net.as_ref().map(|n| Arc::clone(&n.state)).ok_or_else(no_network),
        }
    }

    /// Replaces a sandbox's network rules. New requests follow them at once.
    pub async fn set_network(&self, id: &str, policy: Policy) -> Result<PolicyView, ManagerError> {
        let net = self.net(id).await?;
        net.set_policy(policy)
            .map_err(|e| ManagerError::Invalid(format!("network: {e}")))?;
        tracing::info!(id, rules = net.policy().allow.len(), "network rules set");
        Ok(net.policy().view())
    }

    /// A sandbox's network rules, without secret values.
    pub async fn network(&self, id: &str) -> Result<PolicyView, ManagerError> {
        Ok(self.net(id).await?.policy().view())
    }

    /// Recent outbound calls from a sandbox, oldest first.
    pub async fn network_log(&self, id: &str) -> Result<Vec<LogEntry>, ManagerError> {
        Ok(self.net(id).await?.log())
    }

    pub async fn list(&self) -> Vec<SandboxInfo> {
        let mut out: Vec<_> = self.sandboxes.lock().await.values().map(|e| e.info.clone()).collect();
        out.sort_by(|a, b| a.created_at.cmp(&b.created_at).then_with(|| a.id.cmp(&b.id)));
        out
    }

    pub async fn get(&self, id: &str) -> Result<SandboxInfo, ManagerError> {
        self.sandboxes
            .lock()
            .await
            .get(id)
            .map(|e| e.info.clone())
            .ok_or_else(|| ManagerError::NotFound(id.to_string()))
    }

    /// Returns whether the sandbox has network access.
    async fn ensure_ready(&self, id: &str) -> Result<bool, ManagerError> {
        match self.sandboxes.lock().await.get(id) {
            None => Err(ManagerError::NotFound(id.to_string())),
            Some(e) if !e.ready => Err(ManagerError::Starting(id.to_string())),
            Some(e) => Ok(e.net.is_some()),
        }
    }

    pub async fn exec(
        &self,
        id: &str,
        mut req: ExecRequest,
        timeout: Option<Duration>,
    ) -> Result<ExecResult, ManagerError> {
        if req.cmd.is_empty() || req.cmd[0].is_empty() {
            return Err(ManagerError::Invalid("cmd must not be empty".into()));
        }
        let timeout = timeout.unwrap_or(self.limits.default_exec_timeout);
        if timeout.is_zero() || timeout > self.limits.max_exec_timeout {
            return Err(ManagerError::Invalid(format!(
                "timeout_secs must be between 1 and {}",
                self.limits.max_exec_timeout.as_secs()
            )));
        }
        req.timeout_ms = timeout.as_millis() as u64;
        if self.ensure_ready(id).await? {
            // Point common tools at the proxy, unless the caller set them.
            for (k, v) in egress::exec_env() {
                req.env.entry(k.to_string()).or_insert(v);
            }
        }
        match self.backend.call(id, &Request::Exec(req), timeout + CALL_SLACK).await? {
            Response::Exec(r) => Ok(r),
            Response::Error { message } => Err(ManagerError::Agent(message)),
            other => Err(unexpected(other)),
        }
    }

    pub async fn write_file(
        &self,
        id: &str,
        path: String,
        data: Vec<u8>,
        mode: Option<u32>,
    ) -> Result<u64, ManagerError> {
        check_path(&path)?;
        if data.len() > MAX_FILE_BYTES {
            return Err(ManagerError::Invalid(format!(
                "files are limited to {MAX_FILE_BYTES} bytes"
            )));
        }
        self.ensure_ready(id).await?;
        match self
            .backend
            .call(id, &Request::WriteFile { path, data, mode }, SHORT_CALL)
            .await?
        {
            Response::Written { bytes } => Ok(bytes),
            Response::Error { message } => Err(ManagerError::Agent(message)),
            other => Err(unexpected(other)),
        }
    }

    pub async fn read_file(&self, id: &str, path: String) -> Result<Vec<u8>, ManagerError> {
        check_path(&path)?;
        self.ensure_ready(id).await?;
        match self.backend.call(id, &Request::ReadFile { path }, SHORT_CALL).await? {
            Response::File { data } => Ok(data),
            Response::Error { message } => Err(ManagerError::Agent(message)),
            other => Err(unexpected(other)),
        }
    }

    /// Stops every process in the sandbox but its agent, for example after a
    /// fork bomb. Returns how many were stopped.
    pub async fn kill_all(&self, id: &str) -> Result<u32, ManagerError> {
        self.ensure_ready(id).await?;
        match self.backend.call(id, &Request::KillAll, SHORT_CALL).await? {
            Response::Killed { processes } => {
                tracing::info!(id, processes, "stopped every process in the sandbox");
                Ok(processes)
            }
            Response::Error { message } => Err(ManagerError::Agent(message)),
            other => Err(unexpected(other)),
        }
    }

    pub async fn destroy(&self, id: &str) -> Result<(), ManagerError> {
        if self.sandboxes.lock().await.remove(id).is_none() {
            return Err(ManagerError::NotFound(id.to_string()));
        }
        self.backend.destroy(id).await?;
        tracing::info!(id, "sandbox removed");
        Ok(())
    }

    /// Removes every sandbox whose time is up. Returns how many were removed.
    pub async fn reap_expired(&self) -> usize {
        let now = Instant::now();
        let expired: Vec<String> = {
            let mut map = self.sandboxes.lock().await;
            let ids: Vec<String> = map
                .iter()
                .filter(|(_, e)| e.ready && e.deadline <= now)
                .map(|(id, _)| id.clone())
                .collect();
            for id in &ids {
                map.remove(id);
            }
            ids
        };
        for id in &expired {
            if let Err(e) = self.backend.destroy(id).await {
                tracing::warn!(id, "could not remove expired sandbox: {e}");
            } else {
                tracing::info!(id, "sandbox expired and was removed");
            }
        }
        expired.len()
    }

    /// Runs [`Manager::reap_expired`] every `every` until the task is dropped.
    pub fn spawn_reaper(self: &Arc<Self>, every: Duration) -> tokio::task::JoinHandle<()> {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            loop {
                tick.tick().await;
                this.reap_expired().await;
            }
        })
    }

    /// Removes every sandbox. Used on shutdown.
    pub async fn destroy_all(&self) {
        let mut ids: Vec<String> = self.sandboxes.lock().await.drain().map(|(id, _)| id).collect();
        ids.extend(self.pool.lock().await.drain(..).map(|(id, _)| id));
        for id in ids {
            let _ = self.backend.destroy(&id).await;
        }
    }
}

fn no_network() -> ManagerError {
    ManagerError::Invalid(
        "this server's backend cannot give sandboxes network access (Docker needs a socket folder; \
         --docker-exec-only has no network)"
            .into(),
    )
}

fn new_id() -> String {
    format!("sb_{}", uuid::Uuid::new_v4().simple())
}

fn check_path(path: &str) -> Result<(), ManagerError> {
    if !path.starts_with('/') || path.contains('\0') {
        return Err(ManagerError::Invalid(
            "path must be an absolute path inside the sandbox".into(),
        ));
    }
    Ok(())
}

fn unexpected(resp: Response) -> ManagerError {
    ManagerError::Backend(BackendError::Transport(format!(
        "unexpected answer from agent: {resp:?}"
    )))
}
