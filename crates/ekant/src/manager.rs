//! Tracks live sandboxes, applies limits and removes sandboxes whose time
//! is up.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ekant_proto::{ExecRequest, ExecResult, MAX_FILE_BYTES, Request, Response};
use serde::Serialize;
use tokio::sync::{Mutex, Notify};
use tokio::time::Instant;

use crate::backend::{Backend, BackendError, SandboxSpec};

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
}

pub struct Manager {
    backend: Arc<dyn Backend>,
    limits: Limits,
    sandboxes: Mutex<HashMap<String, Entry>>,
    /// Started sandboxes of the default size, oldest first.
    pool: Mutex<Vec<String>>,
    pool_wanted: Notify,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Manager {
    pub fn new(backend: Arc<dyn Backend>, limits: Limits) -> Arc<Self> {
        Arc::new(Self {
            backend,
            limits,
            sandboxes: Mutex::new(HashMap::new()),
            pool: Mutex::new(Vec::new()),
            pool_wanted: Notify::new(),
        })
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
                    match this.backend.create(&id, &spec).await {
                        Ok(()) => this.pool.lock().await.push(id),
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

    async fn take_from_pool(&self) -> Option<String> {
        if self.limits.warm_pool == 0 {
            return None;
        }
        let mut pool = self.pool.lock().await;
        let id = if pool.is_empty() { None } else { Some(pool.remove(0)) };
        drop(pool);
        self.pool_wanted.notify_one();
        id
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
        let pooled = if spec == self.default_spec() {
            self.take_from_pool().await
        } else {
            None
        };
        let id = pooled.clone().unwrap_or_else(new_id);
        let now = unix_now();
        let info = SandboxInfo {
            id: id.clone(),
            backend: self.backend.kind(),
            image: opts.image.clone(),
            cpus,
            memory_mb,
            created_at: now,
            expires_at: now + ttl.as_secs(),
        };
        {
            let mut map = self.sandboxes.lock().await;
            if map.len() >= l.max_sandboxes {
                drop(map);
                if let Some(id) = pooled {
                    // Put it back for the next request.
                    self.pool.lock().await.insert(0, id);
                }
                return Err(ManagerError::Full(l.max_sandboxes));
            }
            map.insert(
                id.clone(),
                Entry {
                    info: info.clone(),
                    ready: pooled.is_some(),
                    deadline: Instant::now() + ttl,
                },
            );
        }
        if pooled.is_some() {
            tracing::info!(id, "sandbox handed out from the warm pool");
            return Ok(info);
        }

        match self.backend.create(&id, &spec).await {
            Ok(()) => {
                if let Some(e) = self.sandboxes.lock().await.get_mut(&id) {
                    e.ready = true;
                }
                tracing::info!(id, backend = self.backend.kind(), "sandbox created");
                Ok(info)
            }
            Err(e) => {
                self.sandboxes.lock().await.remove(&id);
                tracing::warn!(id, "sandbox failed to start: {e}");
                Err(e.into())
            }
        }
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

    async fn ensure_ready(&self, id: &str) -> Result<(), ManagerError> {
        match self.sandboxes.lock().await.get(id) {
            None => Err(ManagerError::NotFound(id.to_string())),
            Some(e) if !e.ready => Err(ManagerError::Starting(id.to_string())),
            Some(_) => Ok(()),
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
        self.ensure_ready(id).await?;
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
        ids.append(&mut *self.pool.lock().await);
        for id in ids {
            let _ = self.backend.destroy(&id).await;
        }
    }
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
