//! Tracks live sandboxes, applies limits and removes sandboxes whose time
//! is up.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ekant_proto::{EGRESS_CA_PATH, ExecRequest, ExecResult, MAX_FILE_BYTES, Request, Response};
use serde::Serialize;
use tokio::sync::{Mutex, Notify};
use tokio::time::Instant;

use crate::backend::{Backend, BackendError, FORK_PREFIX, SandboxSpec, TemplateInfo, check_template_name};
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
    /// This server's name in a cluster. Sandbox ids carry it, so a
    /// coordinator knows where each sandbox lives.
    pub node_name: Option<String>,
    /// Images a request may name (Docker). Each is an exact name, or a
    /// prefix ending in `*`. Empty means any.
    pub allowed_images: Vec<String>,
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
            node_name: None,
            allowed_images: Vec::new(),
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
    /// Start from a saved template instead of a fresh sandbox. Its size
    /// comes from the template.
    pub template: Option<String>,
}

/// Most forks one call may make.
pub const MAX_FORKS: usize = 20;

#[derive(Debug, Clone, Serialize)]
pub struct ForkResult {
    pub sandboxes: Vec<SandboxInfo>,
    /// Forks that could not start, if any.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

/// Where a new sandbox comes from.
enum Source<'a> {
    Fresh(&'a SandboxSpec),
    Template(&'a str),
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    /// The sandbox this one was forked from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forked_from: Option<String>,
    pub paused: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ManagerError {
    #[error("no sandbox with id {0}")]
    NotFound(String),
    #[error("no template named {0}")]
    NoTemplate(String),
    #[error("sandbox {0} is still starting")]
    Starting(String),
    #[error("sandbox {0} is paused; resume it first")]
    Paused(String),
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
    paused: bool,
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
    async fn start(&self, id: &str, source: Source<'_>) -> Result<Option<Net>, ManagerError> {
        match source {
            Source::Fresh(spec) => self.backend.create(id, spec).await?,
            Source::Template(name) => {
                self.backend.create_from(id, name).await?;
            }
        }
        // A sandbox restored from a snapshot starts with the snapshot's
        // random number state; give it its own.
        self.reseed(id).await;
        match self.start_net(id).await {
            Ok(net) => Ok(net),
            Err(e) => {
                let _ = self.backend.destroy(id).await;
                Err(e)
            }
        }
    }

    async fn reseed(&self, id: &str) {
        let mut seed = vec![0u8; 64];
        let read = std::fs::File::open("/dev/urandom").and_then(|mut f| std::io::Read::read_exact(&mut f, &mut seed));
        if let Err(e) = read {
            tracing::warn!("could not read host randomness: {e}");
            return;
        }
        match self.backend.call(id, &Request::Reseed { seed }, SHORT_CALL).await {
            Ok(Response::Reseeded { forced }) => tracing::debug!(id, forced, "random number generator reseeded"),
            Ok(other) => tracing::warn!(id, "reseed: unexpected answer {other:?}"),
            Err(e) => tracing::warn!(id, "reseed failed: {e}"),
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
                    let id = this.new_id();
                    match this.start(&id, Source::Fresh(&spec)).await {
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

    fn new_id(&self) -> String {
        let uuid = uuid::Uuid::new_v4().simple();
        match &self.limits.node_name {
            Some(node) => format!("sb_{node}-{uuid}"),
            None => format!("sb_{uuid}"),
        }
    }

    /// Live sandboxes, not counting the warm pool.
    pub async fn count(&self) -> usize {
        self.sandboxes.lock().await.len()
    }

    /// Whether sandboxes on this server can be given network access.
    pub fn has_network(&self) -> bool {
        self.backend.egress_socket(&self.new_id()).is_some()
    }

    pub fn backend_kind(&self) -> &'static str {
        self.backend.kind()
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    pub async fn create(&self, opts: CreateOptions) -> Result<SandboxInfo, ManagerError> {
        let l = &self.limits;
        let template = match &opts.template {
            Some(name) => {
                if opts.cpus.is_some() || opts.memory_mb.is_some() || opts.image.is_some() {
                    return Err(ManagerError::Invalid(
                        "a sandbox from a template takes its size and image from the template".into(),
                    ));
                }
                check_template_name(name).map_err(|e| ManagerError::Invalid(e.to_string()))?;
                Some(self.template(name).await?)
            }
            None => None,
        };
        let cpus = template
            .as_ref()
            .map(|t| t.cpus)
            .or(opts.cpus)
            .unwrap_or(l.default_cpus);
        if cpus == 0 || cpus > l.max_cpus {
            return Err(ManagerError::Invalid(format!(
                "cpus must be between 1 and {}",
                l.max_cpus
            )));
        }
        let memory_mb = template
            .as_ref()
            .map(|t| t.memory_mb)
            .or(opts.memory_mb)
            .unwrap_or(l.default_memory_mb);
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
        if let Some(image) = &opts.image
            && !l.allowed_images.is_empty()
            && !l.allowed_images.iter().any(|p| match p.strip_suffix('*') {
                Some(prefix) => image.starts_with(prefix),
                None => image == p,
            })
        {
            return Err(ManagerError::Invalid(format!(
                "image {image:?} is not on this server's list of allowed images"
            )));
        }

        let spec = SandboxSpec {
            image: opts.image.clone(),
            cpus,
            memory_mb,
        };
        let mut pooled = if template.is_none() && spec == self.default_spec() {
            self.take_from_pool().await
        } else {
            None
        };
        let from_pool = pooled.is_some();
        let id = pooled
            .as_ref()
            .map(|(id, _)| id.clone())
            .unwrap_or_else(|| self.new_id());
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
            template: opts.template.clone(),
            forked_from: None,
            paused: false,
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
                    paused: false,
                },
            );
        }
        if from_pool {
            tracing::info!(id, "sandbox handed out from the warm pool");
        } else {
            let source = match &opts.template {
                Some(name) => Source::Template(name),
                None => Source::Fresh(&spec),
            };
            match self.start(&id, source).await {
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
            Some(e) if e.paused => Err(ManagerError::Paused(id.to_string())),
            Some(e) => Ok(e.net.is_some()),
        }
    }

    async fn set_paused(&self, id: &str, paused: bool) {
        if let Some(e) = self.sandboxes.lock().await.get_mut(id) {
            e.paused = paused;
            e.info.paused = paused;
        }
    }

    /// Stops the sandbox's CPUs. Its memory, processes and files stay, and
    /// its time keeps running.
    pub async fn pause(&self, id: &str) -> Result<SandboxInfo, ManagerError> {
        self.ensure_ready(id).await?;
        self.backend.pause(id).await?;
        self.set_paused(id, true).await;
        tracing::info!(id, "sandbox paused");
        self.get(id).await
    }

    pub async fn resume(&self, id: &str) -> Result<SandboxInfo, ManagerError> {
        match self.sandboxes.lock().await.get(id) {
            None => return Err(ManagerError::NotFound(id.to_string())),
            Some(e) if !e.paused => return Ok(e.info.clone()),
            Some(_) => {}
        }
        self.backend.resume(id).await?;
        self.set_paused(id, false).await;
        tracing::info!(id, "sandbox resumed");
        self.get(id).await
    }

    async fn template(&self, name: &str) -> Result<TemplateInfo, ManagerError> {
        self.backend
            .templates()
            .await
            .into_iter()
            .find(|t| t.name == name)
            .ok_or_else(|| ManagerError::NoTemplate(name.to_string()))
    }

    /// Saves a running sandbox as a named template that new sandboxes can
    /// start from. On Firecracker the template keeps memory and running
    /// processes; on Docker, files only.
    pub async fn save_template(&self, id: &str, name: &str) -> Result<TemplateInfo, ManagerError> {
        check_template_name(name).map_err(|e| ManagerError::Invalid(e.to_string()))?;
        self.ensure_ready(id).await?;
        Ok(self.backend.save(id, name).await?)
    }

    pub async fn templates(&self) -> Vec<TemplateInfo> {
        self.backend.templates().await
    }

    pub async fn delete_template(&self, name: &str) -> Result<(), ManagerError> {
        check_template_name(name).map_err(|e| ManagerError::Invalid(e.to_string()))?;
        self.template(name).await?;
        Ok(self.backend.delete_template(name).await?)
    }

    /// Makes `count` copies of a running sandbox, each with its own id,
    /// network authority and log, and the original's network rules. The
    /// original pauses only while its state is saved.
    pub async fn fork(
        self: &Arc<Self>,
        id: &str,
        count: usize,
        ttl: Option<Duration>,
    ) -> Result<ForkResult, ManagerError> {
        if !(1..=MAX_FORKS).contains(&count) {
            return Err(ManagerError::Invalid(format!(
                "count must be between 1 and {MAX_FORKS}"
            )));
        }
        let ttl = ttl.unwrap_or(self.limits.default_ttl);
        if ttl.is_zero() || ttl > self.limits.max_ttl {
            return Err(ManagerError::Invalid(format!(
                "ttl_secs must be between 1 and {}",
                self.limits.max_ttl.as_secs()
            )));
        }
        self.ensure_ready(id).await?;
        let (parent, policy) = {
            let map = self.sandboxes.lock().await;
            let e = map.get(id).ok_or_else(|| ManagerError::NotFound(id.to_string()))?;
            if map.len() + count > self.limits.max_sandboxes {
                return Err(ManagerError::Full(self.limits.max_sandboxes));
            }
            (e.info.clone(), e.net.as_ref().map(|n| (*n.state.policy()).clone()))
        };
        let snapshot = format!("{FORK_PREFIX}{}", uuid::Uuid::new_v4().simple());
        let started = std::time::Instant::now();
        let saved = self.backend.save(id, &snapshot).await?;
        let saved_in = started.elapsed();

        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..count {
            let this = Arc::clone(self);
            let snapshot = snapshot.clone();
            let policy = policy.clone();
            let mut info = parent.clone();
            let parent_id = id.to_string();
            tasks.spawn(async move {
                let new = this.new_id();
                let now = unix_now();
                info.id = new.clone();
                info.created_at = now;
                info.expires_at = now + ttl.as_secs();
                info.forked_from = Some(parent_id);
                info.cpus = saved.cpus;
                info.memory_mb = saved.memory_mb;
                info.paused = false;
                {
                    let mut map = this.sandboxes.lock().await;
                    if map.len() >= this.limits.max_sandboxes {
                        return Err(ManagerError::Full(this.limits.max_sandboxes).to_string());
                    }
                    map.insert(
                        new.clone(),
                        Entry {
                            info: info.clone(),
                            ready: false,
                            deadline: Instant::now() + ttl,
                            net: None,
                            paused: false,
                        },
                    );
                }
                match this.start(&new, Source::Template(&snapshot)).await {
                    Ok(net) => {
                        if let (Some(net), Some(policy)) = (&net, policy) {
                            net.state.set_policy(policy).map_err(|e| e.to_string())?;
                        }
                        if let Some(e) = this.sandboxes.lock().await.get_mut(&new) {
                            e.ready = true;
                            e.net = net;
                        }
                        Ok(info)
                    }
                    Err(e) => {
                        this.sandboxes.lock().await.remove(&new);
                        Err(e.to_string())
                    }
                }
            });
        }
        let mut result = ForkResult {
            sandboxes: Vec::new(),
            errors: Vec::new(),
        };
        while let Some(done) = tasks.join_next().await {
            match done {
                Ok(Ok(info)) => result.sandboxes.push(info),
                Ok(Err(e)) => result.errors.push(e),
                Err(e) => result.errors.push(e.to_string()),
            }
        }
        if let Err(e) = self.backend.delete_template(&snapshot).await {
            tracing::warn!(snapshot, "could not remove a fork's snapshot: {e}");
        }
        result.sandboxes.sort_by(|a, b| a.id.cmp(&b.id));
        tracing::info!(id, forks = result.sandboxes.len(), failed = result.errors.len(), ?saved_in,
            took = ?started.elapsed(), "sandbox forked");
        if result.sandboxes.is_empty() {
            return Err(ManagerError::Backend(BackendError::Start(result.errors.join("; "))));
        }
        Ok(result)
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

/// Node names: short, so ids stay under the 64-character limit.
pub fn check_node_name(name: &str) -> Result<(), String> {
    if (1..=16).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) {
        Ok(())
    } else {
        Err(format!("node names are 1 to 16 lowercase letters and digits: {name:?}"))
    }
}

/// The node a sandbox id names, if any: `sb_<node>-<uuid>`.
pub fn node_of(id: &str) -> Option<&str> {
    let rest = id.strip_prefix("sb_")?;
    let (node, uuid) = rest.split_once('-')?;
    (!node.is_empty() && uuid.len() == 32).then_some(node)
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
