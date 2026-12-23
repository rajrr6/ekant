//! Firecracker backend. Each sandbox is a microVM with its own kernel, a
//! private copy of the root filesystem and no network device. The agent is
//! the VM's init process and answers on vsock.
//!
//! Fast start: at startup the backend boots one VM of the default size,
//! pauses it and takes a snapshot (the template). Sandboxes of that size are
//! then restored from the snapshot instead of booting. The memory file is
//! mapped copy-on-write, so restored VMs share its pages until they write.
//! Every path inside the VM config is relative and Firecracker runs inside
//! the sandbox's own directory, so one snapshot serves every sandbox.
//!
//! The same snapshots make saved templates and forks: a running sandbox is
//! paused for a moment, its memory, VM state and disk are saved, and new
//! sandboxes restore from that, with every process still running.
//!
//! Needs Linux with KVM. For production, run Firecracker under its
//! `jailer`; this backend starts it directly to keep setup small.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ekant_proto::EGRESS_VSOCK_PORT;
use ekant_proto::{AGENT_VSOCK_PORT, Request, Response};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::{Child, Command};
use tokio::sync::{Mutex, OnceCell};

use super::{Backend, BackendError, FORK_PREFIX, SandboxSpec, TemplateInfo, check_id, check_template_name, exchange};

/// Guest context id. Each VM has its own vsock device, so all can use 3.
const GUEST_CID: u32 = 3;
/// Directory under the work dir that holds the snapshot template.
const TEMPLATE_DIR: &str = "_template";
/// Directory under the work dir that holds saved templates, one folder each.
const SAVED_DIR: &str = "templates";

#[derive(Debug, Clone)]
pub struct FirecrackerConfig {
    pub firecracker_bin: PathBuf,
    /// Uncompressed guest kernel (`vmlinux`) with virtio-vsock built in.
    pub kernel: PathBuf,
    /// ext4 image with the agent at `/sbin/ekant-agent`. Each sandbox gets a copy.
    pub rootfs: PathBuf,
    /// Directory for per-sandbox files: rootfs copy, sockets, log. Must be absolute.
    pub work_dir: PathBuf,
    /// How long to wait for the agent to answer after boot or restore.
    pub boot_timeout: Duration,
    /// Restore sandboxes of the default size from a snapshot.
    pub snapshots: bool,
}

/// A paused VM's snapshot that new sandboxes of the same size start from.
#[derive(Debug, Clone)]
struct Template {
    dir: PathBuf,
    cpus: u32,
    memory_mb: u32,
}

pub struct FirecrackerBackend {
    config: FirecrackerConfig,
    vms: Mutex<HashMap<String, Child>>,
    /// CPUs and memory of each live VM, which a saved template keeps.
    sizes: Mutex<HashMap<String, (u32, u32)>>,
    template: OnceCell<Option<Template>>,
}

impl FirecrackerBackend {
    pub fn new(config: FirecrackerConfig) -> Self {
        Self {
            config,
            vms: Mutex::new(HashMap::new()),
            sizes: Mutex::new(HashMap::new()),
            template: OnceCell::new(),
        }
    }

    fn dir(&self, id: &str) -> PathBuf {
        self.config.work_dir.join(id)
    }

    fn saved_dir(&self, name: &str) -> PathBuf {
        if name.starts_with(FORK_PREFIX)
            && let Some(root) = self.fork_root()
            && root.join(name).exists()
        {
            return root.join(name);
        }
        self.config.work_dir.join(SAVED_DIR).join(name)
    }

    /// Where a fork's short-lived snapshot goes. In memory (`/dev/shm`) when
    /// there is room, because writing the VM's memory there takes a fraction
    /// of the time a disk takes, and the copies then map it straight from
    /// memory.
    fn fork_root(&self) -> Option<PathBuf> {
        use std::hash::{Hash, Hasher};
        let shm = Path::new("/dev/shm");
        if !shm.is_dir() {
            return None;
        }
        let mut h = std::collections::hash_map::DefaultHasher::new();
        self.config.work_dir.hash(&mut h);
        Some(shm.join(format!("ekant-{:016x}", h.finish())))
    }

    /// Picks the fork snapshot's folder: memory if it can hold the VM's
    /// memory with room to spare, the work dir otherwise.
    fn fork_has_room(&self, memory_mb: u32) -> bool {
        let Ok(c) = std::ffi::CString::new("/dev/shm") else {
            return false;
        };
        // SAFETY: statvfs(3) on a valid path into a zeroed struct.
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
            return false;
        }
        let free = st.f_bavail as u64 * st.f_frsize as u64;
        // Memory plus the disk's used blocks plus a margin.
        free > (memory_mb as u64 + 1024) * 1024 * 1024
    }

    async fn read_meta(&self, name: &str) -> Result<TemplateInfo, BackendError> {
        let path = self.saved_dir(name).join("meta.json");
        let bytes = tokio::fs::read(&path)
            .await
            .map_err(|_| BackendError::Unsupported(format!("no template named {name}")))?;
        serde_json::from_slice(&bytes).map_err(|e| BackendError::Transport(format!("{}: {e}", path.display())))
    }

    async fn set_state(&self, id: &str, state: &str) -> Result<(), BackendError> {
        api_call(
            &self.dir(id).join("api.sock"),
            "PATCH",
            "/vm",
            &json!({ "state": state }),
        )
        .await
        .map_err(BackendError::Transport)
    }

    /// The JSON Firecracker cold-boots from. Paths to per-sandbox files are
    /// relative to the sandbox directory, which is Firecracker's working
    /// directory, so a snapshot taken from one VM can be restored in another.
    pub fn vm_config(&self, spec: &SandboxSpec) -> Value {
        json!({
            "boot-source": {
                "kernel_image_path": self.config.kernel,
                "boot_args": "console=ttyS0 reboot=k panic=1 pci=off rw init=/sbin/ekant-agent",
            },
            "drives": [{
                "drive_id": "rootfs",
                "path_on_host": "rootfs.ext4",
                "is_root_device": true,
                "is_read_only": false,
            }],
            "machine-config": {
                "vcpu_count": spec.cpus.max(1),
                "mem_size_mib": spec.memory_mb.max(128),
            },
            "vsock": {
                "guest_cid": GUEST_CID,
                "uds_path": "vsock.sock",
            },
        })
    }

    async fn spawn(&self, dir: &Path, with_config: bool) -> Result<Child, BackendError> {
        let start = |e: std::io::Error| BackendError::Start(e.to_string());
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("firecracker.log"))
            .map_err(start)?;
        let mut cmd = Command::new(&self.config.firecracker_bin);
        cmd.current_dir(dir).arg("--api-sock").arg("api.sock");
        if with_config {
            cmd.arg("--config-file").arg("config.json");
        }
        cmd.stdin(Stdio::null())
            .stdout(log.try_clone().map_err(start)?)
            .stderr(log)
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| BackendError::Start(format!("could not run {}: {e}", self.config.firecracker_bin.display())))
    }

    /// Creates the sandbox directory with its own copy of `rootfs`.
    async fn prepare_dir(&self, dir: &Path, rootfs: &Path) -> Result<(), BackendError> {
        let _ = tokio::fs::remove_dir_all(dir).await;
        tokio::fs::create_dir_all(dir)
            .await
            .map_err(|e| BackendError::Start(e.to_string()))?;
        copy_disk(rootfs, &dir.join("rootfs.ext4")).await
    }

    async fn cold_boot(&self, dir: &Path, spec: &SandboxSpec) -> Result<Child, BackendError> {
        self.prepare_dir(dir, &self.config.rootfs).await?;
        let config = serde_json::to_vec_pretty(&self.vm_config(spec)).expect("valid json");
        tokio::fs::write(dir.join("config.json"), config)
            .await
            .map_err(|e| BackendError::Start(e.to_string()))?;
        self.spawn(dir, true).await
    }

    async fn restore(&self, dir: &Path, template: &Template) -> Result<Child, BackendError> {
        self.prepare_dir(dir, &template.dir.join("rootfs.ext4")).await?;
        // Marks the directory as ours for cleanup_stale.
        tokio::fs::write(dir.join("config.json"), b"{}")
            .await
            .map_err(|e| BackendError::Start(e.to_string()))?;
        let child = self.spawn(dir, false).await?;
        let api = dir.join("api.sock");
        wait_for_socket(&api, Duration::from_secs(5)).await?;
        let body = json!({
            "snapshot_path": template.dir.join("snapshot.state"),
            "mem_backend": { "backend_type": "File", "backend_path": template.dir.join("snapshot.mem") },
            "resume_vm": true,
        });
        api_call(&api, "PUT", "/snapshot/load", &body)
            .await
            .map_err(|e| BackendError::Start(format!("snapshot restore failed: {e}")))?;
        Ok(child)
    }

    /// Waits until the agent in `dir` answers, or the VM dies, or time runs out.
    async fn wait_ready(&self, child: &mut Child, dir: &Path) -> Result<(), BackendError> {
        let deadline = Instant::now() + self.config.boot_timeout;
        loop {
            if let Ok(Some(status)) = child.try_wait() {
                return Err(BackendError::Start(format!(
                    "firecracker exited ({status}) during start: {}",
                    log_tail(dir).await
                )));
            }
            if let Ok(Response::Pong { .. }) = call_dir(dir, &Request::Ping, Duration::from_secs(1)).await {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(BackendError::Start(format!(
                    "the agent did not answer within {:?}: {}",
                    self.config.boot_timeout,
                    log_tail(dir).await
                )));
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Boots one VM of the default size, pauses it and snapshots it.
    async fn build_template(&self, spec: &SandboxSpec) -> Result<Template, BackendError> {
        let dir = self.config.work_dir.join(TEMPLATE_DIR);
        let started = Instant::now();
        let mut child = self.cold_boot(&dir, spec).await?;
        let result = async {
            self.wait_ready(&mut child, &dir).await?;
            let api = dir.join("api.sock");
            let fail = |e: String| BackendError::Start(format!("snapshot failed: {e}"));
            api_call(&api, "PATCH", "/vm", &json!({ "state": "Paused" }))
                .await
                .map_err(fail)?;
            api_call(
                &api,
                "PUT",
                "/snapshot/create",
                &json!({ "snapshot_type": "Full", "snapshot_path": "snapshot.state", "mem_file_path": "snapshot.mem" }),
            )
            .await
            .map_err(fail)?;
            Ok(())
        }
        .await;
        let _ = child.kill().await;
        result?;
        tracing::info!(cpus = spec.cpus, memory_mb = spec.memory_mb, took = ?started.elapsed(), "snapshot template ready");
        Ok(Template {
            dir,
            cpus: spec.cpus,
            memory_mb: spec.memory_mb,
        })
    }

    fn template_for(&self, spec: &SandboxSpec) -> Option<Template> {
        let t = self.template.get()?.as_ref()?;
        (spec.image.is_none() && spec.cpus == t.cpus && spec.memory_mb == t.memory_mb).then(|| t.clone())
    }

    async fn start(&self, id: &str, spec: &SandboxSpec) -> Result<(), BackendError> {
        let dir = self.dir(id);
        let mut child = match self.template_for(spec) {
            Some(t) => self.restore(&dir, &t).await?,
            None => self.cold_boot(&dir, spec).await?,
        };
        let ready = self.wait_ready(&mut child, &dir).await;
        self.vms.lock().await.insert(id.to_string(), child);
        self.sizes
            .lock()
            .await
            .insert(id.to_string(), (spec.cpus, spec.memory_mb));
        ready
    }
}

/// Makes `dir` readable by its owner only.
fn private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Copies a disk image cheaply: a reflink where the filesystem supports it,
/// otherwise a sparse copy that skips the image's empty blocks. A fresh
/// rootfs is mostly empty, so this is far faster than a plain copy.
async fn copy_disk(from: &Path, to: &Path) -> Result<(), BackendError> {
    let cp = Command::new("cp")
        .arg("--reflink=auto")
        .arg("--sparse=always")
        .arg(from)
        .arg(to)
        .stdin(Stdio::null())
        .output()
        .await;
    match cp {
        Ok(out) if out.status.success() => Ok(()),
        _ => tokio::fs::copy(from, to)
            .await
            .map(|_| ())
            .map_err(|e| BackendError::Start(format!("could not copy rootfs {}: {e}", from.display()))),
    }
}

/// Connects to the agent of the VM whose files are in `dir`.
async fn call_dir(dir: &Path, req: &Request, timeout: Duration) -> Result<Response, BackendError> {
    let uds = dir.join("vsock.sock");
    let work = async {
        let stream = UnixStream::connect(&uds)
            .await
            .map_err(|e| BackendError::Transport(e.to_string()))?;
        let mut stream = BufReader::new(stream);
        // Firecracker's host-side vsock handshake.
        stream
            .get_mut()
            .write_all(format!("CONNECT {AGENT_VSOCK_PORT}\n").as_bytes())
            .await
            .map_err(|e| BackendError::Transport(e.to_string()))?;
        let mut ack = String::new();
        stream
            .read_line(&mut ack)
            .await
            .map_err(|e| BackendError::Transport(e.to_string()))?;
        if !ack.starts_with("OK ") {
            return Err(BackendError::Transport(format!(
                "vsock handshake failed: {:?}",
                ack.trim()
            )));
        }
        exchange(stream, req).await
    };
    tokio::time::timeout(timeout, work)
        .await
        .map_err(|_| BackendError::Timeout)?
}

/// Waits until something accepts connections on `path`. The socket file
/// can appear a moment before Firecracker listens on it.
async fn wait_for_socket(path: &Path, limit: Duration) -> Result<(), BackendError> {
    let deadline = Instant::now() + limit;
    while UnixStream::connect(path).await.is_err() {
        if Instant::now() >= deadline {
            return Err(BackendError::Start(format!("{} did not appear", path.display())));
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    Ok(())
}

/// One request to Firecracker's HTTP API on its Unix socket.
pub(crate) async fn api_call(sock: &Path, method: &str, path: &str, body: &Value) -> Result<(), String> {
    let mut stream = UnixStream::connect(sock)
        .await
        .map_err(|e| format!("{}: {e}", sock.display()))?;
    let body = body.to_string();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.map_err(|e| e.to_string())?;
    let (status, text) = read_http_response(&mut stream).await?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!("{method} {path}: HTTP {status}: {text}"))
    }
}

/// Reads one HTTP/1.1 response with a Content-Length body (or none).
async fn read_http_response<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> Result<(u16, String), String> {
    let mut reader = BufReader::new(r);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await.map_err(|e| e.to_string())?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("bad status line {status_line:?}"))?;
    let mut length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await.map_err(|e| e.to_string())? == 0 {
            break;
        }
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            length = v.trim().parse().map_err(|_| format!("bad content-length {v:?}"))?;
        }
    }
    let mut body = vec![0u8; length.min(1 << 20)];
    reader.read_exact(&mut body).await.map_err(|e| e.to_string())?;
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

async fn log_tail(dir: &Path) -> String {
    let log = tokio::fs::read(dir.join("firecracker.log")).await.unwrap_or_default();
    let text = String::from_utf8_lossy(&log);
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(15)..].join("\n")
}

#[async_trait]
impl Backend for FirecrackerBackend {
    fn kind(&self) -> &'static str {
        "firecracker"
    }

    async fn cleanup_stale(&self) {
        // Sandbox folders hold sockets to each VM's agent and Firecracker's
        // API, and saved memory: keep other users of this host out.
        for dir in [Some(self.config.work_dir.clone()), self.fork_root()]
            .into_iter()
            .flatten()
        {
            let _ = std::fs::create_dir_all(&dir);
            let _ = private_dir(&dir);
        }
        let Ok(mut entries) = tokio::fs::read_dir(&self.config.work_dir).await else {
            return;
        };
        while let Ok(Some(entry)) = entries.next_entry().await {
            let path = entry.path();
            if path.join("config.json").exists() {
                tracing::info!(dir = %path.display(), "removing files left from an earlier run");
                let _ = tokio::fs::remove_dir_all(&path).await;
            }
        }
        // Forks that did not finish.
        let roots = [Some(self.config.work_dir.join(SAVED_DIR)), self.fork_root()];
        for root in roots.into_iter().flatten() {
            if let Ok(mut entries) = tokio::fs::read_dir(root).await {
                while let Ok(Some(entry)) = entries.next_entry().await {
                    if entry.file_name().to_string_lossy().starts_with(FORK_PREFIX) {
                        let _ = tokio::fs::remove_dir_all(entry.path()).await;
                    }
                }
            }
        }
    }

    async fn warm_up(&self, default: &SandboxSpec) {
        if !self.config.snapshots {
            return;
        }
        self.template
            .get_or_init(|| async {
                match self.build_template(default).await {
                    Ok(t) => Some(t),
                    Err(e) => {
                        tracing::warn!("could not build the snapshot template, sandboxes will cold boot: {e}");
                        None
                    }
                }
            })
            .await;
    }

    async fn create(&self, id: &str, spec: &SandboxSpec) -> Result<(), BackendError> {
        check_id(id)?;
        if spec.image.is_some() {
            return Err(BackendError::Unsupported(
                "the firecracker backend boots its configured rootfs; per-sandbox images come in a later release"
                    .into(),
            ));
        }
        let result = self.start(id, spec).await;
        if result.is_err() {
            let _ = self.destroy(id).await;
        }
        result
    }

    async fn call(&self, id: &str, req: &Request, timeout: Duration) -> Result<Response, BackendError> {
        check_id(id)?;
        call_dir(&self.dir(id), req, timeout).await
    }

    fn egress_socket(&self, id: &str) -> Option<PathBuf> {
        // Firecracker hands a guest's connection to host port N to
        // `<uds_path>_N` next to the vsock socket.
        Some(
            self.config
                .work_dir
                .join(id)
                .join(format!("vsock.sock_{EGRESS_VSOCK_PORT}")),
        )
    }

    async fn pause(&self, id: &str) -> Result<(), BackendError> {
        check_id(id)?;
        self.set_state(id, "Paused").await
    }

    async fn resume(&self, id: &str) -> Result<(), BackendError> {
        check_id(id)?;
        self.set_state(id, "Resumed").await
    }

    async fn save(&self, id: &str, name: &str) -> Result<TemplateInfo, BackendError> {
        check_id(id)?;
        if !name.starts_with(FORK_PREFIX) {
            check_template_name(name)?;
        }
        let (cpus, memory_mb) = *self
            .sizes
            .lock()
            .await
            .get(id)
            .ok_or_else(|| BackendError::Transport(format!("no VM for {id}")))?;
        let target = match self.fork_root() {
            Some(root) if name.starts_with(FORK_PREFIX) && self.fork_has_room(memory_mb) => root.join(name),
            _ => self.config.work_dir.join(SAVED_DIR).join(name),
        };
        if target.exists() {
            return Err(BackendError::Unsupported(format!(
                "a template named {name} already exists"
            )));
        }
        tokio::fs::create_dir_all(&target)
            .await
            .map_err(|e| BackendError::Transport(format!("{}: {e}", target.display())))?;
        if let Some(parent) = target.parent() {
            private_dir(parent).map_err(|e| BackendError::Transport(format!("{}: {e}", parent.display())))?;
        }
        let started = Instant::now();
        self.set_state(id, "Paused").await?;
        let saved = async {
            api_call(
                &self.dir(id).join("api.sock"),
                "PUT",
                "/snapshot/create",
                &json!({
                    "snapshot_type": "Full",
                    "snapshot_path": target.join("snapshot.state"),
                    "mem_file_path": target.join("snapshot.mem"),
                }),
            )
            .await
            .map_err(|e| BackendError::Transport(format!("snapshot failed: {e}")))?;
            // The disk as it is at this paused moment goes with the memory.
            copy_disk(&self.dir(id).join("rootfs.ext4"), &target.join("rootfs.ext4")).await
        }
        .await;
        let paused_for = started.elapsed();
        let resumed = self.set_state(id, "Resumed").await;
        let info = TemplateInfo {
            name: name.to_string(),
            cpus,
            memory_mb,
            created_at: unix_now(),
            keeps_processes: true,
        };
        let written = match saved {
            Ok(()) => tokio::fs::write(target.join("meta.json"), serde_json::to_vec(&info).expect("json"))
                .await
                .map_err(|e| BackendError::Transport(e.to_string())),
            Err(e) => Err(e),
        };
        if let Err(e) = written {
            let _ = tokio::fs::remove_dir_all(&target).await;
            return Err(e);
        }
        resumed?;
        tracing::info!(id, template = name, ?paused_for, "sandbox saved");
        Ok(info)
    }

    async fn create_from(&self, id: &str, name: &str) -> Result<TemplateInfo, BackendError> {
        check_id(id)?;
        let info = self.read_meta(name).await?;
        let template = Template {
            dir: self.saved_dir(name),
            cpus: info.cpus,
            memory_mb: info.memory_mb,
        };
        let dir = self.dir(id);
        let result = async {
            let mut child = self.restore(&dir, &template).await?;
            let ready = self.wait_ready(&mut child, &dir).await;
            self.vms.lock().await.insert(id.to_string(), child);
            self.sizes
                .lock()
                .await
                .insert(id.to_string(), (info.cpus, info.memory_mb));
            ready
        }
        .await;
        if let Err(e) = result {
            let _ = self.destroy(id).await;
            return Err(e);
        }
        Ok(info)
    }

    async fn templates(&self) -> Vec<TemplateInfo> {
        let mut out = Vec::new();
        if let Ok(mut entries) = tokio::fs::read_dir(self.config.work_dir.join(SAVED_DIR)).await {
            while let Ok(Some(entry)) = entries.next_entry().await {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with(FORK_PREFIX) {
                    continue;
                }
                if let Ok(info) = self.read_meta(&name).await {
                    out.push(info);
                }
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    async fn delete_template(&self, name: &str) -> Result<(), BackendError> {
        if !name.starts_with(FORK_PREFIX) {
            check_template_name(name)?;
        }
        let dir = self.saved_dir(name);
        if !dir.join("meta.json").exists() && !name.starts_with(FORK_PREFIX) {
            return Err(BackendError::Unsupported(format!("no template named {name}")));
        }
        // Running sandboxes restored from it keep their memory mapping, so the
        // files can go at once.
        tokio::fs::remove_dir_all(&dir)
            .await
            .map_err(|e| BackendError::Transport(format!("{}: {e}", dir.display())))
    }

    async fn destroy(&self, id: &str) -> Result<(), BackendError> {
        check_id(id)?;
        self.sizes.lock().await.remove(id);
        if let Some(mut child) = self.vms.lock().await.remove(id) {
            let _ = child.kill().await;
        }
        let dir = self.dir(id);
        match tokio::fs::remove_dir_all(&dir).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(BackendError::Transport(format!(
                "could not remove {}: {e}",
                dir.display()
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn backend() -> FirecrackerBackend {
        FirecrackerBackend::new(FirecrackerConfig {
            firecracker_bin: "firecracker".into(),
            kernel: "/k/vmlinux".into(),
            rootfs: "/k/rootfs.ext4".into(),
            work_dir: std::env::temp_dir(),
            boot_timeout: Duration::from_secs(5),
            snapshots: true,
        })
    }

    #[test]
    fn vm_config_uses_relative_paths_for_sandbox_files() {
        let spec = SandboxSpec {
            image: None,
            cpus: 2,
            memory_mb: 512,
        };
        let c = backend().vm_config(&spec);
        assert_eq!(c["boot-source"]["kernel_image_path"], "/k/vmlinux");
        assert!(
            c["boot-source"]["boot_args"]
                .as_str()
                .unwrap()
                .contains("init=/sbin/ekant-agent")
        );
        assert_eq!(c["drives"][0]["path_on_host"], "rootfs.ext4");
        assert_eq!(c["drives"][0]["is_root_device"], true);
        assert_eq!(c["machine-config"]["vcpu_count"], 2);
        assert_eq!(c["machine-config"]["mem_size_mib"], 512);
        assert_eq!(c["vsock"]["guest_cid"], 3);
        assert_eq!(c["vsock"]["uds_path"], "vsock.sock");
    }

    #[tokio::test]
    async fn image_is_refused_for_now() {
        let spec = SandboxSpec {
            image: Some("python:3.12".into()),
            cpus: 1,
            memory_mb: 256,
        };
        assert!(matches!(
            backend().create("sb_x", &spec).await,
            Err(BackendError::Unsupported(_))
        ));
    }

    #[tokio::test]
    async fn parses_http_responses() {
        let mut ok = &b"HTTP/1.1 204 No Content\r\nServer: Firecracker API\r\n\r\n"[..];
        assert_eq!(read_http_response(&mut ok).await.unwrap(), (204, String::new()));
        let mut err = &b"HTTP/1.1 400 Bad Request\r\nContent-Length: 22\r\n\r\n{\"fault_message\":\"x\"}\n"[..];
        assert_eq!(
            read_http_response(&mut err).await.unwrap(),
            (400, "{\"fault_message\":\"x\"}\n".into())
        );
    }

    #[tokio::test]
    async fn api_call_speaks_http_over_a_unix_socket() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("api.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await.unwrap();
            req
        });
        api_call(&sock, "PATCH", "/vm", &json!({"state": "Paused"}))
            .await
            .unwrap();
        let req = server.await.unwrap();
        assert!(req.starts_with("PATCH /vm HTTP/1.1\r\n"), "{req}");
        assert!(req.ends_with("{\"state\":\"Paused\"}"), "{req}");
    }

    #[test]
    fn template_only_matches_its_size() {
        let b = backend();
        b.template
            .set(Some(Template {
                dir: "/t".into(),
                cpus: 1,
                memory_mb: 512,
            }))
            .unwrap();
        assert!(
            b.template_for(&SandboxSpec {
                image: None,
                cpus: 1,
                memory_mb: 512
            })
            .is_some()
        );
        assert!(
            b.template_for(&SandboxSpec {
                image: None,
                cpus: 2,
                memory_mb: 512
            })
            .is_none()
        );
        assert!(
            b.template_for(&SandboxSpec {
                image: None,
                cpus: 1,
                memory_mb: 256
            })
            .is_none()
        );
    }
}
