//! Firecracker backend. Each sandbox is a microVM with its own kernel, a
//! private copy of the root filesystem and no network. The agent is the
//! VM's init process and answers on vsock.
//!
//! Needs Linux with KVM. For production, run Firecracker under its
//! `jailer`; this backend starts it directly to keep setup small.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ekant_proto::{AGENT_VSOCK_PORT, Request, Response};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

use super::{Backend, BackendError, SandboxSpec, check_id, exchange};

/// Guest context id. Each VM has its own vsock device, so all can use 3.
const GUEST_CID: u32 = 3;

#[derive(Debug, Clone)]
pub struct FirecrackerConfig {
    pub firecracker_bin: PathBuf,
    /// Uncompressed guest kernel (`vmlinux`) with virtio-vsock built in.
    pub kernel: PathBuf,
    /// ext4 image with the agent at `/sbin/ekant-agent`. Each sandbox gets a copy.
    pub rootfs: PathBuf,
    /// Directory for per-sandbox files: rootfs copy, sockets, log.
    pub work_dir: PathBuf,
    /// How long to wait for the agent to answer after boot.
    pub boot_timeout: Duration,
}

pub struct FirecrackerBackend {
    config: FirecrackerConfig,
    vms: Mutex<HashMap<String, Child>>,
}

impl FirecrackerBackend {
    pub fn new(config: FirecrackerConfig) -> Self {
        Self {
            config,
            vms: Mutex::new(HashMap::new()),
        }
    }

    fn dir(&self, id: &str) -> PathBuf {
        self.config.work_dir.join(id)
    }

    /// The JSON Firecracker boots from.
    pub fn vm_config(&self, dir: &Path, spec: &SandboxSpec) -> serde_json::Value {
        json!({
            "boot-source": {
                "kernel_image_path": self.config.kernel,
                "boot_args": "console=ttyS0 reboot=k panic=1 pci=off rw init=/sbin/ekant-agent",
            },
            "drives": [{
                "drive_id": "rootfs",
                "path_on_host": dir.join("rootfs.ext4"),
                "is_root_device": true,
                "is_read_only": false,
            }],
            "machine-config": {
                "vcpu_count": spec.cpus.max(1),
                "mem_size_mib": spec.memory_mb.max(128),
            },
            "vsock": {
                "guest_cid": GUEST_CID,
                "uds_path": dir.join("vsock.sock"),
            },
        })
    }

    async fn boot(&self, id: &str, spec: &SandboxSpec, dir: &Path) -> Result<(), BackendError> {
        let start = |e: std::io::Error| BackendError::Start(e.to_string());
        tokio::fs::create_dir_all(dir).await.map_err(start)?;
        tokio::fs::copy(&self.config.rootfs, dir.join("rootfs.ext4"))
            .await
            .map_err(|e| BackendError::Start(format!("could not copy rootfs {}: {e}", self.config.rootfs.display())))?;
        let config = self.vm_config(dir, spec);
        tokio::fs::write(
            dir.join("config.json"),
            serde_json::to_vec_pretty(&config).expect("valid json"),
        )
        .await
        .map_err(start)?;
        let log = std::fs::File::create(dir.join("firecracker.log")).map_err(start)?;
        let child = Command::new(&self.config.firecracker_bin)
            .arg("--api-sock")
            .arg(dir.join("api.sock"))
            .arg("--config-file")
            .arg(dir.join("config.json"))
            .stdin(Stdio::null())
            .stdout(log.try_clone().map_err(start)?)
            .stderr(log)
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| {
                BackendError::Start(format!("could not run {}: {e}", self.config.firecracker_bin.display()))
            })?;
        self.vms.lock().await.insert(id.to_string(), child);

        let deadline = Instant::now() + self.config.boot_timeout;
        loop {
            if let Some(child) = self.vms.lock().await.get_mut(id)
                && let Ok(Some(status)) = child.try_wait()
            {
                return Err(BackendError::Start(format!(
                    "firecracker exited ({status}) during boot: {}",
                    log_tail(dir).await
                )));
            }
            if let Ok(Response::Pong { .. }) = self.call(id, &Request::Ping, Duration::from_secs(1)).await {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(BackendError::Start(format!(
                    "the agent did not answer within {:?}: {}",
                    self.config.boot_timeout,
                    log_tail(dir).await
                )));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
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
    }

    async fn create(&self, id: &str, spec: &SandboxSpec) -> Result<(), BackendError> {
        check_id(id)?;
        if spec.image.is_some() {
            return Err(BackendError::Unsupported(
                "the firecracker backend boots its configured rootfs; per-sandbox images come in a later release"
                    .into(),
            ));
        }
        let dir = self.dir(id);
        let result = self.boot(id, spec, &dir).await;
        if result.is_err() {
            let _ = self.destroy(id).await;
        }
        result
    }

    async fn call(&self, id: &str, req: &Request, timeout: Duration) -> Result<Response, BackendError> {
        check_id(id)?;
        let uds = self.dir(id).join("vsock.sock");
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

    async fn destroy(&self, id: &str) -> Result<(), BackendError> {
        check_id(id)?;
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

    #[test]
    fn vm_config_has_what_firecracker_needs() {
        let backend = FirecrackerBackend::new(FirecrackerConfig {
            firecracker_bin: "firecracker".into(),
            kernel: "/k/vmlinux".into(),
            rootfs: "/k/rootfs.ext4".into(),
            work_dir: "/w".into(),
            boot_timeout: Duration::from_secs(5),
        });
        let spec = SandboxSpec {
            image: None,
            cpus: 2,
            memory_mb: 512,
        };
        let c = backend.vm_config(Path::new("/w/sb_1"), &spec);
        assert_eq!(c["boot-source"]["kernel_image_path"], "/k/vmlinux");
        assert!(
            c["boot-source"]["boot_args"]
                .as_str()
                .unwrap()
                .contains("init=/sbin/ekant-agent")
        );
        assert_eq!(c["drives"][0]["path_on_host"], "/w/sb_1/rootfs.ext4");
        assert_eq!(c["drives"][0]["is_root_device"], true);
        assert_eq!(c["machine-config"]["vcpu_count"], 2);
        assert_eq!(c["machine-config"]["mem_size_mib"], 512);
        assert_eq!(c["vsock"]["guest_cid"], 3);
        assert_eq!(c["vsock"]["uds_path"], "/w/sb_1/vsock.sock");
    }

    #[tokio::test]
    async fn image_is_refused_for_now() {
        let backend = FirecrackerBackend::new(FirecrackerConfig {
            firecracker_bin: "firecracker".into(),
            kernel: "k".into(),
            rootfs: "r".into(),
            work_dir: std::env::temp_dir(),
            boot_timeout: Duration::from_secs(1),
        });
        let spec = SandboxSpec {
            image: Some("python:3.12".into()),
            cpus: 1,
            memory_mb: 256,
        };
        assert!(matches!(
            backend.create("sb_x", &spec).await,
            Err(BackendError::Unsupported(_))
        ));
    }
}
