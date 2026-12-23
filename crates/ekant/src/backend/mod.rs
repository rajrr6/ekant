//! Backends create, talk to and remove one sandbox each. The manager above
//! them tracks lifetimes and limits.

pub mod docker;
pub mod firecracker;

use std::time::Duration;

use async_trait::async_trait;
use ekant_proto::{MAX_FRAME_BYTES, Request, Response};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

pub use docker::{DockerBackend, DockerConfig};
pub use firecracker::{FirecrackerBackend, FirecrackerConfig};

/// What a caller asked for, after the manager has applied defaults and limits.
#[derive(Debug, Clone, PartialEq)]
pub struct SandboxSpec {
    /// Container image. Only the Docker backend uses it.
    pub image: Option<String>,
    pub cpus: u32,
    pub memory_mb: u32,
}

#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    #[error("{0}")]
    Unsupported(String),
    #[error("could not start the sandbox: {0}")]
    Start(String),
    #[error("could not reach the sandbox: {0}")]
    Transport(String),
    #[error("the sandbox did not answer in time")]
    Timeout,
}

#[async_trait]
pub trait Backend: Send + Sync + 'static {
    /// Short name shown in the API, such as `docker` or `firecracker`.
    fn kind(&self) -> &'static str;

    /// Removes anything an earlier run left behind. Called once at startup.
    async fn cleanup_stale(&self) {}

    /// Prepares to start sandboxes of the default size quickly, for example
    /// by pulling an image or booting a VM once to snapshot it. Called once
    /// at startup, after [`Backend::cleanup_stale`]. Failure only costs speed.
    async fn warm_up(&self, _default: &SandboxSpec) {}

    /// Creates and starts a sandbox, returning once its agent answers.
    async fn create(&self, id: &str, spec: &SandboxSpec) -> Result<(), BackendError>;

    /// Sends one request to the sandbox's agent.
    async fn call(&self, id: &str, req: &Request, timeout: Duration) -> Result<Response, BackendError>;

    /// Stops the sandbox and frees everything it used. Must be safe to call
    /// for a sandbox that is already gone.
    /// Host path of the Unix socket where this sandbox's outbound
    /// connections arrive. `None` means this backend cannot give sandboxes
    /// network access.
    fn egress_socket(&self, _id: &str) -> Option<std::path::PathBuf> {
        None
    }

    async fn destroy(&self, id: &str) -> Result<(), BackendError>;
}

/// Writes one request frame to `stream` and reads one response frame.
pub(crate) async fn exchange<S>(stream: S, req: &Request) -> Result<Response, BackendError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let mut frame = serde_json::to_vec(req).map_err(|e| BackendError::Transport(e.to_string()))?;
    frame.push(b'\n');
    writer
        .write_all(&frame)
        .await
        .map_err(|e| BackendError::Transport(e.to_string()))?;
    writer
        .flush()
        .await
        .map_err(|e| BackendError::Transport(e.to_string()))?;
    read_response(reader).await
}

/// Reads one response frame.
pub(crate) async fn read_response<R: AsyncRead + Unpin>(reader: R) -> Result<Response, BackendError> {
    let mut line = Vec::new();
    let mut limited = BufReader::new(reader).take(MAX_FRAME_BYTES as u64 + 1);
    limited
        .read_until(b'\n', &mut line)
        .await
        .map_err(|e| BackendError::Transport(e.to_string()))?;
    if line.last() != Some(&b'\n') {
        return Err(BackendError::Transport(if line.len() > MAX_FRAME_BYTES {
            "response too large".into()
        } else {
            "the agent closed the connection without answering".into()
        }));
    }
    line.pop();
    serde_json::from_slice(&line).map_err(|e| BackendError::Transport(format!("bad response from agent: {e}")))
}

/// Checks that `id` is safe to use in a container name or a path.
pub(crate) fn check_id(id: &str) -> Result<(), BackendError> {
    if !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
        Ok(())
    } else {
        Err(BackendError::Start(format!("invalid sandbox id {id:?}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn exchange_writes_and_reads_one_frame() {
        let (client, server) = tokio::io::duplex(1024);
        let agent = tokio::spawn(async move {
            let (r, mut w) = tokio::io::split(server);
            let mut line = Vec::new();
            BufReader::new(r).read_until(b'\n', &mut line).await.unwrap();
            assert_eq!(line, b"{\"op\":\"ping\"}\n");
            w.write_all(b"{\"status\":\"pong\",\"version\":1}\n").await.unwrap();
        });
        let resp = exchange(client, &Request::Ping).await.unwrap();
        assert_eq!(resp, Response::Pong { version: 1 });
        agent.await.unwrap();
    }

    #[tokio::test]
    async fn closed_connection_is_an_error() {
        let err = read_response(&b"{\"status\":"[..]).await.unwrap_err();
        assert!(err.to_string().contains("without answering"), "{err}");
    }

    #[test]
    fn ids_are_checked() {
        assert!(check_id("sb_0123abcd").is_ok());
        assert!(check_id("../etc").is_err());
        assert!(check_id("").is_err());
        assert!(check_id("a b").is_err());
    }
}
