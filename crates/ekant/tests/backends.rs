//! End-to-end tests against real backends. They are skipped unless their
//! environment is set up:
//!
//! - Docker: `EKANT_TEST_DOCKER=1` and `EKANT_AGENT_PATH` pointing at a
//!   static agent binary.
//! - Firecracker: `EKANT_TEST_FIRECRACKER=1`, `/dev/kvm`, and
//!   `EKANT_FIRECRACKER_BIN`, `EKANT_KERNEL`, `EKANT_ROOTFS`.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ekant::backend::{Backend, DockerBackend, DockerConfig, FirecrackerBackend, FirecrackerConfig};
use ekant::manager::{CreateOptions, Limits, Manager};
use ekant_proto::ExecRequest;

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn sh(script: &str) -> ExecRequest {
    ExecRequest {
        cmd: vec!["sh".into(), "-c".into(), script.into()],
        ..Default::default()
    }
}

/// The same checks for every backend.
async fn scenario(backend: Arc<dyn Backend>) {
    backend.cleanup_stale().await;
    let manager = Manager::new(backend, Limits::default());

    let started = Instant::now();
    let info = manager
        .create(CreateOptions {
            memory_mb: Some(256),
            ..Default::default()
        })
        .await
        .expect("create");
    eprintln!("{} sandbox ready in {:?}", info.backend, started.elapsed());
    let id = info.id.clone();

    let r = manager
        .exec(&id, sh("echo hello; echo oops >&2; exit 4"), None)
        .await
        .unwrap();
    assert_eq!(r.exit_code, Some(4));
    assert_eq!(r.stdout, b"hello\n");
    assert_eq!(r.stderr, b"oops\n");

    let r = manager.exec(&id, sh("hostname"), None).await.unwrap();
    assert_eq!(String::from_utf8_lossy(&r.stdout).trim(), "ekant");

    // No network by default.
    let r = manager
        .exec(&id, sh("ip -o link 2>/dev/null || cat /proc/net/dev"), None)
        .await
        .unwrap();
    let links = String::from_utf8_lossy(&r.stdout);
    assert!(!links.contains("eth0"), "sandbox has a network device:\n{links}");

    manager
        .write_file(
            &id,
            "/tmp/ekant/hello.sh".into(),
            b"echo from-file\n".to_vec(),
            Some(0o755),
        )
        .await
        .unwrap();
    assert_eq!(
        manager.read_file(&id, "/tmp/ekant/hello.sh".into()).await.unwrap(),
        b"echo from-file\n"
    );
    let r = manager.exec(&id, sh("sh /tmp/ekant/hello.sh"), None).await.unwrap();
    assert_eq!(r.stdout, b"from-file\n");

    let started = Instant::now();
    let r = manager
        .exec(&id, sh("sleep 30"), Some(Duration::from_secs(1)))
        .await
        .unwrap();
    assert!(r.timed_out);
    assert!(started.elapsed() < Duration::from_secs(10));

    // Calls in parallel.
    let mut tasks = Vec::new();
    for i in 0..8 {
        let m = manager.clone();
        let id = id.clone();
        tasks.push(tokio::spawn(async move {
            m.exec(&id, sh(&format!("echo {i}")), None).await.unwrap()
        }));
    }
    for (i, t) in tasks.into_iter().enumerate() {
        assert_eq!(t.await.unwrap().stdout, format!("{i}\n").into_bytes());
    }

    manager.destroy(&id).await.unwrap();
    assert!(manager.exec(&id, sh("true"), None).await.is_err());
}

#[tokio::test]
async fn docker_backend() {
    let (Some(_), Some(agent)) = (env("EKANT_TEST_DOCKER"), env("EKANT_AGENT_PATH")) else {
        eprintln!("skipped: set EKANT_TEST_DOCKER=1 and EKANT_AGENT_PATH");
        return;
    };
    let backend = DockerBackend::new(DockerConfig {
        docker_bin: env("EKANT_DOCKER_BIN").unwrap_or_else(|| "docker".into()),
        agent_path: PathBuf::from(agent),
        default_image: env("EKANT_DEFAULT_IMAGE").unwrap_or_else(|| "alpine:3.20".into()),
        pids_limit: 512,
    });
    scenario(Arc::new(backend)).await;
}

#[tokio::test]
async fn firecracker_backend() {
    let Some(_) = env("EKANT_TEST_FIRECRACKER") else {
        eprintln!("skipped: set EKANT_TEST_FIRECRACKER=1");
        return;
    };
    let work_dir = tempfile::tempdir().unwrap();
    let backend = FirecrackerBackend::new(FirecrackerConfig {
        firecracker_bin: env("EKANT_FIRECRACKER_BIN")
            .unwrap_or_else(|| "firecracker".into())
            .into(),
        kernel: env("EKANT_KERNEL").expect("EKANT_KERNEL").into(),
        rootfs: env("EKANT_ROOTFS").expect("EKANT_ROOTFS").into(),
        work_dir: work_dir.path().to_path_buf(),
        boot_timeout: Duration::from_secs(30),
    });
    scenario(Arc::new(backend)).await;
}
