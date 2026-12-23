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

mod common;

use ekant::backend::{Backend, DockerBackend, DockerConfig, FirecrackerBackend, FirecrackerConfig, JailerConfig};
use ekant::egress::{AllowRule, EgressConfig, Policy, SecretRule};
use ekant::manager::{CreateOptions, Limits, Manager, ManagerError};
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
    let manager = Manager::new(backend.clone(), Limits::default());
    let started = Instant::now();
    backend.warm_up(&manager.default_spec()).await;
    eprintln!("{} warm-up took {:?}", backend.kind(), started.elapsed());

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

    // Default size: on Firecracker these come from the snapshot template.
    let t = Instant::now();
    let a = manager
        .create(CreateOptions::default())
        .await
        .expect("create default a")
        .id;
    eprintln!("default-size sandbox ready in {:?}", t.elapsed());
    let t = Instant::now();
    let b = manager
        .create(CreateOptions::default())
        .await
        .expect("create default b")
        .id;
    eprintln!("second default-size sandbox ready in {:?}", t.elapsed());
    // Each has its own disk: a file written in one is not in the other.
    manager
        .write_file(&a, "/root/only-in-a".into(), b"a".to_vec(), None)
        .await
        .unwrap();
    assert!(manager.read_file(&b, "/root/only-in-a".into()).await.is_err());
    let r = manager.exec(&b, sh("echo $((6 * 7))"), None).await.unwrap();
    assert_eq!(r.stdout, b"42\n");
    manager.destroy(&a).await.unwrap();
    manager.destroy(&b).await.unwrap();

    // Warm pool: a started sandbox waits and is handed out at once.
    let pooled = Manager::new(
        backend.clone(),
        Limits {
            warm_pool: 1,
            ..Limits::default()
        },
    );
    let filler = pooled.spawn_pool_filler();
    let deadline = Instant::now() + Duration::from_secs(60);
    while pooled.pool_len().await == 0 {
        assert!(Instant::now() < deadline, "warm pool did not fill");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let t = Instant::now();
    let id = pooled.create(CreateOptions::default()).await.unwrap().id;
    eprintln!("sandbox handed out from the warm pool in {:?}", t.elapsed());
    assert_eq!(
        pooled.exec(&id, sh("echo pooled"), None).await.unwrap().stdout,
        b"pooled\n"
    );
    filler.abort();
    pooled.destroy_all().await;
}

/// Pause, resume, fork and templates.
async fn fork_scenario(backend: Arc<dyn Backend>) {
    let manager = Manager::new(backend.clone(), Limits::default());
    let keeps_processes = backend.kind() == "firecracker";
    let id = manager.create(CreateOptions::default()).await.expect("create").id;
    manager
        .exec(&id, sh("echo hello > /tmp/state.txt; sh -c 'while true; do sleep 1; done' > /dev/null 2>&1 & echo $! > /tmp/bg.pid"), None)
        .await
        .unwrap();

    let started = Instant::now();
    let forks = manager.fork(&id, 4, None).await.expect("fork");
    eprintln!("{} forked into 4 in {:?}", backend.kind(), started.elapsed());
    assert!(forks.errors.is_empty(), "{:?}", forks.errors);
    assert_eq!(forks.sandboxes.len(), 4);
    let mut randoms = std::collections::HashSet::new();
    for f in &forks.sandboxes {
        assert_eq!(f.forked_from.as_deref(), Some(id.as_str()));
        let r = manager.exec(&f.id, sh("cat /tmp/state.txt"), None).await.unwrap();
        assert_eq!(r.stdout, b"hello\n");
        if keeps_processes {
            let r = manager
                .exec(&f.id, sh("kill -0 $(cat /tmp/bg.pid) && echo running"), None)
                .await
                .unwrap();
            assert_eq!(
                String::from_utf8_lossy(&r.stdout).trim(),
                "running",
                "background process kept"
            );
        }
        let r = manager
            .exec(&f.id, sh("head -c 16 /dev/urandom | od -An -tx1"), None)
            .await
            .unwrap();
        randoms.insert(r.stdout);
    }
    assert_eq!(randoms.len(), 4, "every fork has its own randomness");
    // Forks are independent of each other and of the original.
    let (a, b) = (&forks.sandboxes[0].id, &forks.sandboxes[1].id);
    manager.exec(a, sh("echo mine > /tmp/only-here"), None).await.unwrap();
    for other in [b, &id] {
        let r = manager
            .exec(other, sh("test -e /tmp/only-here && echo seen || echo absent"), None)
            .await
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&r.stdout).trim(), "absent");
    }
    for f in &forks.sandboxes {
        manager.destroy(&f.id).await.unwrap();
    }

    // Pause and resume.
    manager.pause(&id).await.expect("pause");
    assert!(matches!(
        manager.exec(&id, sh("true"), None).await,
        Err(ManagerError::Paused(_))
    ));
    manager.resume(&id).await.expect("resume");
    let r = manager.exec(&id, sh("cat /tmp/state.txt"), None).await.unwrap();
    assert_eq!(r.stdout, b"hello\n");

    // A saved template outlives the sandbox it came from.
    let name = format!("e2e-{}", std::process::id());
    let t = manager.save_template(&id, &name).await.expect("save template");
    assert_eq!(t.keeps_processes, keeps_processes);
    manager.destroy(&id).await.unwrap();
    assert!(manager.templates().await.iter().any(|t| t.name == name));
    let started = Instant::now();
    let from = manager
        .create(CreateOptions {
            template: Some(name.clone()),
            ..Default::default()
        })
        .await
        .expect("create from template");
    eprintln!(
        "{} sandbox from a saved template ready in {:?}",
        backend.kind(),
        started.elapsed()
    );
    let r = manager.exec(&from.id, sh("cat /tmp/state.txt"), None).await.unwrap();
    assert_eq!(r.stdout, b"hello\n");
    manager.destroy(&from.id).await.unwrap();
    manager.delete_template(&name).await.expect("delete template");
    assert!(!manager.templates().await.iter().any(|t| t.name == name));
}

/// Network access through the proxy, from inside a real sandbox. `image`
/// must have curl.
async fn network_scenario(backend: Arc<dyn Backend>, image: Option<String>) {
    let up = common::start().await;
    // The stand-in API listens on this host's loopback, which only a server
    // started with --egress-allow-private may reach.
    let egress = EgressConfig::new(Some(up.ca_pem.as_bytes()), true).unwrap();
    let manager = Manager::with_egress(backend.clone(), Limits::default(), Arc::new(egress));
    let (hp, p) = (up.https.port(), up.http.port());
    let started = Instant::now();
    let info = manager
        .create(CreateOptions {
            image,
            network: Some(Policy {
                allow: vec![AllowRule {
                    host: "localhost".into(),
                    methods: vec!["GET".into()],
                    paths: vec!["/auth".into(), "/ok/**".into()],
                    ports: vec![hp, p],
                }],
                secrets: vec![SecretRule {
                    host: "localhost".into(),
                    header: "Authorization".into(),
                    value: common::SECRET.into(),
                }],
            }),
            ..Default::default()
        })
        .await
        .expect("create with network rules");
    eprintln!(
        "{} sandbox with network rules ready in {:?}",
        info.backend,
        started.elapsed()
    );
    assert!(info.network);
    let id = info.id;
    // localhost is normally left out of the proxy; here it is the outside API.
    let curl = |args: &str| {
        let mut req = sh(&format!("curl -sS --max-time 10 -w ' %{{http_code}}' {args} 2>&1"));
        req.env.insert("NO_PROXY".into(), String::new());
        req.env.insert("no_proxy".into(), String::new());
        req
    };
    let run = |args: &'static str| {
        let manager = Arc::clone(&manager);
        let id = id.clone();
        let req = curl(&args.replace("{hp}", &hp.to_string()).replace("{p}", &p.to_string()));
        async move {
            let r = manager.exec(&id, req, None).await.unwrap();
            String::from_utf8_lossy(&r.stdout).trim().to_string()
        }
    };
    assert_eq!(run("https://localhost:{hp}/auth").await, "authorized 200");
    assert_eq!(run("http://localhost:{p}/auth").await, "authorized 200");
    assert_eq!(run("https://localhost:{hp}/ok/x").await, "ok GET /ok/x 200");
    let denied = run("https://localhost:{hp}/admin").await;
    assert!(denied.ends_with("403") && denied.contains("not allowed"), "{denied}");
    let denied = run("-X POST https://localhost:{hp}/ok/x").await;
    assert!(denied.ends_with("403"), "{denied}");
    let denied = run("https://example.com/").await;
    assert!(denied.contains("403") || denied.contains("CONNECT"), "{denied}");
    // Without the proxy there is no way out at all.
    let direct = run("--noproxy '*' --connect-timeout 3 http://1.1.1.1/").await;
    assert!(direct.ends_with("000"), "{direct}");
    // The secret never entered the sandbox.
    let r = manager.exec(&id, sh("env; cat /run/ekant/ca.pem"), None).await.unwrap();
    let all = String::from_utf8_lossy(&r.stdout);
    assert!(!all.contains("s3cret"));
    assert!(all.contains("HTTPS_PROXY=http://127.0.0.1:3128"));
    assert!(all.contains("BEGIN CERTIFICATE"));

    let log = manager.network_log(&id).await.unwrap();
    assert!(
        log.iter()
            .any(|e| e.allowed && e.path == "/auth" && e.status == Some(200))
    );
    assert!(log.iter().any(|e| !e.allowed && e.path == "/admin"));
    assert!(log.iter().any(|e| !e.allowed && e.host == "example.com"));

    // Rules can be cleared while the sandbox runs.
    manager.set_network(&id, Policy::default()).await.unwrap();
    let denied = run("https://localhost:{hp}/auth").await;
    assert!(!denied.contains("authorized"), "{denied}");
    manager.destroy(&id).await.unwrap();
}

fn docker_backend_with(socket_dir: Option<PathBuf>) -> Option<DockerBackend> {
    let (Some(_), Some(agent)) = (env("EKANT_TEST_DOCKER"), env("EKANT_AGENT_PATH")) else {
        eprintln!("skipped: set EKANT_TEST_DOCKER=1 and EKANT_AGENT_PATH");
        return None;
    };
    Some(DockerBackend::new(DockerConfig {
        docker_bin: env("EKANT_DOCKER_BIN").unwrap_or_else(|| "docker".into()),
        agent_path: PathBuf::from(agent),
        default_image: env("EKANT_DEFAULT_IMAGE").unwrap_or_else(|| "alpine:3.20".into()),
        pids_limit: 512,
        socket_dir,
    }))
}

#[tokio::test]
async fn docker_backend() {
    let dir = tempfile::tempdir().unwrap();
    if let Some(backend) = docker_backend_with(Some(dir.path().to_path_buf())) {
        let backend: Arc<dyn Backend> = Arc::new(backend);
        scenario(backend.clone()).await;
        fork_scenario(backend.clone()).await;
        let image = env("EKANT_TEST_NET_IMAGE").unwrap_or_else(|| "curlimages/curl:8.11.1".into());
        network_scenario(backend, Some(image)).await;
    }
}

#[tokio::test]
async fn docker_backend_exec_only() {
    if let Some(backend) = docker_backend_with(None) {
        let backend: Arc<dyn Backend> = Arc::new(backend);
        scenario(backend.clone()).await;
        // `docker exec` has no channel for outbound connections.
        let manager = Manager::new(backend, Limits::default());
        let err = manager
            .create(CreateOptions {
                network: Some(Policy {
                    allow: vec![AllowRule {
                        host: "example.com".into(),
                        methods: vec![],
                        paths: vec![],
                        ports: vec![],
                    }],
                    secrets: vec![],
                }),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(err, ManagerError::Invalid(_)), "{err}");
    }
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
        snapshots: true,
        jailer: jailer_from_env(work_dir.path()),
    });
    if backend.jailed() {
        jail_scenario(&backend).await;
    }
    let backend: Arc<dyn Backend> = Arc::new(backend);
    scenario(backend.clone()).await;
    fork_scenario(backend.clone()).await;
    // The CI root filesystem is built from an image with curl.
    if env("EKANT_TEST_NETWORK").is_some() {
        network_scenario(backend, None).await;
    }
}

/// With `EKANT_JAILER_BIN` set (and running as root), VMs run under the jailer.
fn jailer_from_env(work_dir: &std::path::Path) -> Option<JailerConfig> {
    env("EKANT_JAILER_BIN").map(|bin| JailerConfig {
        jailer_bin: bin.into(),
        uid_start: 900_000,
        uid_count: 100,
        gid: 900_000,
        chroot_base: work_dir.join("jail"),
        cgroups: true,
    })
}

/// Under the jailer, Firecracker runs as its own unprivileged user, sees
/// only its own folder and sits in its own cgroup.
async fn jail_scenario(backend: &FirecrackerBackend) {
    let spec = ekant::backend::SandboxSpec {
        image: None,
        cpus: 1,
        memory_mb: 256,
    };
    backend.cleanup_stale().await;
    backend.warm_up(&spec).await;
    let mut uids = Vec::new();
    for id in ["sb_jail-a", "sb_jail-b"] {
        backend.create(id, &spec).await.expect("jailed sandbox starts");
        let pid = backend.process_id(id).await.expect("firecracker pid");
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        let uid: u32 = status
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .and_then(|l| l.split_whitespace().next())
            .and_then(|u| u.parse().ok())
            .expect("uid line");
        assert!(uid >= 900_000, "firecracker runs as {uid}, not a jail user");
        uids.push(uid);
        // After pivot_root the link reads "/", so compare the folders themselves.
        use std::os::unix::fs::MetadataExt;
        let seen = std::fs::metadata(format!("/proc/{pid}/root")).unwrap();
        let own = std::fs::metadata(backend.sandbox_dir(id)).unwrap();
        assert_eq!(
            (seen.dev(), seen.ino()),
            (own.dev(), own.ino()),
            "firecracker's root is its own folder"
        );
        assert!(
            !std::path::Path::new(&format!("/proc/{pid}/root/etc")).exists(),
            "the host's files are out of sight"
        );
        if std::path::Path::new("/dev/shm").is_dir() {
            assert!(
                std::path::Path::new(&format!("/proc/{pid}/root/out")).is_dir(),
                "the jail has its in-memory fork folder"
            );
        }
        let cgroup = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap();
        assert!(
            cgroup.contains("/ekant/ekant-"),
            "firecracker is in its own cgroup: {cgroup}"
        );
        let reply = backend
            .call(id, &ekant_proto::Request::Ping, Duration::from_secs(5))
            .await
            .expect("the agent answers");
        assert!(matches!(reply, ekant_proto::Response::Pong { .. }), "{reply:?}");
    }
    assert_ne!(uids[0], uids[1], "each VM has its own user");
    for id in ["sb_jail-a", "sb_jail-b"] {
        let dir = backend.sandbox_dir(id);
        backend.destroy(id).await.unwrap();
        assert!(!dir.exists(), "the jail is removed");
    }
    let jails = backend.sandbox_dir("sb_jail-a");
    let jails = jails.parent().and_then(|p| p.parent()).unwrap().to_path_buf();
    let mounts = std::fs::read_to_string("/proc/self/mounts").unwrap();
    assert!(
        !mounts.lines().any(|l| l.contains(&*jails.to_string_lossy())),
        "no mounts are left under {}",
        jails.display()
    );
    eprintln!("jail: VMs ran as users {uids:?}, each in its own root folder and cgroup");
}
