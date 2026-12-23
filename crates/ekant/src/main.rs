use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use ekant::api::{AppState, router};
use ekant::backend::{Backend, DockerBackend, DockerConfig, FirecrackerBackend, FirecrackerConfig, JailerConfig};
use ekant::bench::{self, BenchOptions};
use ekant::cluster::{self, Cluster};
use ekant::egress::EgressConfig;
use ekant::manager::{Limits, Manager};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "ekant", version, about = "Self-hosted sandboxes for AI agents")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the API server.
    Serve(Box<ServeArgs>),
    /// Measure start and command times for a backend and print a Markdown table.
    Bench(Box<BenchArgs>),
    /// Run in front of several `ekant serve` nodes and spread sandboxes
    /// over them, with the same API as one server.
    Coordinator(Box<CoordinatorArgs>),
    /// Serve Ekant to an AI agent as Model Context Protocol tools on stdio.
    Mcp(Box<McpArgs>),
}

#[derive(clap::Args)]
struct McpArgs {
    /// The Ekant server or coordinator to use.
    #[arg(long, env = "EKANT_URL", default_value = "http://127.0.0.1:7070")]
    url: String,

    #[arg(long, env = "EKANT_API_KEY", hide_env_values = true)]
    api_key: Option<String>,

    /// Network rules (JSON, as for PUT /v1/sandboxes/{id}/network), secrets
    /// included, given to every sandbox this server creates. Without it,
    /// sandboxes have no network.
    #[arg(long, env = "EKANT_MCP_NETWORK_FILE")]
    network_file: Option<PathBuf>,

    /// Offer a tool that lets the agent replace allow rules. Secrets always
    /// come from --network-file only.
    #[arg(long)]
    allow_network_changes: bool,

    /// Lifetime of sandboxes the agent creates when it gives none.
    #[arg(long, default_value_t = 1800)]
    ttl_secs: u64,
}

#[derive(clap::Args)]
struct CoordinatorArgs {
    /// Address to listen on.
    #[arg(long, env = "EKANT_LISTEN", default_value = "127.0.0.1:7070")]
    listen: SocketAddr,

    /// API key that clients send as `Authorization: Bearer <key>`.
    #[arg(long, env = "EKANT_API_KEY", hide_env_values = true)]
    api_key: Option<String>,

    /// Turn authentication off. Only allowed on a loopback address.
    #[arg(long)]
    no_auth: bool,

    /// A node as NAME=URL, for example `a=http://10.0.0.2:7070`. NAME must
    /// match the node's own `--node-name`. Repeat for each node.
    #[arg(long = "node", required = true, value_parser = parse_node)]
    nodes: Vec<(String, String)>,

    /// API key of the nodes. Defaults to this coordinator's key.
    #[arg(long, env = "EKANT_NODE_API_KEY", hide_env_values = true)]
    node_api_key: Option<String>,

    /// Extra certificate authorities (PEM) to trust for https:// nodes.
    #[arg(long, env = "EKANT_NODE_CA_FILE")]
    node_ca_file: Option<PathBuf>,

    /// Seconds between health checks of the nodes.
    #[arg(long, default_value_t = 5)]
    health_secs: u64,
}

fn parse_node(s: &str) -> Result<(String, String), String> {
    let (name, url) = s.split_once('=').ok_or("expected NAME=URL")?;
    Ok((name.to_string(), url.to_string()))
}

#[derive(Clone, Copy, ValueEnum)]
enum BackendKind {
    Docker,
    Firecracker,
}

#[derive(clap::Args)]
struct BackendArgs {
    #[arg(long, env = "EKANT_BACKEND", value_enum, default_value = "docker")]
    backend: BackendKind,

    /// Statically linked ekant-agent binary. Defaults to `ekant-agent` next to this binary.
    #[arg(long, env = "EKANT_AGENT_PATH")]
    agent_path: Option<PathBuf>,

    /// Docker: image used when the request does not name one.
    #[arg(long, env = "EKANT_DEFAULT_IMAGE", default_value = "alpine:3.20")]
    default_image: String,

    /// Docker: the docker command.
    #[arg(long, default_value = "docker")]
    docker_bin: String,

    /// Docker: send every call through `docker exec` instead of a socket in a
    /// mounted folder. Needed for Docker Desktop on macOS and Windows.
    #[arg(long)]
    docker_exec_only: bool,

    /// Firecracker: the firecracker binary.
    #[arg(long, env = "EKANT_FIRECRACKER_BIN", default_value = "firecracker")]
    firecracker_bin: PathBuf,

    /// Firecracker: guest kernel (vmlinux).
    #[arg(long, env = "EKANT_KERNEL")]
    kernel: Option<PathBuf>,

    /// Firecracker: root filesystem image built with images/build-rootfs.sh.
    #[arg(long, env = "EKANT_ROOTFS")]
    rootfs: Option<PathBuf>,

    /// Directory for per-sandbox files.
    #[arg(long, env = "EKANT_WORK_DIR", default_value = "/var/lib/ekant")]
    work_dir: PathBuf,

    /// Firecracker: how long to wait for a new VM's agent to answer.
    #[arg(long, default_value_t = 20)]
    boot_timeout_secs: u64,

    /// Firecracker: boot every VM from scratch instead of restoring a snapshot.
    #[arg(long)]
    no_snapshots: bool,

    /// Firecracker: run every VM under this `jailer` binary (from the same
    /// Firecracker release): its own root folder, its own user, its own
    /// cgroup. Needs Ekant to run as root.
    #[arg(long, env = "EKANT_JAILER_BIN")]
    jailer: Option<PathBuf>,

    /// Jailer: first user id for VMs; each running VM gets its own.
    #[arg(long, default_value_t = 900_000)]
    jailer_uid: u32,

    /// Jailer: how many user ids VMs may use, which caps how many run at once.
    #[arg(long, default_value_t = 10_000)]
    jailer_uid_count: u32,

    /// Jailer: group every VM runs as.
    #[arg(long, default_value_t = 900_000)]
    jailer_gid: u32,

    /// Jailer: folder the jails are built in (default: <work-dir>/jail). Keep
    /// it on the work dir's filesystem so snapshots are linked, not copied.
    #[arg(long)]
    jailer_chroot_base: Option<PathBuf>,

    /// Jailer: do not put each VM in its own cgroup with CPU and memory limits.
    #[arg(long)]
    jailer_no_cgroups: bool,

    /// Size of a sandbox when the request does not give one.
    #[arg(long, default_value_t = 1)]
    default_cpus: u32,

    #[arg(long, default_value_t = 512)]
    default_memory_mb: u32,
}

#[derive(clap::Args)]
struct ServeArgs {
    /// Address to listen on.
    #[arg(long, env = "EKANT_LISTEN", default_value = "127.0.0.1:7070")]
    listen: SocketAddr,

    /// API key that clients send as `Authorization: Bearer <key>`.
    #[arg(long, env = "EKANT_API_KEY", hide_env_values = true)]
    api_key: Option<String>,

    /// Turn authentication off. Only allowed on a loopback address.
    #[arg(long)]
    no_auth: bool,

    #[command(flatten)]
    backend: BackendArgs,

    #[arg(long, default_value_t = 32)]
    max_sandboxes: usize,

    /// This server's name in a cluster (1 to 16 lowercase letters and
    /// digits). Sandbox ids carry it, so `ekant coordinator` can route calls.
    #[arg(long, env = "EKANT_NODE_NAME")]
    node_name: Option<String>,

    /// Images a request may ask for (Docker backend): an exact name, or a
    /// prefix ending in `*`, such as `registry.internal/agents/*`. Repeat
    /// for more. Without it, any image may be pulled.
    #[arg(long = "allow-image")]
    allowed_images: Vec<String>,

    /// Sandboxes of the default size kept started, so a request gets one at once.
    #[arg(long, env = "EKANT_WARM_POOL", default_value_t = 0)]
    warm_pool: usize,

    /// Extra certificate authorities (PEM) to trust for servers that
    /// sandboxes call, on top of the public web roots. For internal
    /// services.
    #[arg(long, env = "EKANT_EGRESS_CA_FILE")]
    egress_ca_file: Option<PathBuf>,

    /// Let network rules reach private, loopback and link-local addresses.
    /// Off by default, so no rule can reach this host's own network or a
    /// cloud metadata service.
    #[arg(long, env = "EKANT_EGRESS_ALLOW_PRIVATE")]
    egress_allow_private: bool,

    /// Lifetime of a sandbox when the request does not give one.
    #[arg(long, default_value_t = 600)]
    default_ttl_secs: u64,

    #[arg(long, default_value_t = 86_400)]
    max_ttl_secs: u64,

    #[arg(long, default_value_t = 4)]
    max_cpus: u32,

    #[arg(long, default_value_t = 4096)]
    max_memory_mb: u32,
}

#[derive(clap::Args)]
struct BenchArgs {
    #[command(flatten)]
    backend: BackendArgs,

    /// Sandboxes started one after another.
    #[arg(long, default_value_t = 20)]
    runs: usize,

    /// Commands run in one sandbox.
    #[arg(long, default_value_t = 200)]
    execs: usize,

    /// Sandboxes started at the same time.
    #[arg(long, default_value_t = 10)]
    parallel: usize,
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Serve(args) => serve(*args).await,
        Commands::Bench(args) => run_bench(*args).await,
        Commands::Coordinator(args) => coordinator(*args).await,
        Commands::Mcp(args) => mcp(*args).await,
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn default_agent_path() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("ekant-agent")))
        .unwrap_or_else(|| PathBuf::from("ekant-agent"))
}

fn absolute(path: PathBuf) -> Result<PathBuf, String> {
    std::path::absolute(&path).map_err(|e| format!("{}: {e}", path.display()))
}

fn build_backend(args: BackendArgs) -> Result<Arc<dyn Backend>, String> {
    Ok(match args.backend {
        BackendKind::Docker => {
            let agent_path = args.agent_path.unwrap_or_else(default_agent_path);
            if !agent_path.is_file() {
                return Err(format!(
                    "agent binary not found at {}; build it with `cargo build --release -p ekant-agent --target x86_64-unknown-linux-musl` and pass --agent-path",
                    agent_path.display()
                ));
            }
            let socket_dir = if args.docker_exec_only {
                None
            } else {
                match std::fs::create_dir_all(&args.work_dir).and_then(|_| std::path::absolute(&args.work_dir)) {
                    Ok(dir) => Some(dir),
                    Err(e) => {
                        tracing::warn!(
                            "could not use {}: {e}; calls will go through docker exec, which is slower",
                            args.work_dir.display()
                        );
                        None
                    }
                }
            };
            Arc::new(DockerBackend::new(DockerConfig {
                docker_bin: args.docker_bin,
                agent_path,
                default_image: args.default_image,
                pids_limit: 512,
                socket_dir,
            }))
        }
        BackendKind::Firecracker => {
            let kernel = args.kernel.ok_or("--kernel is required for the firecracker backend")?;
            let rootfs = args.rootfs.ok_or("--rootfs is required for the firecracker backend")?;
            for (what, path) in [("kernel", &kernel), ("rootfs", &rootfs)] {
                if !path.is_file() {
                    return Err(format!("{what} not found at {}", path.display()));
                }
            }
            if !std::path::Path::new("/dev/kvm").exists() {
                return Err("/dev/kvm is missing; the firecracker backend needs Linux with KVM".into());
            }
            std::fs::create_dir_all(&args.work_dir)
                .map_err(|e| format!("could not create {}: {e}", args.work_dir.display()))?;
            let work_dir = absolute(args.work_dir)?;
            // A bare name is looked up on PATH; anything with a slash is
            // made absolute, because Firecracker runs in each sandbox's folder.
            // The jailer needs a full path either way.
            let firecracker_bin = if args.firecracker_bin.components().count() > 1 {
                absolute(args.firecracker_bin)?
            } else if args.jailer.is_some() {
                find_on_path(&args.firecracker_bin)
                    .ok_or_else(|| format!("{} not found on PATH", args.firecracker_bin.display()))?
            } else {
                args.firecracker_bin
            };
            let jailer = match args.jailer {
                Some(bin) => {
                    let jailer_bin = if bin.components().count() > 1 {
                        absolute(bin)?
                    } else {
                        find_on_path(&bin).ok_or_else(|| format!("{} not found on PATH", bin.display()))?
                    };
                    Some(JailerConfig {
                        jailer_bin,
                        uid_start: args.jailer_uid,
                        uid_count: args.jailer_uid_count,
                        gid: args.jailer_gid,
                        chroot_base: match args.jailer_chroot_base {
                            Some(p) => absolute(p)?,
                            None => work_dir.join("jail"),
                        },
                        cgroups: !args.jailer_no_cgroups,
                    })
                }
                None => None,
            };
            let backend = FirecrackerBackend::new(FirecrackerConfig {
                firecracker_bin,
                kernel: absolute(kernel)?,
                rootfs: absolute(rootfs)?,
                work_dir,
                boot_timeout: Duration::from_secs(args.boot_timeout_secs),
                snapshots: !args.no_snapshots,
                jailer,
            });
            backend.check_jail()?;
            Arc::new(backend)
        }
    })
}

/// Finds a bare program name on PATH.
fn find_on_path(name: &std::path::Path) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|dir| dir.join(name))
            .find(|p| p.is_file())
    })
}

fn api_key(key: Option<String>, no_auth: bool, listen: SocketAddr) -> Result<Option<Arc<String>>, String> {
    Ok(match (key, no_auth) {
        (Some(_), true) => return Err("use either --api-key or --no-auth, not both".into()),
        (Some(k), false) if k.len() < 16 => return Err("the API key must be at least 16 characters".into()),
        (Some(k), false) => Some(Arc::new(k)),
        (None, true) if listen.ip().is_loopback() => {
            tracing::warn!("authentication is off; anyone on this machine can run code through Ekant");
            None
        }
        (None, true) => return Err("--no-auth is only allowed on a loopback address".into()),
        (None, false) => return Err("set an API key with --api-key or EKANT_API_KEY".into()),
    })
}

async fn mcp(args: McpArgs) -> Result<(), String> {
    let network = match &args.network_file {
        Some(p) => {
            let text = std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?;
            Some(serde_json::from_slice(&text).map_err(|e| format!("{}: {e}", p.display()))?)
        }
        None => None,
    };
    let server = ekant::mcp::Mcp::new(ekant::mcp::Options {
        url: args.url,
        api_key: args.api_key,
        network,
        allow_network_changes: args.allow_network_changes,
        default_ttl_secs: args.ttl_secs,
    })?;
    ekant::mcp::serve_stdio(server).await
}

async fn coordinator(args: CoordinatorArgs) -> Result<(), String> {
    let api_key = api_key(args.api_key, args.no_auth, args.listen)?;
    let node_key = args.node_api_key.or_else(|| api_key.as_deref().cloned());
    let ca = match &args.node_ca_file {
        Some(p) => Some(std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?),
        None => None,
    };
    let cluster = Cluster::new(args.nodes, node_key, ca.as_deref())?;
    cluster.refresh().await;
    for node in cluster.nodes() {
        let st = node.state();
        if st.healthy {
            tracing::info!(node = st.name, url = st.url, backend = ?st.backend, "node ready");
        } else {
            tracing::warn!(node = st.name, url = st.url, error = ?st.error, "node not reachable yet");
        }
    }
    let health = cluster.spawn_health(Duration::from_secs(args.health_secs.max(1)));
    let listener = tokio::net::TcpListener::bind(args.listen)
        .await
        .map_err(|e| format!("could not listen on {}: {e}", args.listen))?;
    tracing::info!(listen = %args.listen, nodes = cluster.nodes().len(), "ekant coordinator is ready");
    let app = cluster::router(cluster, api_key);
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .map_err(|e| e.to_string())?;
    health.abort();
    Ok(())
}

async fn serve(args: ServeArgs) -> Result<(), String> {
    let api_key = api_key(args.api_key, args.no_auth, args.listen)?;
    if let Some(name) = &args.node_name {
        ekant::manager::check_node_name(name)?;
    }

    let limits = Limits {
        max_sandboxes: args.max_sandboxes,
        max_cpus: args.max_cpus,
        max_memory_mb: args.max_memory_mb,
        default_cpus: args.backend.default_cpus,
        default_memory_mb: args.backend.default_memory_mb,
        default_ttl: Duration::from_secs(args.default_ttl_secs),
        max_ttl: Duration::from_secs(args.max_ttl_secs),
        warm_pool: args.warm_pool,
        node_name: args.node_name.clone(),
        allowed_images: args.allowed_images.clone(),
        ..Limits::default()
    };
    let backend = build_backend(args.backend)?;
    backend.cleanup_stale().await;
    let egress = EgressConfig::from_file(args.egress_ca_file.as_deref(), args.egress_allow_private)?;
    let manager = Manager::with_egress(backend.clone(), limits, Arc::new(egress));
    backend.warm_up(&manager.default_spec()).await;
    let reaper = manager.spawn_reaper(Duration::from_secs(5));
    let filler = manager.spawn_pool_filler();
    let app = router(AppState {
        manager: Arc::clone(&manager),
        api_key,
    });

    let listener = tokio::net::TcpListener::bind(args.listen)
        .await
        .map_err(|e| format!("could not listen on {}: {e}", args.listen))?;
    tracing::info!(listen = %args.listen, backend = manager.backend_kind(), "ekant is ready");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .map_err(|e| e.to_string())?;

    tracing::info!("shutting down, removing sandboxes");
    reaper.abort();
    filler.abort();
    manager.destroy_all().await;
    Ok(())
}

async fn run_bench(args: BenchArgs) -> Result<(), String> {
    let limits = Limits {
        default_cpus: args.backend.default_cpus,
        default_memory_mb: args.backend.default_memory_mb,
        ..Limits::default()
    };
    let backend = build_backend(args.backend)?;
    let report = bench::run(
        backend,
        limits,
        BenchOptions {
            runs: args.runs,
            execs: args.execs,
            parallel: args.parallel,
        },
    )
    .await?;
    println!("{}", report.markdown());
    Ok(())
}
