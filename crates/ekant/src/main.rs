use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use ekant::api::{AppState, router};
use ekant::backend::{Backend, DockerBackend, DockerConfig, FirecrackerBackend, FirecrackerConfig};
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
}

#[derive(Clone, Copy, ValueEnum)]
enum BackendKind {
    Docker,
    Firecracker,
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

    #[arg(long, env = "EKANT_BACKEND", value_enum, default_value = "docker")]
    backend: BackendKind,

    /// Statically linked ekant-agent binary. Defaults to `ekant-agent` next to this binary.
    #[arg(long, env = "EKANT_AGENT_PATH")]
    agent_path: Option<PathBuf>,

    #[arg(long, default_value_t = 32)]
    max_sandboxes: usize,

    /// Lifetime of a sandbox when the request does not give one.
    #[arg(long, default_value_t = 600)]
    default_ttl_secs: u64,

    #[arg(long, default_value_t = 86_400)]
    max_ttl_secs: u64,

    #[arg(long, default_value_t = 4)]
    max_cpus: u32,

    #[arg(long, default_value_t = 4096)]
    max_memory_mb: u32,

    /// Docker: image used when the request does not name one.
    #[arg(long, env = "EKANT_DEFAULT_IMAGE", default_value = "alpine:3.20")]
    default_image: String,

    /// Docker: the docker command.
    #[arg(long, default_value = "docker")]
    docker_bin: String,

    /// Firecracker: the firecracker binary.
    #[arg(long, env = "EKANT_FIRECRACKER_BIN", default_value = "firecracker")]
    firecracker_bin: PathBuf,

    /// Firecracker: guest kernel (vmlinux).
    #[arg(long, env = "EKANT_KERNEL")]
    kernel: Option<PathBuf>,

    /// Firecracker: root filesystem image built with images/build-rootfs.sh.
    #[arg(long, env = "EKANT_ROOTFS")]
    rootfs: Option<PathBuf>,

    /// Firecracker: directory for per-sandbox files.
    #[arg(long, env = "EKANT_WORK_DIR", default_value = "/var/lib/ekant")]
    work_dir: PathBuf,

    /// Firecracker: how long to wait for a new VM's agent to answer.
    #[arg(long, default_value_t = 20)]
    boot_timeout_secs: u64,
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();
    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Serve(args) => serve(*args).await,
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

async fn serve(args: ServeArgs) -> Result<(), String> {
    let api_key = match (args.api_key, args.no_auth) {
        (Some(_), true) => return Err("use either --api-key or --no-auth, not both".into()),
        (Some(k), false) if k.len() < 16 => return Err("the API key must be at least 16 characters".into()),
        (Some(k), false) => Some(Arc::new(k)),
        (None, true) if args.listen.ip().is_loopback() => {
            tracing::warn!("authentication is off; anyone on this machine can run code through Ekant");
            None
        }
        (None, true) => return Err("--no-auth is only allowed on a loopback address".into()),
        (None, false) => return Err("set an API key with --api-key or EKANT_API_KEY".into()),
    };

    let backend: Arc<dyn Backend> = match args.backend {
        BackendKind::Docker => {
            let agent_path = args.agent_path.unwrap_or_else(default_agent_path);
            if !agent_path.is_file() {
                return Err(format!(
                    "agent binary not found at {}; build it with `cargo build --release -p ekant-agent --target x86_64-unknown-linux-musl` and pass --agent-path",
                    agent_path.display()
                ));
            }
            Arc::new(DockerBackend::new(DockerConfig {
                docker_bin: args.docker_bin,
                agent_path,
                default_image: args.default_image,
                pids_limit: 512,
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
            Arc::new(FirecrackerBackend::new(FirecrackerConfig {
                firecracker_bin: args.firecracker_bin,
                kernel,
                rootfs,
                work_dir: args.work_dir,
                boot_timeout: Duration::from_secs(args.boot_timeout_secs),
            }))
        }
    };
    backend.cleanup_stale().await;

    let limits = Limits {
        max_sandboxes: args.max_sandboxes,
        max_cpus: args.max_cpus,
        max_memory_mb: args.max_memory_mb,
        default_ttl: Duration::from_secs(args.default_ttl_secs),
        max_ttl: Duration::from_secs(args.max_ttl_secs),
        ..Limits::default()
    };
    let manager = Manager::new(backend, limits);
    let reaper = manager.spawn_reaper(Duration::from_secs(5));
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
    manager.destroy_all().await;
    Ok(())
}
