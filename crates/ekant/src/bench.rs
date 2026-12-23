//! `ekant bench`: measures how fast a backend starts sandboxes and runs
//! commands, and prints a Markdown table.

use std::sync::Arc;
use std::time::{Duration, Instant};

use ekant_proto::ExecRequest;

use crate::backend::Backend;
use crate::manager::{CreateOptions, Limits, Manager};

pub struct BenchOptions {
    /// Sandboxes created one after another for the start-time numbers.
    pub runs: usize,
    /// Commands run in one sandbox for the round-trip numbers.
    pub execs: usize,
    /// Sandboxes started at the same time for the throughput number.
    pub parallel: usize,
}

#[derive(Debug, Default)]
pub struct Stats {
    pub samples: Vec<Duration>,
}

impl Stats {
    fn push(&mut self, d: Duration) {
        self.samples.push(d);
    }

    fn sorted(&self) -> Vec<Duration> {
        let mut s = self.samples.clone();
        s.sort();
        s
    }

    pub fn percentile(&self, p: f64) -> Duration {
        let s = self.sorted();
        if s.is_empty() {
            return Duration::ZERO;
        }
        let rank = ((p / 100.0) * (s.len() as f64 - 1.0)).round() as usize;
        s[rank.min(s.len() - 1)]
    }
}

#[derive(Debug, Default)]
pub struct Report {
    pub backend: String,
    pub warm_up: Duration,
    pub create: Stats,
    pub first_exec: Stats,
    /// Start, first command and removal, end to end.
    pub lifecycle: Stats,
    pub exec: Stats,
    pub pool_take: Stats,
    /// Time to fork one running sandbox into `forks` copies.
    pub fork: Stats,
    pub forks: usize,
    pub parallel: usize,
    pub parallel_total: Duration,
    pub memory_per_sandbox_mb: Option<f64>,
}

fn ms(d: Duration) -> String {
    let ms = d.as_secs_f64() * 1000.0;
    if ms < 10.0 {
        format!("{ms:.2} ms")
    } else {
        format!("{ms:.1} ms")
    }
}

impl Report {
    pub fn markdown(&self) -> String {
        let mut out = format!("### Ekant benchmark: {} backend\n\n", self.backend);
        out.push_str("| Measure | p50 | p95 | Runs |\n|---|---|---|---|\n");
        let row = |name: &str, s: &Stats| {
            format!(
                "| {name} | {} | {} | {} |\n",
                ms(s.percentile(50.0)),
                ms(s.percentile(95.0)),
                s.samples.len()
            )
        };
        out.push_str(&row("Start a sandbox (until its agent answers)", &self.create));
        out.push_str(&row("First command in a new sandbox", &self.first_exec));
        out.push_str(&row("Start, run `true`, remove (end to end)", &self.lifecycle));
        out.push_str(&row("Command round trip (`true`)", &self.exec));
        if !self.fork.samples.is_empty() {
            out.push_str(&row(
                &format!("Fork a running sandbox into {} (all answering)", self.forks),
                &self.fork,
            ));
        }
        if !self.pool_take.samples.is_empty() {
            out.push_str(&row("Hand out a sandbox from the warm pool", &self.pool_take));
        }
        out.push('\n');
        out.push_str(&format!("- One-time warm-up: {}\n", ms(self.warm_up)));
        if self.parallel > 0 {
            let rate = self.parallel as f64 / self.parallel_total.as_secs_f64().max(1e-9);
            out.push_str(&format!(
                "- {} sandboxes started at once in {} ({rate:.1} per second)\n",
                self.parallel,
                ms(self.parallel_total)
            ));
        }
        // Snapshot restores share memory pages with the page cache, which this
        // simple measure cannot see, so very small results are left out.
        if let Some(mb) = self.memory_per_sandbox_mb.filter(|mb| *mb >= 1.0) {
            out.push_str(&format!("- Host memory per idle sandbox: about {mb:.0} MiB\n"));
        }
        out
    }
}

/// `MemAvailable` from /proc/meminfo, in MiB.
fn mem_available_mb() -> Option<f64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    let line = text.lines().find(|l| l.starts_with("MemAvailable:"))?;
    let kb: f64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb / 1024.0)
}

fn true_cmd() -> ExecRequest {
    ExecRequest {
        cmd: vec!["true".into()],
        ..Default::default()
    }
}

pub async fn run(backend: Arc<dyn Backend>, limits: Limits, opts: BenchOptions) -> Result<Report, String> {
    let mut report = Report {
        backend: backend.kind().to_string(),
        ..Default::default()
    };
    let limits = Limits {
        max_sandboxes: opts.parallel.max(4) + 4,
        warm_pool: 0,
        ..limits
    };
    let manager = Manager::new(Arc::clone(&backend), limits.clone());

    backend.cleanup_stale().await;
    let started = Instant::now();
    backend.warm_up(&manager.default_spec()).await;
    report.warm_up = started.elapsed();

    for _ in 0..opts.runs {
        let cycle = Instant::now();
        let t = Instant::now();
        let info = manager
            .create(CreateOptions::default())
            .await
            .map_err(|e| e.to_string())?;
        report.create.push(t.elapsed());
        let t = Instant::now();
        manager
            .exec(&info.id, true_cmd(), None)
            .await
            .map_err(|e| e.to_string())?;
        report.first_exec.push(t.elapsed());
        manager.destroy(&info.id).await.map_err(|e| e.to_string())?;
        report.lifecycle.push(cycle.elapsed());
    }

    let info = manager
        .create(CreateOptions::default())
        .await
        .map_err(|e| e.to_string())?;
    for _ in 0..opts.execs {
        let t = Instant::now();
        manager
            .exec(&info.id, true_cmd(), None)
            .await
            .map_err(|e| e.to_string())?;
        report.exec.push(t.elapsed());
    }
    manager.destroy(&info.id).await.map_err(|e| e.to_string())?;

    if opts.parallel > 0 {
        let before = mem_available_mb();
        let t = Instant::now();
        let mut tasks = Vec::new();
        for _ in 0..opts.parallel {
            let m = Arc::clone(&manager);
            tasks.push(tokio::spawn(async move { m.create(CreateOptions::default()).await }));
        }
        let mut ids = Vec::new();
        for task in tasks {
            ids.push(task.await.map_err(|e| e.to_string())?.map_err(|e| e.to_string())?.id);
        }
        report.parallel = opts.parallel;
        report.parallel_total = t.elapsed();
        tokio::time::sleep(Duration::from_secs(1)).await;
        if let (Some(before), Some(after)) = (before, mem_available_mb()) {
            report.memory_per_sandbox_mb = Some(((before - after) / opts.parallel as f64).max(0.0));
        }
        for id in ids {
            let _ = manager.destroy(&id).await;
        }
    }

    // Forks of a running sandbox, where the backend can fork.
    let forks = opts.parallel.clamp(1, crate::manager::MAX_FORKS);
    let info = manager
        .create(CreateOptions::default())
        .await
        .map_err(|e| e.to_string())?;
    for _ in 0..opts.runs.min(3) {
        let t = Instant::now();
        match manager.fork(&info.id, forks, None).await {
            Ok(result) => {
                report.fork.push(t.elapsed());
                report.forks = forks;
                for f in result.sandboxes {
                    let _ = manager.destroy(&f.id).await;
                }
            }
            Err(e) => {
                tracing::info!("skipping the fork measure: {e}");
                break;
            }
        }
    }
    manager.destroy(&info.id).await.map_err(|e| e.to_string())?;

    // Warm pool: hand-out time once a started sandbox is waiting.
    let pooled = Manager::new(Arc::clone(&backend), Limits { warm_pool: 1, ..limits });
    let filler = pooled.spawn_pool_filler();
    for _ in 0..opts.runs.min(5) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while pooled.pool_len().await == 0 {
            if Instant::now() > deadline {
                filler.abort();
                return Err("the warm pool did not fill within 60 s".into());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let t = Instant::now();
        let info = pooled
            .create(CreateOptions::default())
            .await
            .map_err(|e| e.to_string())?;
        report.pool_take.push(t.elapsed());
        pooled.destroy(&info.id).await.map_err(|e| e.to_string())?;
    }
    filler.abort();
    pooled.destroy_all().await;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentiles() {
        let mut s = Stats::default();
        for ms in [5, 1, 4, 2, 3] {
            s.push(Duration::from_millis(ms));
        }
        assert_eq!(s.percentile(50.0), Duration::from_millis(3));
        assert_eq!(s.percentile(95.0), Duration::from_millis(5));
        assert_eq!(Stats::default().percentile(50.0), Duration::ZERO);
    }

    #[test]
    fn markdown_has_a_row_per_measure() {
        let mut r = Report {
            backend: "test".into(),
            parallel: 4,
            parallel_total: Duration::from_secs(2),
            ..Default::default()
        };
        r.create.push(Duration::from_millis(100));
        let md = r.markdown();
        assert!(md.contains("| Start a sandbox (until its agent answers) | 100.0 ms |"));
        assert!(md.contains("2.0 per second"));
        assert!(!md.contains("warm pool"));
    }
}
