//! Request handling for `ekant-agent`. The binary wraps this with a
//! transport: stdin/stdout for the Docker backend, vsock inside a microVM.

use std::fs;
use std::io::{self, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use ekant_proto::{
    ExecRequest, ExecResult, MAX_FILE_BYTES, MAX_FRAME_BYTES, MAX_OUTPUT_BYTES, PROTOCOL_VERSION, Request, Response,
};

/// How long to wait for output pipes to close after the command has exited.
/// A background process that kept the pipes open would otherwise hold the
/// request forever.
const DRAIN_GRACE: Duration = Duration::from_millis(500);

/// Serves one request on a connection and writes one response.
pub fn serve_one<R: Read, W: Write>(reader: R, mut writer: W) -> io::Result<()> {
    let mut reader = BufReader::new(reader);
    let response = match ekant_proto::read_frame::<_, Request>(&mut reader, MAX_FRAME_BYTES) {
        Ok(req) => handle(req),
        Err(e) => Response::Error {
            message: format!("bad request: {e}"),
        },
    };
    ekant_proto::write_frame(&mut writer, &response)
}

pub fn handle(req: Request) -> Response {
    match req {
        Request::Ping => Response::Pong {
            version: PROTOCOL_VERSION,
        },
        Request::Exec(r) => match exec(r) {
            Ok(res) => Response::Exec(res),
            Err(message) => Response::Error { message },
        },
        Request::WriteFile { path, data, mode } => match write_file(&path, &data, mode) {
            Ok(bytes) => Response::Written { bytes },
            Err(message) => Response::Error { message },
        },
        Request::ReadFile { path } => match read_file(&path) {
            Ok(data) => Response::File { data },
            Err(message) => Response::Error { message },
        },
        Request::KillAll => Response::Killed { processes: kill_all() },
        Request::Reseed { seed } => match reseed(&seed) {
            Ok(forced) => Response::Reseeded { forced },
            Err(message) => Response::Error { message },
        },
    }
}

/// Writes `seed` into the kernel's entropy pool and, where allowed, makes
/// the kernel reseed its generator from the pool at once.
pub fn reseed(seed: &[u8]) -> Result<bool, String> {
    use std::os::fd::AsRawFd;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/urandom")
        .map_err(|e| format!("/dev/urandom: {e}"))?;
    f.write_all(seed).map_err(|e| format!("/dev/urandom: {e}"))?;
    // RNDRESEEDCRNG, _IO('R', 0x07): needs CAP_SYS_ADMIN.
    const RNDRESEEDCRNG: libc::c_ulong = 0x5207;
    // SAFETY: an argument-less ioctl(2) on an open descriptor.
    let forced = unsafe { libc::ioctl(f.as_raw_fd(), RNDRESEEDCRNG as _) } == 0;
    Ok(forced)
}

/// Sends SIGKILL to every process except PID 1 and this one. Needs no new
/// process or thread, so it works even when the sandbox is out of them.
pub fn kill_all() -> u32 {
    let me = std::process::id();
    let mut killed = 0;
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return 0;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        if pid <= 1 || pid == me {
            continue;
        }
        // SAFETY: kill(2) with a plain pid and signal.
        if unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) } == 0 {
            killed += 1;
        }
    }
    killed
}

#[derive(Default)]
struct Captured {
    data: Vec<u8>,
    truncated: bool,
}

const OUT_OF_PROCESSES: &str = "the sandbox is out of processes; stop some or kill them all";

/// Starts a helper thread, or reports that the sandbox has no room for one.
fn helper<F: FnOnce() + Send + 'static>(f: F) -> Result<(), String> {
    thread::Builder::new()
        .spawn(f)
        .map(|_| ())
        .map_err(|_| OUT_OF_PROCESSES.to_string())
}

fn spawn_reader<R: Read + Send + 'static>(mut pipe: R, done: mpsc::Sender<()>) -> Result<Arc<Mutex<Captured>>, String> {
    let out = Arc::new(Mutex::new(Captured::default()));
    let sink = Arc::clone(&out);
    helper(move || {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match pipe.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut c = sink.lock().unwrap();
                    let room = MAX_OUTPUT_BYTES.saturating_sub(c.data.len());
                    if n > room {
                        c.data.extend_from_slice(&buf[..room]);
                        c.truncated = true;
                    } else {
                        c.data.extend_from_slice(&buf[..n]);
                    }
                }
            }
        }
        let _ = done.send(());
    })?;
    Ok(out)
}

pub fn exec(r: ExecRequest) -> Result<ExecResult, String> {
    let Some((program, args)) = r.cmd.split_first() else {
        return Err("cmd is empty".into());
    };
    let started = Instant::now();
    let mut cmd = Command::new(program);
    cmd.args(args)
        .envs(&r.env)
        .stdin(if r.stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Own process group, so a timeout can kill everything it started.
        .process_group(0);
    if let Some(cwd) = &r.cwd {
        cmd.current_dir(cwd);
    }
    let mut child = cmd.spawn().map_err(|e| {
        if e.raw_os_error() == Some(libc::EAGAIN) {
            format!("could not start {program}: {OUT_OF_PROCESSES}")
        } else {
            format!("could not start {program}: {e}")
        }
    })?;
    let pgid = child.id() as libc::pid_t;
    // If a helper thread cannot start, stop the command rather than leave it
    // running unwatched.
    let kill_group = |e: String| {
        // SAFETY: kill(2) with a negative pid signals the process group.
        unsafe { libc::kill(-pgid, libc::SIGKILL) };
        e
    };

    if let (Some(input), Some(mut stdin)) = (r.stdin, child.stdin.take()) {
        helper(move || {
            let _ = stdin.write_all(&input);
        })
        .map_err(kill_group)?;
    }
    let (done_tx, done_rx) = mpsc::channel();
    let stdout = spawn_reader(child.stdout.take().expect("piped"), done_tx.clone()).map_err(kill_group)?;
    let stderr = spawn_reader(child.stderr.take().expect("piped"), done_tx).map_err(kill_group)?;

    let deadline = started + Duration::from_millis(r.timeout_ms.max(1));
    // Wait on a helper thread so the result comes back the moment the
    // command exits, with no polling delay.
    let (status_tx, status_rx) = mpsc::channel();
    helper(move || {
        let _ = status_tx.send(child.wait());
    })
    .map_err(kill_group)?;
    let left = deadline.saturating_duration_since(Instant::now());
    let (status, timed_out) = match status_rx.recv_timeout(left) {
        Ok(status) => (status, false),
        Err(_) => {
            // SAFETY: kill(2) with a negative pid signals the process group.
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
            (
                status_rx
                    .recv()
                    .map_err(|e| format!("waiting for command failed: {e}"))?,
                true,
            )
        }
    };
    let status = status.map_err(|e| format!("waiting for command failed: {e}"))?;
    if timed_out {
        // Anything left in the group is still holding the pipes.
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    }

    let grace_end = Instant::now() + DRAIN_GRACE;
    for _ in 0..2 {
        let left = grace_end.saturating_duration_since(Instant::now());
        if done_rx.recv_timeout(left).is_err() {
            break;
        }
    }

    let take = |c: &Arc<Mutex<Captured>>| {
        let mut c = c.lock().unwrap();
        (std::mem::take(&mut c.data), c.truncated)
    };
    let (stdout, stdout_truncated) = take(&stdout);
    let (stderr, stderr_truncated) = take(&stderr);
    Ok(ExecResult {
        exit_code: status.code(),
        signal: status.signal(),
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
        timed_out,
        duration_ms: started.elapsed().as_millis() as u64,
    })
}

fn write_file(path: &str, data: &[u8], mode: Option<u32>) -> Result<u64, String> {
    if data.len() > MAX_FILE_BYTES {
        return Err(format!("file is larger than {MAX_FILE_BYTES} bytes"));
    }
    let path = Path::new(path);
    if !path.is_absolute() {
        return Err("path must be absolute".into());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("could not create {}: {e}", parent.display()))?;
    }
    fs::write(path, data).map_err(|e| format!("could not write {}: {e}", path.display()))?;
    if let Some(mode) = mode {
        fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o7777))
            .map_err(|e| format!("could not set mode on {}: {e}", path.display()))?;
    }
    Ok(data.len() as u64)
}

fn read_file(path: &str) -> Result<Vec<u8>, String> {
    let path = Path::new(path);
    if !path.is_absolute() {
        return Err("path must be absolute".into());
    }
    let file = fs::File::open(path).map_err(|e| format!("could not open {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("could not stat {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    let mut data = Vec::new();
    file.take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|e| format!("could not read {}: {e}", path.display()))?;
    if data.len() > MAX_FILE_BYTES {
        return Err(format!("file is larger than {MAX_FILE_BYTES} bytes"));
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(cmd: &[&str], timeout_ms: u64) -> ExecResult {
        exec(ExecRequest {
            cmd: cmd.iter().map(|s| s.to_string()).collect(),
            timeout_ms,
            ..Default::default()
        })
        .unwrap()
    }

    #[test]
    fn runs_a_command() {
        let r = run(&["sh", "-c", "echo out; echo err >&2; exit 3"], 5000);
        assert_eq!(r.exit_code, Some(3));
        assert_eq!(r.stdout, b"out\n");
        assert_eq!(r.stderr, b"err\n");
        assert!(!r.timed_out);
    }

    #[test]
    fn passes_env_cwd_and_stdin() {
        let dir = tempfile::tempdir().unwrap();
        let r = exec(ExecRequest {
            cmd: vec!["sh".into(), "-c".into(), "echo $GREETING; pwd; cat".into()],
            env: [("GREETING".to_string(), "namaste".to_string())].into(),
            cwd: Some(dir.path().to_string_lossy().into()),
            stdin: Some(b"from stdin".to_vec()),
            timeout_ms: 5000,
        })
        .unwrap();
        let out = String::from_utf8(r.stdout).unwrap();
        assert!(out.starts_with("namaste\n"));
        assert!(out.contains(&*dir.path().to_string_lossy()));
        assert!(out.ends_with("from stdin"));
    }

    #[test]
    fn kills_the_whole_group_on_timeout() {
        let started = Instant::now();
        let r = run(&["sh", "-c", "sleep 30 & sleep 30"], 300);
        assert!(r.timed_out);
        assert_eq!(r.signal, Some(libc::SIGKILL));
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn background_process_does_not_hold_the_request() {
        let started = Instant::now();
        // The shell exits at once but leaves a child holding stdout open.
        let r = run(&["sh", "-c", "echo hi; sleep 30 &"], 10_000);
        assert_eq!(r.exit_code, Some(0));
        assert_eq!(r.stdout, b"hi\n");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn output_is_capped() {
        let r = run(&["sh", "-c", "head -c 3000000 /dev/zero"], 10_000);
        assert_eq!(r.stdout.len(), MAX_OUTPUT_BYTES);
        assert!(r.stdout_truncated);
        assert_eq!(r.exit_code, Some(0));
    }

    #[test]
    fn missing_program_is_an_error() {
        let err = exec(ExecRequest {
            cmd: vec!["/no/such/program".into()],
            timeout_ms: 1000,
            ..Default::default()
        })
        .unwrap_err();
        assert!(err.contains("could not start"), "{err}");
        assert!(
            exec(ExecRequest {
                timeout_ms: 1000,
                ..Default::default()
            })
            .is_err()
        );
    }

    #[test]
    fn files_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a/b/c.sh");
        let path = path.to_str().unwrap();
        assert_eq!(write_file(path, b"#!/bin/sh\necho ok\n", Some(0o755)), Ok(18));
        assert_eq!(read_file(path).unwrap(), b"#!/bin/sh\necho ok\n");
        // Run through sh: executing a file just written can race with other
        // test threads forking (ETXTBSY), which is a test-only artifact.
        let r = run(&["sh", path], 5000);
        assert_eq!(r.stdout, b"ok\n");
        let mode = fs::metadata(path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o755);
        assert!(read_file("relative/path").is_err());
        assert!(
            read_file(dir.path().to_str().unwrap())
                .unwrap_err()
                .contains("not a regular file")
        );
    }

    #[test]
    fn serves_one_frame() {
        let mut input = Vec::new();
        ekant_proto::write_frame(&mut input, &Request::Ping).unwrap();
        let mut output = Vec::new();
        serve_one(&input[..], &mut output).unwrap();
        let resp: Response = ekant_proto::read_frame(&mut &output[..], MAX_FRAME_BYTES).unwrap();
        assert_eq!(
            resp,
            Response::Pong {
                version: PROTOCOL_VERSION
            }
        );

        let mut output = Vec::new();
        serve_one(&b"not json\n"[..], &mut output).unwrap();
        let resp: Response = ekant_proto::read_frame(&mut &output[..], MAX_FRAME_BYTES).unwrap();
        assert!(matches!(resp, Response::Error { .. }));
    }
}
