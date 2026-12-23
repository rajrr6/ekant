//! `ekant-agent` runs inside every sandbox.
//!
//! Modes:
//! - `ekant-agent init [--listen PATH] [--egress PATH]`: PID 1 in a Docker
//!   sandbox. Reaps orphaned processes; with `--listen`, also serves
//!   requests on a Unix socket from a child process; with `--egress`, passes
//!   outbound proxy connections on 127.0.0.1:3128 to that Unix socket.
//! - `ekant-agent unix PATH`: serves requests on a Unix socket.
//! - `ekant-agent stdio`: serves one request on stdin and stdout. The Docker
//!   backend runs it with `docker exec` for each call.
//! - `ekant-agent vsock [port]`: serves requests on a vsock port.
//! - no arguments as PID 1: boots a microVM. Mounts the basic filesystems,
//!   brings up loopback, passes outbound proxy connections to the host over
//!   vsock, starts the vsock server as a child and reaps everything else.

use std::env;
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::FromRawFd;
use std::process::{Command, ExitCode};
use std::thread;
use std::time::Duration;

use ekant_proto::{AGENT_VSOCK_PORT, EGRESS_VSOCK_PORT};

mod egress;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let mode = args.get(1).map(String::as_str);
    let result = match mode {
        Some("init") => init(&args[2..]),
        Some("unix") => match args.get(2) {
            Some(path) => serve_unix(path),
            None => Err(io::Error::other("usage: ekant-agent unix PATH")),
        },
        Some("stdio") => ekant_agent::serve_one(io::stdin().lock(), io::stdout().lock()),
        Some("vsock") => {
            let port = args.get(2).and_then(|p| p.parse().ok()).unwrap_or(AGENT_VSOCK_PORT);
            serve_vsock(port)
        }
        Some("--version") | Some("version") => {
            println!("ekant-agent {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        // The kernel may pass leftover boot arguments, so any other argv as
        // PID 1 also means "boot a microVM".
        _ if std::process::id() == 1 => vm_init(),
        _ => {
            eprintln!(
                "usage: ekant-agent init [--listen PATH] [--egress PATH] | stdio | unix PATH | vsock [port] | version"
            );
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ekant-agent: {e}");
            ExitCode::FAILURE
        }
    }
}

fn init(args: &[String]) -> io::Result<()> {
    let mut listen = None;
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        match (flag.as_str(), it.next()) {
            ("--listen", Some(path)) => listen = Some(path.clone()),
            ("--egress", Some(path)) => egress::spawn(egress::Target::Unix(path.into())),
            _ => return Err(io::Error::other(format!("unknown init argument {flag:?}"))),
        }
    }
    match listen {
        // Serve on a Unix socket from a child process, and reap the rest.
        Some(path) => {
            let me = env::current_exe().unwrap_or_else(|_| "/.ekant-agent".into());
            let start = move || -> io::Result<u32> { Command::new(&me).arg("unix").arg(&path).spawn().map(|c| c.id()) };
            let first = start()?;
            reap_forever(Some((first, Box::new(start))));
        }
        None => reap_forever(None),
    }
    Ok(())
}

/// Starts a process and returns its pid.
type Starter = Box<dyn Fn() -> io::Result<u32>>;

/// Waits on any child forever. When `watch` names a process and it exits,
/// it is started again so the VM never loses its agent.
fn reap_forever(mut watch: Option<(u32, Starter)>) {
    loop {
        let mut status = 0;
        // SAFETY: plain waitpid(2) on any child.
        let pid = unsafe { libc::waitpid(-1, &mut status, 0) };
        if pid < 0 {
            // No children right now.
            thread::sleep(Duration::from_millis(200));
            continue;
        }
        if let Some((watched, start)) = &mut watch
            && pid as u32 == *watched
        {
            eprintln!("ekant-agent: vsock server exited, starting it again");
            thread::sleep(Duration::from_millis(100));
            match start() {
                Ok(new_pid) => *watched = new_pid,
                Err(e) => eprintln!("ekant-agent: could not restart vsock server: {e}"),
            }
        }
    }
}

fn vm_init() -> io::Result<()> {
    mount("proc", "/proc", "proc", 0, "");
    mount("sysfs", "/sys", "sysfs", 0, "");
    mount("devtmpfs", "/dev", "devtmpfs", 0, "mode=0755");
    let _ = std::fs::create_dir_all("/dev/pts");
    mount("devpts", "/dev/pts", "devpts", 0, "");
    let _ = std::fs::create_dir_all("/dev/shm");
    mount("tmpfs", "/dev/shm", "tmpfs", 0, "mode=1777");
    mount("tmpfs", "/tmp", "tmpfs", 0, "mode=1777");
    mount("tmpfs", "/run", "tmpfs", 0, "mode=0755");
    let hostname = b"ekant";
    // SAFETY: valid pointer and length.
    unsafe {
        libc::sethostname(hostname.as_ptr().cast(), hostname.len());
    }
    // SAFETY: single-threaded at this point.
    unsafe {
        env::set_var("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
        env::set_var("HOME", "/root");
    }
    let _ = std::fs::create_dir_all("/run/ekant");
    if let Err(e) = egress::loopback_up() {
        eprintln!("ekant-agent: could not bring up loopback: {e}");
    }
    egress::spawn(egress::Target::Vsock {
        cid: libc::VMADDR_CID_HOST,
        port: EGRESS_VSOCK_PORT,
    });
    let me = env::current_exe().unwrap_or_else(|_| "/sbin/ekant-agent".into());
    let start = move || -> io::Result<u32> { Command::new(&me).arg("vsock").spawn().map(|c| c.id()) };
    let first = start()?;
    eprintln!("ekant-agent: ready");
    reap_forever(Some((first, Box::new(start))));
    Ok(())
}

fn mount(source: &str, target: &str, fstype: &str, flags: libc::c_ulong, data: &str) {
    let _ = std::fs::create_dir_all(target);
    let c = |s: &str| CString::new(s).expect("no NUL");
    let (source, target_c, fstype, data) = (c(source), c(target), c(fstype), c(data));
    // SAFETY: all pointers are valid NUL-terminated strings.
    let rc = unsafe {
        libc::mount(
            source.as_ptr(),
            target_c.as_ptr(),
            fstype.as_ptr(),
            flags,
            data.as_ptr().cast(),
        )
    };
    if rc != 0 {
        eprintln!("ekant-agent: mount {target}: {}", io::Error::last_os_error());
    }
}

/// A connection stream that can be split into a reader and a writer.
trait Conn: io::Read + io::Write + Send + Sized + 'static {
    fn split(&self) -> io::Result<Self>;
}

impl Conn for std::os::unix::net::UnixStream {
    fn split(&self) -> io::Result<Self> {
        self.try_clone()
    }
}

impl Conn for File {
    fn split(&self) -> io::Result<Self> {
        self.try_clone()
    }
}

fn serve_conn<C: Conn>(stream: C) {
    let writer = match stream.split() {
        Ok(w) => w,
        Err(e) => {
            eprintln!("ekant-agent: {e}");
            return;
        }
    };
    if let Err(e) = ekant_agent::serve_one(stream, writer) {
        eprintln!("ekant-agent: connection: {e}");
    }
}

/// Serves a connection on its own thread. When the sandbox is out of
/// processes and no thread can start, serves it right here instead, so the
/// agent keeps answering (and can kill everything) under a fork bomb.
fn serve_in_thread<C: Conn>(stream: C) {
    let slot = std::sync::Arc::new(std::sync::Mutex::new(Some(stream)));
    let theirs = std::sync::Arc::clone(&slot);
    let spawned = thread::Builder::new().spawn(move || {
        if let Some(s) = theirs.lock().ok().and_then(|mut g| g.take()) {
            serve_conn(s);
        }
    });
    if spawned.is_err()
        && let Some(s) = slot.lock().ok().and_then(|mut g| g.take())
    {
        serve_conn(s);
    }
}

fn serve_unix(path: &str) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    // The host side may run as another user; the directory holding the
    // socket is what guards it.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    for conn in listener.incoming() {
        let stream = match conn {
            Ok(s) => s,
            Err(e) => {
                eprintln!("ekant-agent: accept: {e}");
                continue;
            }
        };
        serve_in_thread(stream);
    }
    Ok(())
}

fn serve_vsock(port: u32) -> io::Result<()> {
    // SAFETY: socket(2), bind(2) and listen(2) with a zeroed, filled sockaddr_vm.
    let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
    addr.svm_cid = libc::VMADDR_CID_ANY;
    addr.svm_port = port;
    let len = std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t;
    if unsafe { libc::bind(fd, (&addr as *const libc::sockaddr_vm).cast(), len) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::listen(fd, 128) } != 0 {
        return Err(io::Error::last_os_error());
    }
    loop {
        let conn = unsafe { libc::accept4(fd, std::ptr::null_mut(), std::ptr::null_mut(), libc::SOCK_CLOEXEC) };
        if conn < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            eprintln!("ekant-agent: accept: {err}");
            thread::sleep(Duration::from_millis(50));
            continue;
        }
        // SAFETY: accept4 returned a fresh descriptor that we now own.
        let stream = unsafe { File::from_raw_fd(conn) };
        serve_in_thread(stream);
    }
}
