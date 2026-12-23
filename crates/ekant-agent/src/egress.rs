//! Outbound connections. Sandboxes have no network of their own: the agent
//! accepts HTTP proxy connections on 127.0.0.1 and passes each one, byte for
//! byte, to the host, which checks it against the sandbox's network rules.

use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::thread;

use ekant_proto::EGRESS_PROXY_PORT;

/// Where outbound connections go on the host.
#[derive(Debug, Clone)]
pub enum Target {
    /// A Unix socket in a folder shared with the host (Docker).
    Unix(PathBuf),
    /// A vsock port on the host (microVM).
    Vsock { cid: u32, port: u32 },
}

/// One connection to the host, as a pair of readable and writable halves.
struct Upstream {
    read: Box<dyn Read + Send>,
    write: Box<dyn Write + Send>,
    shutdown_write: Box<dyn Fn() + Send>,
}

impl Target {
    fn connect(&self) -> io::Result<Upstream> {
        match self {
            Target::Unix(path) => {
                let s = UnixStream::connect(path)?;
                let w = s.try_clone()?;
                let half = s.try_clone()?;
                Ok(Upstream {
                    read: Box::new(s),
                    write: Box::new(w),
                    shutdown_write: Box::new(move || {
                        let _ = half.shutdown(Shutdown::Write);
                    }),
                })
            }
            Target::Vsock { cid, port } => {
                let f = vsock_connect(*cid, *port)?;
                let w = f.try_clone()?;
                let half = f.try_clone()?;
                Ok(Upstream {
                    read: Box::new(f),
                    write: Box::new(w),
                    shutdown_write: Box::new(move || {
                        // SAFETY: shutdown(2) on a descriptor this closure owns.
                        unsafe { libc::shutdown(half.as_raw_fd(), libc::SHUT_WR) };
                    }),
                })
            }
        }
    }
}

fn vsock_connect(cid: u32, port: u32) -> io::Result<File> {
    // SAFETY: socket(2) and connect(2) with a zeroed, filled sockaddr_vm.
    let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: socket(2) returned a fresh descriptor that we now own.
    let file = unsafe { File::from_raw_fd(fd) };
    let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
    addr.svm_cid = cid;
    addr.svm_port = port;
    let len = std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t;
    if unsafe { libc::connect(fd, (&addr as *const libc::sockaddr_vm).cast(), len) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

/// Starts the forwarder on a background thread.
pub fn spawn(target: Target) {
    thread::spawn(move || {
        let listener = match TcpListener::bind(("127.0.0.1", EGRESS_PROXY_PORT)) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("ekant-agent: could not listen on 127.0.0.1:{EGRESS_PROXY_PORT}: {e}");
                return;
            }
        };
        for conn in listener.incoming() {
            match conn {
                Ok(client) => {
                    let target = target.clone();
                    // With no room for a thread, the connection is dropped.
                    let _ = thread::Builder::new().spawn(move || {
                        if let Err(e) = forward(client, &target) {
                            eprintln!("ekant-agent: outbound connection: {e}");
                        }
                    });
                }
                Err(e) => eprintln!("ekant-agent: accept: {e}"),
            }
        }
    });
}

fn forward(client: TcpStream, target: &Target) -> io::Result<()> {
    let _ = client.set_nodelay(true);
    let upstream = target.connect()?;
    let Upstream {
        mut read,
        mut write,
        shutdown_write,
    } = upstream;
    let mut client_read = client.try_clone()?;
    let up = thread::Builder::new().spawn(move || {
        let _ = io::copy(&mut client_read, &mut write);
        let _ = write.flush();
        shutdown_write();
    })?;
    let mut client_write = client.try_clone()?;
    let _ = io::copy(&mut read, &mut client_write);
    let _ = client.shutdown(Shutdown::Write);
    let _ = up.join();
    Ok(())
}

/// Brings up the loopback interface, which a microVM starts without.
pub fn loopback_up() -> io::Result<()> {
    // SAFETY: an ioctl(2) pair on a throwaway socket with a zeroed ifreq
    // naming "lo".
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let sock = File::from_raw_fd(fd);
        let mut ifr: libc::ifreq = std::mem::zeroed();
        for (dst, src) in ifr.ifr_name.iter_mut().zip(b"lo\0") {
            *dst = *src as libc::c_char;
        }
        if libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFFLAGS as _, &mut ifr) != 0 {
            return Err(io::Error::last_os_error());
        }
        ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        if libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFFLAGS as _, &ifr) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn forwards_both_ways_over_a_unix_socket() {
        let dir = std::env::temp_dir().join(format!("ekant-egress-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("egress.sock");
        let _ = std::fs::remove_file(&path);
        let host = UnixListener::bind(&path).unwrap();
        let server = thread::spawn(move || {
            let (mut s, _) = host.accept().unwrap();
            let mut got = Vec::new();
            s.read_to_end(&mut got).unwrap();
            s.write_all(&got.iter().rev().copied().collect::<Vec<_>>()).unwrap();
        });
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let target = Target::Unix(path);
        let fwd = thread::spawn(move || {
            let (c, _) = listener.accept().unwrap();
            forward(c, &target).unwrap();
        });
        let mut c = TcpStream::connect(addr).unwrap();
        c.write_all(b"hello").unwrap();
        c.shutdown(Shutdown::Write).unwrap();
        let mut back = String::new();
        c.read_to_string(&mut back).unwrap();
        assert_eq!(back, "olleh");
        server.join().unwrap();
        fwd.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
