//! Wire protocol between the Ekant server and `ekant-agent`, the small
//! process that runs inside every sandbox.
//!
//! Each connection carries exactly one request and one response. A frame is
//! one line of JSON ending in `\n`. Byte fields are base64, so a frame never
//! contains a raw newline.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};

use serde::{Deserialize, Serialize};

/// Protocol version. The agent reports it in [`Response::Pong`].
pub const PROTOCOL_VERSION: u32 = 2;

/// vsock port the agent listens on inside a microVM.
pub const AGENT_VSOCK_PORT: u32 = 1024;

/// TCP port on 127.0.0.1 inside every sandbox where the agent accepts
/// outbound HTTP proxy connections and passes them to the host.
pub const EGRESS_PROXY_PORT: u16 = 3128;

/// vsock port on the host (CID 2) that a microVM's agent sends outbound
/// connections to. Firecracker hands them to `<vsock uds>_1025` on the host.
pub const EGRESS_VSOCK_PORT: u32 = 1025;

/// Where the sandbox's own certificate authority is written, so programs
/// inside trust the host's egress proxy.
pub const EGRESS_CA_PATH: &str = "/run/ekant/ca.pem";

/// Largest frame either side will read, in bytes. A 64 MiB file is about
/// 86 MiB once base64 encoded, so this leaves room for the JSON around it.
pub const MAX_FRAME_BYTES: usize = 96 * 1024 * 1024;

/// Largest file that can be written to or read from a sandbox.
pub const MAX_FILE_BYTES: usize = 64 * 1024 * 1024;

/// Largest amount of stdout or stderr kept from one command. Output past
/// this is drained and dropped, and the result says it was truncated.
pub const MAX_OUTPUT_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    Ping,
    Exec(ExecRequest),
    WriteFile {
        path: String,
        #[serde(with = "b64")]
        data: Vec<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<u32>,
    },
    ReadFile {
        path: String,
    },
    /// Stops every process in the sandbox except the agent itself.
    KillAll,
    /// Mixes fresh randomness from the host into the kernel's random number
    /// generator, so sandboxes restored from one snapshot do not share it.
    Reseed {
        #[serde(with = "b64")]
        seed: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ExecRequest {
    /// Program and arguments. The program is looked up on `PATH`.
    pub cmd: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, with = "b64_opt", skip_serializing_if = "Option::is_none")]
    pub stdin: Option<Vec<u8>>,
    /// Wall-clock limit. The whole process group is killed when it passes.
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Response {
    Pong {
        version: u32,
    },
    Exec(ExecResult),
    Written {
        bytes: u64,
    },
    File {
        #[serde(with = "b64")]
        data: Vec<u8>,
    },
    Killed {
        processes: u32,
    },
    Reseeded {
        /// Whether the kernel was also told to reseed at once, which needs
        /// root inside the sandbox.
        forced: bool,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ExecResult {
    /// Exit code, or `None` when the process was ended by a signal.
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
    #[serde(with = "b64")]
    pub stdout: Vec<u8>,
    #[serde(with = "b64")]
    pub stderr: Vec<u8>,
    #[serde(default)]
    pub stdout_truncated: bool,
    #[serde(default)]
    pub stderr_truncated: bool,
    #[serde(default)]
    pub timed_out: bool,
    pub duration_ms: u64,
}

/// Writes one frame and flushes.
pub fn write_frame<W: Write, T: Serialize>(w: &mut W, value: &T) -> io::Result<()> {
    let mut buf = serde_json::to_vec(value).map_err(io::Error::other)?;
    buf.push(b'\n');
    w.write_all(&buf)?;
    w.flush()
}

/// Reads one frame of at most `max` bytes.
pub fn read_frame<R: BufRead, T: for<'de> Deserialize<'de>>(r: &mut R, max: usize) -> io::Result<T> {
    let line = read_line_limited(r, max)?;
    serde_json::from_slice(&line).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Reads bytes up to and not including `\n`, refusing lines over `max`.
pub fn read_line_limited<R: BufRead>(r: &mut R, max: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let available = r.fill_buf()?;
        if available.is_empty() {
            if out.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed before a frame",
                ));
            }
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "frame not terminated"));
        }
        match available.iter().position(|b| *b == b'\n') {
            Some(i) => {
                if out.len() + i > max {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too large"));
                }
                out.extend_from_slice(&available[..i]);
                r.consume(i + 1);
                return Ok(out);
            }
            None => {
                let n = available.len();
                if out.len() + n > max {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too large"));
                }
                out.extend_from_slice(available);
                r.consume(n);
            }
        }
    }
}

mod b64 {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        STANDARD.decode(s.as_bytes()).map_err(serde::de::Error::custom)
    }
}

mod b64_opt {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(b) => s.serialize_str(&STANDARD.encode(b)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        let s = Option::<String>::deserialize(d)?;
        s.map(|s| STANDARD.decode(s.as_bytes()).map_err(serde::de::Error::custom))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn roundtrip<T: Serialize + for<'de> Deserialize<'de> + PartialEq + std::fmt::Debug>(v: T) {
        let mut buf = Vec::new();
        write_frame(&mut buf, &v).unwrap();
        assert_eq!(buf.iter().filter(|b| **b == b'\n').count(), 1, "one newline per frame");
        let back: T = read_frame(&mut Cursor::new(buf), MAX_FRAME_BYTES).unwrap();
        assert_eq!(back, v);
    }

    #[test]
    fn requests_roundtrip() {
        roundtrip(Request::Ping);
        roundtrip(Request::Exec(ExecRequest {
            cmd: vec!["sh".into(), "-c".into(), "echo hi".into()],
            env: [("A".to_string(), "1".to_string())].into(),
            cwd: Some("/tmp".into()),
            stdin: Some(b"line1\nline2\n".to_vec()),
            timeout_ms: 5000,
        }));
        roundtrip(Request::WriteFile {
            path: "/a\nb".into(),
            data: vec![0, 10, 255],
            mode: Some(0o755),
        });
        roundtrip(Request::ReadFile {
            path: "/etc/hostname".into(),
        });
    }

    #[test]
    fn responses_roundtrip() {
        roundtrip(Response::Pong {
            version: PROTOCOL_VERSION,
        });
        roundtrip(Response::Exec(ExecResult {
            exit_code: Some(3),
            signal: None,
            stdout: b"out\n".to_vec(),
            stderr: vec![0xff, 0xfe],
            stdout_truncated: false,
            stderr_truncated: true,
            timed_out: false,
            duration_ms: 12,
        }));
        roundtrip(Response::Written { bytes: 3 });
        roundtrip(Response::File { data: b"x".to_vec() });
        roundtrip(Response::Error { message: "nope".into() });
    }

    #[test]
    fn wire_shape_is_stable() {
        let json = serde_json::to_string(&Request::ReadFile { path: "/x".into() }).unwrap();
        assert_eq!(json, r#"{"op":"read_file","path":"/x"}"#);
        let json = serde_json::to_string(&Response::Written { bytes: 1 }).unwrap();
        assert_eq!(json, r#"{"status":"written","bytes":1}"#);
    }

    #[test]
    fn oversized_frame_is_refused() {
        let mut data = vec![b'a'; 100];
        data.push(b'\n');
        let err = read_line_limited(&mut Cursor::new(data), 10).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn unterminated_frame_is_an_error() {
        let err = read_line_limited(&mut Cursor::new(b"{}".to_vec()), 10).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }
}
