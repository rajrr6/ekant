//! Network access for sandboxes.
//!
//! A sandbox has no network interface of its own. Programs inside reach the
//! outside only through an HTTP proxy on 127.0.0.1:3128, which the agent
//! passes to the host. The host side, in this module, checks every call
//! against the sandbox's [`Policy`], opens TLS with a certificate from the
//! sandbox's own [`ca::Ca`] so it can see the method and path, adds secrets
//! the sandbox never sees, and logs every call.

pub mod ca;
pub mod proxy;
pub mod rules;

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use ekant_proto::{EGRESS_CA_PATH, EGRESS_PROXY_PORT};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use serde::Serialize;

pub use rules::{AllowRule, Policy, PolicyView, SecretRule};

/// Calls kept in each sandbox's log; older ones are dropped.
pub const LOG_LIMIT: usize = 1000;
/// Longest path, host or method kept in a log entry.
const MAX_LOG_FIELD: usize = 1024;

/// Settings shared by every sandbox on this server.
pub struct EgressConfig {
    pub(crate) client_tls: Arc<rustls::ClientConfig>,
    /// Allow connections to private, loopback and link-local addresses.
    /// Off by default, so a rule for a public name cannot be pointed at the
    /// host's own network or a cloud metadata service.
    pub allow_private: bool,
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

impl EgressConfig {
    /// `extra_roots_pem` adds certificate authorities to trust for upstream
    /// servers, on top of the public web roots, for internal services.
    pub fn new(extra_roots_pem: Option<&[u8]>, allow_private: bool) -> Result<Self, String> {
        let mut roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        if let Some(pem) = extra_roots_pem {
            let mut added = 0;
            for cert in CertificateDer::pem_slice_iter(pem) {
                let cert = cert.map_err(|e| format!("could not read a certificate: {e}"))?;
                roots
                    .add(cert)
                    .map_err(|e| format!("could not use a certificate: {e}"))?;
                added += 1;
            }
            if added == 0 {
                return Err("no certificates found in the extra roots file".into());
            }
        }
        let mut client = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            client_tls: Arc::new(client),
            allow_private,
        })
    }

    pub fn from_file(extra_roots: Option<&Path>, allow_private: bool) -> Result<Self, String> {
        let pem = match extra_roots {
            Some(p) => Some(std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?),
            None => None,
        };
        Self::new(pem.as_deref(), allow_private)
    }
}

impl Default for EgressConfig {
    fn default() -> Self {
        Self::new(None, false).expect("built-in roots are valid")
    }
}

/// One call in a sandbox's network log.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct LogEntry {
    /// Unix milliseconds.
    pub time_ms: u64,
    pub method: String,
    pub host: String,
    pub port: u16,
    /// Path without the query string, which may hold tokens.
    pub path: String,
    pub allowed: bool,
    /// Status from the upstream server, when the call went out.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Why the call was refused or failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Names of headers the proxy added from secrets.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub secrets_added: Vec<String>,
    pub duration_ms: u64,
}

pub(crate) fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Network state of one sandbox.
pub struct SandboxNet {
    id: String,
    policy: RwLock<Arc<Policy>>,
    ca: ca::Ca,
    certs: Mutex<HashMap<String, Arc<rustls::ServerConfig>>>,
    log: Mutex<VecDeque<LogEntry>>,
    pub(crate) config: Arc<EgressConfig>,
}

impl SandboxNet {
    pub fn new(id: &str, config: Arc<EgressConfig>) -> Result<Arc<Self>, String> {
        Ok(Arc::new(Self {
            id: id.to_string(),
            policy: RwLock::new(Arc::new(Policy::default())),
            ca: ca::Ca::new(id).map_err(|e| format!("could not make the sandbox's certificate authority: {e}"))?,
            certs: Mutex::new(HashMap::new()),
            log: Mutex::new(VecDeque::new()),
            config,
        }))
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn ca_pem(&self) -> String {
        self.ca.pem()
    }

    pub fn policy(&self) -> Arc<Policy> {
        Arc::clone(&self.policy.read().expect("policy lock"))
    }

    /// Replaces the rules. Calls already under way finish under the old
    /// rules; every new request is checked against the new ones.
    pub fn set_policy(&self, policy: Policy) -> Result<(), String> {
        policy.validate()?;
        *self.policy.write().expect("policy lock") = Arc::new(policy);
        Ok(())
    }

    pub fn log(&self) -> Vec<LogEntry> {
        self.log.lock().expect("log lock").iter().cloned().collect()
    }

    pub(crate) fn record(&self, mut entry: LogEntry) {
        // Keep the log small whatever the sandbox sends.
        for field in [&mut entry.path, &mut entry.host, &mut entry.method] {
            if field.len() > MAX_LOG_FIELD {
                let mut cut = MAX_LOG_FIELD;
                while !field.is_char_boundary(cut) {
                    cut -= 1;
                }
                field.truncate(cut);
                field.push('…');
            }
        }
        if entry.allowed {
            tracing::info!(sandbox = %self.id, method = %entry.method, host = %entry.host, path = %entry.path,
                status = ?entry.status, "outbound call");
        } else {
            tracing::info!(sandbox = %self.id, method = %entry.method, host = %entry.host, path = %entry.path,
                reason = ?entry.reason, "outbound call refused");
        }
        let mut log = self.log.lock().expect("log lock");
        if log.len() >= LOG_LIMIT {
            log.pop_front();
        }
        log.push_back(entry);
    }

    /// TLS settings for presenting `host` to the sandbox, made once per host.
    pub(crate) fn server_tls(&self, host: &str) -> Result<Arc<rustls::ServerConfig>, String> {
        if let Some(cfg) = self.certs.lock().expect("cert lock").get(host) {
            return Ok(Arc::clone(cfg));
        }
        let leaf = self.ca.leaf(host).map_err(|e| e.to_string())?;
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_single_cert(leaf.chain, leaf.key)
            .map_err(|e| e.to_string())?;
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let cfg = Arc::new(cfg);
        let mut certs = self.certs.lock().expect("cert lock");
        if certs.len() > 256 {
            certs.clear();
        }
        certs.insert(host.to_string(), Arc::clone(&cfg));
        Ok(cfg)
    }
}

/// Environment for commands in a sandbox with network access, so common
/// tools use the proxy and trust the sandbox's certificate authority.
pub fn exec_env() -> Vec<(&'static str, String)> {
    let proxy = format!("http://127.0.0.1:{EGRESS_PROXY_PORT}");
    let ca = EGRESS_CA_PATH.to_string();
    vec![
        ("HTTP_PROXY", proxy.clone()),
        ("HTTPS_PROXY", proxy.clone()),
        ("http_proxy", proxy.clone()),
        ("https_proxy", proxy),
        ("NO_PROXY", "localhost,127.0.0.1,::1".into()),
        ("no_proxy", "localhost,127.0.0.1,::1".into()),
        // Node.js 24 and later honour the proxy variables with this set.
        ("NODE_USE_ENV_PROXY", "1".into()),
        ("SSL_CERT_FILE", ca.clone()),
        ("CURL_CA_BUNDLE", ca.clone()),
        ("REQUESTS_CA_BUNDLE", ca.clone()),
        ("PIP_CERT", ca.clone()),
        ("NODE_EXTRA_CA_CERTS", ca.clone()),
        ("GIT_SSL_CAINFO", ca.clone()),
        ("AWS_CA_BUNDLE", ca.clone()),
        ("CARGO_HTTP_CAINFO", ca),
    ]
}

/// Addresses a rule for a public name must never reach unless the server
/// allows it: the host's own and private networks, link-local addresses
/// (including cloud metadata services), and other special ranges.
pub fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24
                || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15
                || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private(IpAddr::V4(v4));
            }
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local
                || (s[0] & 0xffc0) == 0xfe80 // link local
                || (s[0] == 0x64 && s[1] == 0xff9b) // NAT64
                || (s[0] == 0x2001 && s[1] == 0xdb8) // documentation
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_addresses() {
        for ip in [
            "10.1.2.3",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:169.254.169.254",
        ] {
            assert!(is_private(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "140.82.112.3", "2606:4700::1111"] {
            assert!(!is_private(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn log_is_bounded() {
        let net = SandboxNet::new("sb_t", Arc::new(EgressConfig::default())).unwrap();
        for i in 0..(LOG_LIMIT + 5) {
            net.record(LogEntry {
                time_ms: i as u64,
                method: "GET".into(),
                host: "x".into(),
                port: 443,
                path: "/".into(),
                allowed: false,
                status: None,
                reason: None,
                secrets_added: vec![],
                duration_ms: 0,
            });
        }
        let log = net.log();
        assert_eq!(log.len(), LOG_LIMIT);
        assert_eq!(log[0].time_ms, 5);
    }

    #[test]
    fn extra_roots_must_parse() {
        assert!(EgressConfig::new(Some(b"not a cert"), false).is_err());
        let ca = ca::Ca::new("sb_x").unwrap();
        assert!(EgressConfig::new(Some(ca.pem().as_bytes()), false).is_ok());
    }
}
