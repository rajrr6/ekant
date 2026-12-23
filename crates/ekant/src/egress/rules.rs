//! Network rules for one sandbox: which calls may leave it, and which
//! secrets are added to them on the way out.

use serde::{Deserialize, Serialize};

/// Ports a rule allows when it does not list any.
const DEFAULT_PORTS: [u16; 2] = [80, 443];

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Calls that may leave the sandbox. Anything else is refused.
    #[serde(default)]
    pub allow: Vec<AllowRule>,
    /// Headers added to matching calls. The sandbox never sees the values.
    #[serde(default)]
    pub secrets: Vec<SecretRule>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowRule {
    /// Host name, or `*.example.com` for any subdomain of example.com.
    pub host: String,
    /// HTTP methods such as `GET`. Empty means any method.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    /// Path patterns such as `/repos/*` or `/v1/**`. `*` matches within one
    /// path segment and `**` matches across segments. Empty means any path.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// Ports. Empty means 80 and 443.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretRule {
    pub host: String,
    /// Header to set, such as `Authorization`.
    pub header: String,
    /// Header value, such as `Bearer sk-...`. Write-only: never returned.
    #[serde(skip_serializing)]
    pub value: String,
}

/// What the API shows of a policy: everything but secret values.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PolicyView {
    pub allow: Vec<AllowRule>,
    pub secrets: Vec<SecretView>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SecretView {
    pub host: String,
    pub header: String,
}

impl Policy {
    pub fn view(&self) -> PolicyView {
        PolicyView {
            allow: self.allow.clone(),
            secrets: self
                .secrets
                .iter()
                .map(|s| SecretView {
                    host: s.host.clone(),
                    header: s.header.clone(),
                })
                .collect(),
        }
    }

    /// Checks the rules for mistakes a caller should hear about.
    pub fn validate(&self) -> Result<(), String> {
        for rule in &self.allow {
            check_host(&rule.host)?;
            for m in &rule.methods {
                if m.is_empty() || !m.bytes().all(|b| b.is_ascii_alphabetic()) {
                    return Err(format!("invalid method {m:?}"));
                }
            }
            for p in &rule.paths {
                if !p.starts_with('/') {
                    return Err(format!("path pattern {p:?} must start with /"));
                }
            }
        }
        for secret in &self.secrets {
            check_host(&secret.host)?;
            let ok_name = !secret.header.is_empty()
                && secret
                    .header
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
            if !ok_name {
                return Err(format!("invalid header name {:?}", secret.header));
            }
            if secret.value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
                return Err("secret values must not contain line breaks".into());
            }
            if !self.allow.iter().any(|r| host_matches(&r.host, &secret.host)) {
                return Err(format!("secret for {} has no allow rule for that host", secret.host));
            }
        }
        Ok(())
    }

    /// Whether a connection to `host:port` may be opened at all.
    pub fn allows_host(&self, host: &str, port: u16) -> bool {
        self.allow
            .iter()
            .any(|r| host_matches(&r.host, host) && port_matches(&r.ports, port))
    }

    /// Whether one request may go out.
    pub fn allows_request(&self, host: &str, port: u16, method: &str, path: &str) -> bool {
        self.allow.iter().any(|r| {
            host_matches(&r.host, host)
                && port_matches(&r.ports, port)
                && (r.methods.is_empty() || r.methods.iter().any(|m| m.eq_ignore_ascii_case(method)))
                && (r.paths.is_empty() || r.paths.iter().any(|p| path_matches(p, path)))
        })
    }

    /// Headers to set on a request to `host`.
    pub fn secrets_for<'a>(&'a self, host: &'a str) -> impl Iterator<Item = &'a SecretRule> + 'a {
        self.secrets.iter().filter(move |s| host_matches(&s.host, host))
    }
}

fn check_host(host: &str) -> Result<(), String> {
    let bare = host.strip_prefix("*.").unwrap_or(host);
    let ok = !bare.is_empty()
        && bare.len() <= 253
        && bare
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b':')
        && !bare.contains('*');
    if ok {
        Ok(())
    } else {
        Err(format!("invalid host {host:?}"))
    }
}

fn port_matches(ports: &[u16], port: u16) -> bool {
    if ports.is_empty() {
        DEFAULT_PORTS.contains(&port)
    } else {
        ports.contains(&port)
    }
}

/// `*.example.com` matches any subdomain of example.com but not example.com.
pub fn host_matches(pattern: &str, host: &str) -> bool {
    let host = host.trim_end_matches('.');
    match pattern.strip_prefix("*.") {
        Some(suffix) => {
            host.len() > suffix.len() + 1
                && host[host.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
                && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
        }
        None => pattern.eq_ignore_ascii_case(host),
    }
}

/// Glob match on a URL path. `*` matches any run of characters except `/`;
/// `**` matches any run including `/`.
pub fn path_matches(pattern: &str, path: &str) -> bool {
    let path = path.split(['?', '#']).next().unwrap_or("");
    glob(pattern.as_bytes(), path.as_bytes())
}

fn glob(p: &[u8], s: &[u8]) -> bool {
    if p.is_empty() {
        return s.is_empty();
    }
    if p.starts_with(b"**") {
        let rest = &p[2..];
        return (0..=s.len()).any(|i| glob(rest, &s[i..]));
    }
    if p[0] == b'*' {
        let rest = &p[1..];
        let mut i = 0;
        loop {
            if glob(rest, &s[i..]) {
                return true;
            }
            if i == s.len() || s[i] == b'/' {
                return false;
            }
            i += 1;
        }
    }
    !s.is_empty() && p[0] == s[0] && glob(&p[1..], &s[1..])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(host: &str, methods: &[&str], paths: &[&str]) -> AllowRule {
        AllowRule {
            host: host.into(),
            methods: methods.iter().map(|s| s.to_string()).collect(),
            paths: paths.iter().map(|s| s.to_string()).collect(),
            ports: vec![],
        }
    }

    #[test]
    fn hosts() {
        assert!(host_matches("api.github.com", "API.github.com"));
        assert!(!host_matches("api.github.com", "evil-api.github.com"));
        assert!(host_matches("*.github.com", "api.github.com"));
        assert!(host_matches("*.github.com", "a.b.github.com"));
        assert!(!host_matches("*.github.com", "github.com"));
        assert!(!host_matches("*.github.com", "evilgithub.com"));
        assert!(host_matches("example.com", "example.com."));
    }

    #[test]
    fn paths() {
        assert!(path_matches("/repos/*", "/repos/ekant"));
        assert!(!path_matches("/repos/*", "/repos/ekant/issues"));
        assert!(path_matches("/repos/**", "/repos/ekant/issues"));
        assert!(path_matches("/v1/*/completions", "/v1/chat/completions"));
        assert!(path_matches("/user", "/user?x=1"));
        assert!(!path_matches("/user", "/users"));
        assert!(path_matches("/**", "/"));
        assert!(path_matches("/*.json", "/a.json"));
    }

    #[test]
    fn requests() {
        let p = Policy {
            allow: vec![rule("api.github.com", &["GET"], &["/repos/**"])],
            secrets: vec![],
        };
        assert!(p.allows_host("api.github.com", 443));
        assert!(!p.allows_host("api.github.com", 22));
        assert!(!p.allows_host("example.com", 443));
        assert!(p.allows_request("api.github.com", 443, "get", "/repos/a/b"));
        assert!(!p.allows_request("api.github.com", 443, "POST", "/repos/a/b"));
        assert!(!p.allows_request("api.github.com", 443, "GET", "/user"));
        assert!(!Policy::default().allows_host("api.github.com", 443));
    }

    #[test]
    fn ports() {
        let mut r = rule("localhost", &[], &[]);
        r.ports = vec![8443];
        let p = Policy {
            allow: vec![r],
            secrets: vec![],
        };
        assert!(p.allows_host("localhost", 8443));
        assert!(!p.allows_host("localhost", 443));
    }

    #[test]
    fn validation() {
        let secret = |host: &str, value: &str| SecretRule {
            host: host.into(),
            header: "Authorization".into(),
            value: value.into(),
        };
        let ok = Policy {
            allow: vec![rule("api.openai.com", &[], &[])],
            secrets: vec![secret("api.openai.com", "Bearer x")],
        };
        assert!(ok.validate().is_ok());
        let no_allow = Policy {
            allow: vec![],
            secrets: vec![secret("api.openai.com", "x")],
        };
        assert!(no_allow.validate().unwrap_err().contains("no allow rule"));
        let newline = Policy {
            allow: ok.allow.clone(),
            secrets: vec![secret("api.openai.com", "x\r\nEvil: 1")],
        };
        assert!(newline.validate().is_err());
        assert!(
            Policy {
                allow: vec![rule("a b", &[], &[])],
                secrets: vec![]
            }
            .validate()
            .is_err()
        );
        assert!(
            Policy {
                allow: vec![rule("x.com", &["G T"], &[])],
                secrets: vec![]
            }
            .validate()
            .is_err()
        );
        assert!(
            Policy {
                allow: vec![rule("x.com", &[], &["nope"])],
                secrets: vec![]
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn secret_values_are_never_shown() {
        let p = Policy {
            allow: vec![rule("api.openai.com", &[], &[])],
            secrets: vec![SecretRule {
                host: "api.openai.com".into(),
                header: "Authorization".into(),
                value: "Bearer sk-secret".into(),
            }],
        };
        let json = serde_json::to_string(&p).unwrap();
        assert!(!json.contains("sk-secret"), "{json}");
        let json = serde_json::to_string(&p.view()).unwrap();
        assert!(!json.contains("sk-secret"), "{json}");
        assert!(json.contains("Authorization"));
    }
}
