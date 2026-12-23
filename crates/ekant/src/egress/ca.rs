//! A certificate authority per sandbox. Its certificate is installed inside
//! the sandbox so programs there trust the proxy; its key never leaves the
//! host, and no other sandbox trusts it.

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use time::{Duration, OffsetDateTime};

/// Certificates stay valid a little longer than the longest sandbox life.
const VALIDITY: Duration = Duration::days(3);

pub struct Ca {
    issuer: CertifiedIssuer<'static, KeyPair>,
}

pub struct Leaf {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}

impl Ca {
    pub fn new(sandbox_id: &str) -> Result<Self, rcgen::Error> {
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::OrganizationName, "Ekant");
        dn.push(DnType::CommonName, format!("Ekant sandbox {sandbox_id}"));
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::hours(1);
        params.not_after = now + VALIDITY;
        let key = KeyPair::generate()?;
        Ok(Self {
            issuer: CertifiedIssuer::self_signed(params, key)?,
        })
    }

    /// The CA certificate, to install inside the sandbox.
    pub fn pem(&self) -> String {
        self.issuer.pem()
    }

    /// A server certificate for `host`, signed by this CA.
    pub fn leaf(&self, host: &str) -> Result<Leaf, rcgen::Error> {
        let mut params = CertificateParams::new(vec![host.to_string()])?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, host);
        params.distinguished_name = dn;
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::hours(1);
        params.not_after = now + VALIDITY;
        let key = KeyPair::generate()?;
        let cert = params.signed_by(&key, &self.issuer)?;
        Ok(Leaf {
            chain: vec![cert.der().clone(), self.issuer.der().clone()],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::client::danger::ServerCertVerifier;

    #[test]
    fn leaf_chains_to_its_ca() {
        let ca = Ca::new("sb_test").unwrap();
        assert!(ca.pem().starts_with("-----BEGIN CERTIFICATE-----"));
        let leaf = ca.leaf("api.example.com").unwrap();
        assert_eq!(leaf.chain.len(), 2);
        let ip = ca.leaf("127.0.0.1").unwrap();
        assert_eq!(ip.chain.len(), 2);

        // A client that trusts only this CA accepts the leaf.
        let mut roots = rustls::RootCertStore::empty();
        roots.add(leaf.chain[1].clone()).unwrap();
        let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(roots.into(), provider)
            .build()
            .unwrap();
        let name = rustls::pki_types::ServerName::try_from("api.example.com").unwrap();
        let now = rustls::pki_types::UnixTime::now();
        verifier
            .verify_server_cert(&leaf.chain[0], &leaf.chain[1..], &name, &[], now)
            .unwrap();
        let other = rustls::pki_types::ServerName::try_from("evil.example.com").unwrap();
        assert!(
            verifier
                .verify_server_cert(&leaf.chain[0], &leaf.chain[1..], &other, &[], now)
                .is_err()
        );

        // Another sandbox's CA does not.
        let mut roots = rustls::RootCertStore::empty();
        roots.add(Ca::new("sb_other").unwrap().issuer.der().clone()).unwrap();
        let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(roots.into(), provider)
            .build()
            .unwrap();
        assert!(
            verifier
                .verify_server_cert(&leaf.chain[0], &leaf.chain[1..], &name, &[], now)
                .is_err()
        );
    }
}
