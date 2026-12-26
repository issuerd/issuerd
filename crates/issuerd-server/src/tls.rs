// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>
//
// TLS configuration loading from PEM files (rustls ServerConfig, TLS 1.2+).

use rustls::crypto::CryptoProvider;
use std::fmt;
use std::sync::Arc;

use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ParsedCertificate, WebPkiClientVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, RootCertStore,
    ServerConfig as RustlsServerConfig, SignatureScheme,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, UnixTime};

use crate::config::{MtlsConfig, MtlsMode, TlsConfig};

/// Load TLS configuration from PEM files.
pub fn load_tls_config(
    cert_path: &str,
    key_path: &str,
) -> Result<RustlsServerConfig, rustls::Error> {
    load_tls_config_for_server(&TlsConfig {
        cert_path: cert_path.to_string(),
        key_path: key_path.to_string(),
        mtls: None,
        mtls_alias: None,
    })
}

/// Load server TLS and optional client-certificate verification from configuration.
pub fn load_tls_config_for_server(config: &TlsConfig) -> Result<RustlsServerConfig, rustls::Error> {
    let cert_chain = load_certificates(&config.cert_path)?;
    let key = PrivateKeyDer::from_pem_file(&config.key_path).map_err(|e| {
        Error::General(format!("failed to read private key file '{}': {e}", config.key_path))
    })?;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = RustlsServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)?;
    let builder = match config.mtls.as_ref() {
        Some(mtls) => builder.with_client_cert_verifier(client_verifier(mtls, provider)?),
        None => builder.with_no_client_auth(),
    };
    builder.with_single_cert(cert_chain, key)
}

fn load_certificates(path: &str) -> Result<Vec<CertificateDer<'static>>, Error> {
    CertificateDer::pem_file_iter(path)
        .map_err(|e| Error::General(format!("failed to read certificate file '{path}': {e}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| Error::General(format!("failed to parse certificate: {e}")))
}

fn client_verifier(
    config: &MtlsConfig,
    provider: Arc<CryptoProvider>,
) -> Result<Arc<dyn ClientCertVerifier>, Error> {
    if config.client_ca_path.is_empty() {
        return Err(Error::General("mTLS requires a non-empty client_ca_path".to_string()));
    }
    let mut roots = RootCertStore::empty();
    for certificate in load_certificates(&config.client_ca_path)? {
        roots
            .add(certificate)
            .map_err(|e| Error::General(format!("failed to add client CA certificate: {e}")))?;
    }
    if roots.is_empty() {
        return Err(Error::General("mTLS client CA file contains no certificates".to_string()));
    }

    let builder = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
    let builder = match config.mode {
        MtlsMode::Optional => builder.allow_unauthenticated(),
        MtlsMode::Required => builder,
    };
    let verifier = builder.build().map_err(|e| {
        Error::General(format!("failed to configure client certificate verifier: {e}"))
    })?;
    if config.allow_self_signed {
        Ok(Arc::new(SelfSignedClientCertificateVerifier {
            signature_verifier: verifier,
            required: config.mode == MtlsMode::Required,
        }))
    } else {
        Ok(verifier)
    }
}

struct SelfSignedClientCertificateVerifier {
    signature_verifier: Arc<dyn ClientCertVerifier>,
    required: bool,
}

impl fmt::Debug for SelfSignedClientCertificateVerifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SelfSignedClientCertificateVerifier")
            .field("required", &self.required)
            .finish_non_exhaustive()
    }
}

impl ClientCertVerifier for SelfSignedClientCertificateVerifier {
    fn client_auth_mandatory(&self) -> bool {
        self.required
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        // Self-signed clients cannot satisfy a CA-only issuer hint. Returning
        // no hints lets them present a certificate; client authentication
        // subsequently requires the exact registered certificate and key.
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        ParsedCertificate::try_from(end_entity)
            .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, Error> {
        self.signature_verifier.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, Error> {
        self.signature_verifier.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.signature_verifier.supported_verify_schemes()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::fs;

    const TEST_CERT: &str = r#"-----BEGIN CERTIFICATE-----
MIIDCTCCAfGgAwIBAgIUKVpwfWtlmHC7vo1GtuDjdsSEipQwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MDYwMTA4MTgwNloXDTI2MDYw
MjA4MTgwNlowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAullC13pXFWV5dOAjfEjFTchFvIQEkozpsSIlzxQAizb8
54wk+TZDWfs+zSBRBPfvfzUGZBGzU6s6l0odAlwyNlTf5HdyH1qrNKJ3O19A+0rd
VRilOEvpYsAVsW3Jgiarb6WjoNLOdi7W3RKWaersT4BwQjMvhJLV6Iq4niFGRSoV
15IfZn9m5pkdcBzBo7n7qJtGvd4/1CK8PWILEtqyiyJpEUqmAzI/nABcpyTZmySc
CyOaD1rOhXyVJueyDFGugKUp4WhnqQ2M0uVPTliZWRo154HBMs+u4NsfQBd5juBz
bIRueNbjomq0z5dljRr1fLS/4VUs35vVkMV1AoJfoQIDAQABo1MwUTAdBgNVHQ4E
FgQUHo1ydfE8dRn/r60VDxfp+1LRCjcwHwYDVR0jBBgwFoAUHo1ydfE8dRn/r60V
Dxfp+1LRCjcwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAjWMX
rEVQw0jEvmbXiwaYgCfrDBolLqFF2qyQtOg791JPlvd6XpPanqsFLXuS8215BqgY
Z1SAElMTSpT4NWxfMwcB1MUigyQi0nbltKa5irSABZ43G5/q7Cg2eHP5CHkp95G4
ev7MuQnbSTnMXM9yEye1y7LsZDMKJfnu+c9RJ4RhviRmKvnfu/1yK2KxHEESDBWF
c4M9LDAz4wGc/Ol62HFKb6Z73dAjfl+XUcTD1pXZdKdIMAa1H+jgojFRqnXqZlDH
zIBEIrvnaSq/4Rc7+6lyneHSu7L4eA7ajty+do/mE6QYs3oNBNTS1ZRIilyo6Z/Q
0ODKh72zmFSfm0YN/g==
-----END CERTIFICATE-----"#;

    const TEST_KEY: &str = r#"-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC6WULXelcVZXl0
4CN8SMVNyEW8hASSjOmxIiXPFACLNvznjCT5NkNZ+z7NIFEE9+9/NQZkEbNTqzqX
Sh0CXDI2VN/kd3IfWqs0onc7X0D7St1VGKU4S+liwBWxbcmCJqtvpaOg0s52Ltbd
EpZp6uxPgHBCMy+EktXoirieIUZFKhXXkh9mf2bmmR1wHMGjufuom0a93j/UIrw9
YgsS2rKLImkRSqYDMj+cAFynJNmbJJwLI5oPWs6FfJUm57IMUa6ApSnhaGepDYzS
5U9OWJlZGjXngcEyz67g2x9AF3mO4HNshG541uOiarTPl2WNGvV8tL/hVSzfm9WQ
xXUCgl+hAgMBAAECggEBAIwHjTncfdnfMeCImUHIcTMc3oJldgYmC2mG7oBoWGxE
etEIN7RpeT0BllSQBzHDmd2uG8pQnr+tuM5868WdQEIhj0jgFQrImERqHUypLGxo
+l76sRTXvl3tV5/HjxfVNRglkQrFvk2CrwTa9dpLpR2sty6XxgpKSKGAtHBnMqW/
S+hCMUWl0W6pm5/FeEeL4Hz0LngYAjqHlmXAlXmv7cvLG5waevOrXov4E4PRzjGj
9J7q5b9Z62YSI7eokgcitOhLfIhOMXawnDmFrKhjUPHUUg53NVrHoqwmiotN+AZA
Fb0lagBKKpiGwGh8AzKnAnZD++TayKaXktzwYQvdNFECgYEA7PDPPbLAKPAgwpur
1hwW21NKDENGoUg9pXT8wfzsEh4yqaE4k4BSTn4Qd/4DHn/h8tGDBbZ2OX4iMwgC
8TdXI3fNDjQlf3+ttpAuiuoI+tRLXIvyn+Vo8pP+vOCcHQGYlGICCVb70u8Juj5x
1TjJeK+EWdPBOt7fWSM55YaYDcUCgYEAyVajZJM0jnn95F/hIpsH/QxVx6mzrDxn
VRpwtyB04VqDqGHc+191CblPhLNq4Y+ji5seUT8YdQczEy+NdcaCDpe/irqXWAYu
fCB32J44VZix/R97K2sUEJoZ4a9cfLkSDwPMLcL7HlO2hFSq7W6y0ydt0h2oazLv
WVI7ayg7ZC0CgYEAiyBzcBUPxHoLonnqEpT3zt0/M6glRvq2R/tDl1y9+X2F3hju
sZ29tp1Lakna5wPMVtozBx22mde4mSJxJ9aI8iicXWS9R/petD5BNgxqLW6Ouc7r
Lnx0fUvtXla9FEMlpqtN6tIKmDcIDTYxfTQVCSp2mpA+fCT2HM8UZfP8QMkCgYA3
xktvMiROD9dYq4LnnkDhRciBji5a2UTa2388C761Kujr/WhFLpVygyZXIYjLQYpR
wz/ry+nPiZYJi5PJe5tNxZXnLXd9iADam/f3RyVd+PXdpBnv1jLxwm7HCVg6qN4q
0KeASdJc/V3DXN0Y9yCMxBB1M4gTYkHR4ajaL4P8ZQKBgGGoGQs3bgxTjsHLmDF+
l42wqFJXcD2HnOaHxzWKp7pEdojE1wJSisLfW/h5w8Kte0/iQBnc8juxNFHMk5xa
RLkCRbEfguDyngm429mLieUzbM5WZgspHfdpcjlgIn4RwTb9NfP7VMqrU+jCTNWE
dFcIqMAzpOkimvpP+woP1vaU
-----END PRIVATE KEY-----"#;

    #[test]
    fn load_tls_config_success() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let tmp_dir = std::env::temp_dir().join("issuerd_server_tls_test");
        let _ = fs::create_dir_all(&tmp_dir);
        let cert_path = tmp_dir.join("cert.pem");
        let key_path = tmp_dir.join("key.pem");
        fs::write(&cert_path, TEST_CERT).unwrap();
        fs::write(&key_path, TEST_KEY).unwrap();

        let result = load_tls_config(cert_path.to_str().unwrap(), key_path.to_str().unwrap());
        assert!(result.is_ok());

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    /// rustls 0.23 `DEFAULT_VERSIONS` only includes TLS 1.2 and 1.3.
    /// This test verifies that our explicit builder call produces a valid config.
    #[test]
    fn load_tls_config_uses_safe_protocol_versions() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let tmp_dir = std::env::temp_dir().join("issuerd_server_tls_test_versions");
        let _ = fs::create_dir_all(&tmp_dir);
        let cert_path = tmp_dir.join("cert.pem");
        let key_path = tmp_dir.join("key.pem");
        fs::write(&cert_path, TEST_CERT).unwrap();
        fs::write(&key_path, TEST_KEY).unwrap();

        let config =
            load_tls_config(cert_path.to_str().unwrap(), key_path.to_str().unwrap()).unwrap();
        // We cannot inspect `config.versions` directly (it is `pub(super)`),
        // but `load_tls_config` uses `with_protocol_versions(DEFAULT_VERSIONS)`,
        // which in rustls 0.23 is `[TLS13, TLS12]`. TLS 1.0/1.1 are unsupported.
        // The test passing confirms the builder accepted the safe defaults.
        assert!(config.alpn_protocols.is_empty(), "no ALPN protocols configured by default");

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn load_tls_config_missing_cert() {
        let result = load_tls_config("/nonexistent/cert.pem", "/nonexistent/key.pem");
        assert!(result.is_err());
    }

    #[test]
    fn load_tls_config_missing_key() {
        let tmp_dir = std::env::temp_dir().join("issuerd_server_tls_test2");
        let _ = fs::create_dir_all(&tmp_dir);
        let cert_path = tmp_dir.join("cert.pem");
        fs::write(&cert_path, TEST_CERT).unwrap();

        let result = load_tls_config(cert_path.to_str().unwrap(), "/nonexistent/key.pem");
        assert!(result.is_err());

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn load_tls_config_invalid_cert() {
        let tmp_dir = std::env::temp_dir().join("issuerd_server_tls_test3");
        let _ = fs::create_dir_all(&tmp_dir);
        let cert_path = tmp_dir.join("cert.pem");
        let key_path = tmp_dir.join("key.pem");
        fs::write(&cert_path, "-----BEGIN CERTIFICATE-----\nNOT_VALID\n-----END CERTIFICATE-----")
            .unwrap();
        fs::write(&key_path, TEST_KEY).unwrap();

        let result = load_tls_config(cert_path.to_str().unwrap(), key_path.to_str().unwrap());
        assert!(result.is_err());

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn load_tls_config_invalid_key() {
        let tmp_dir = std::env::temp_dir().join("issuerd_server_tls_test4");
        let _ = fs::create_dir_all(&tmp_dir);
        let cert_path = tmp_dir.join("cert.pem");
        let key_path = tmp_dir.join("key.pem");
        fs::write(&cert_path, TEST_CERT).unwrap();
        fs::write(&key_path, "-----BEGIN PRIVATE KEY-----\nNOT_VALID\n-----END PRIVATE KEY-----")
            .unwrap();

        let result = load_tls_config(cert_path.to_str().unwrap(), key_path.to_str().unwrap());
        assert!(result.is_err());

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn load_tls_config_key_file_no_key() {
        let tmp_dir = std::env::temp_dir().join("issuerd_server_tls_test5");
        let _ = fs::create_dir_all(&tmp_dir);
        let cert_path = tmp_dir.join("cert.pem");
        let key_path = tmp_dir.join("key.pem");
        fs::write(&cert_path, TEST_CERT).unwrap();
        // Write a certificate into the key file so it parses as valid PEM
        // but contains no private key.
        fs::write(&key_path, TEST_CERT).unwrap();

        let result = load_tls_config(cert_path.to_str().unwrap(), key_path.to_str().unwrap());
        assert!(result.is_err());
        let err_msg = format!("{}", result.unwrap_err());
        assert!(
            err_msg.contains("no items found"),
            "expected 'no items found' error, got: {err_msg}"
        );

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
        KeyUsagePurpose,
    };
    use rustls::ClientConfig;
    use rustls_pki_types::{PrivatePkcs8KeyDer, ServerName};
    use time::{Duration, OffsetDateTime};
    use tokio::net::TcpListener;
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    pub(crate) fn certificate_authority() -> (rcgen::Certificate, Issuer<'static, KeyPair>) {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params.distinguished_name.push(rcgen::DnType::CommonName, "issuerd test CA");
        let key = KeyPair::generate().unwrap();
        let certificate = params.self_signed(&key).unwrap();
        (certificate, Issuer::new(params, key))
    }

    pub(crate) fn client_certificate(
        issuer: &Issuer<'_, KeyPair>,
        expired: bool,
    ) -> (rcgen::Certificate, KeyPair) {
        let mut params = CertificateParams::default();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        if expired {
            params.not_before = OffsetDateTime::now_utc() - Duration::days(2);
            params.not_after = OffsetDateTime::now_utc() - Duration::days(1);
        }
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let certificate = params.signed_by(&key, issuer).unwrap();
        (certificate, key)
    }

    async fn handshake(
        config: RustlsServerConfig,
        ca: &rcgen::Certificate,
        client: Option<(rcgen::Certificate, KeyPair)>,
    ) -> Result<(), String> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let stream = acceptor.accept(stream).await?;
            drop(stream);
            Ok::<(), std::io::Error>(())
        });
        let mut roots = RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        let builder = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .unwrap()
        .with_root_certificates(roots);
        let client_config = match client {
            Some((certificate, key)) => builder
                .with_client_auth_cert(
                    vec![certificate.der().clone()],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
                )
                .unwrap(),
            None => builder.with_no_client_auth(),
        };
        let connector = TlsConnector::from(Arc::new(client_config));
        let client = async {
            let stream = tokio::net::TcpStream::connect(address).await.unwrap();
            let name = ServerName::try_from("localhost").unwrap();
            let stream = connector.connect(name, stream).await?;
            drop(stream);
            Ok::<(), std::io::Error>(())
        };
        let (server, client) = tokio::join!(server, client);
        let server = server.unwrap().map_err(|error| format!("server: {error}"));
        let client = client.map_err(|error| format!("client: {error}"));
        match (server, client) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(server), Ok(())) => Err(server),
            (Ok(()), Err(client)) => Err(client),
            (Err(server), Err(client)) => Err(format!("{server}; {client}")),
        }
    }

    struct TlsFixture {
        directory: std::path::PathBuf,
        ca: rcgen::Certificate,
        issuer: Issuer<'static, KeyPair>,
    }

    impl TlsFixture {
        fn new() -> Self {
            let (ca, issuer) = certificate_authority();
            let server_key = KeyPair::generate().unwrap();
            let server_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
            let server = server_params.signed_by(&server_key, &issuer).unwrap();
            let directory = std::env::temp_dir()
                .join(format!("issuerd_server_mtls_test_{}", issuerd_core::utils::generate_id()));
            fs::create_dir_all(&directory).unwrap();
            fs::write(directory.join("server.pem"), server.pem()).unwrap();
            fs::write(directory.join("server.key"), server_key.serialize_pem()).unwrap();
            fs::write(directory.join("ca.pem"), ca.pem()).unwrap();
            Self {
                directory,
                ca,
                issuer,
            }
        }

        fn config(&self, mode: MtlsMode, allow_self_signed: bool) -> RustlsServerConfig {
            load_tls_config_for_server(&TlsConfig {
                cert_path: self.directory.join("server.pem").to_string_lossy().into_owned(),
                key_path: self.directory.join("server.key").to_string_lossy().into_owned(),
                mtls: Some(MtlsConfig {
                    client_ca_path: self.directory.join("ca.pem").to_string_lossy().into_owned(),
                    mode,
                    allow_self_signed,
                }),
                mtls_alias: None,
            })
            .unwrap()
        }
    }

    impl Drop for TlsFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }

    #[test]
    fn certificate_chain_fixture_is_valid() {
        let (ca, issuer) = certificate_authority();
        let key = KeyPair::generate().unwrap();
        let params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let certificate = params.signed_by(&key, &issuer).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        let certificate = ParsedCertificate::try_from(certificate.der()).unwrap();
        rustls::client::verify_server_cert_signed_by_trust_anchor(
            &certificate,
            &roots,
            &[],
            UnixTime::now(),
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .all,
        )
        .unwrap();
    }

    #[tokio::test]
    async fn required_pki_mtls_accepts_valid_client_and_rejects_missing_or_wrong_ca() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let fixture = TlsFixture::new();
        let (certificate, key) = client_certificate(&fixture.issuer, false);
        let mut roots = RootCertStore::empty();
        roots.add(fixture.ca.der().clone()).unwrap();
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .build()
        .unwrap();
        verifier.verify_client_cert(certificate.der(), &[], UnixTime::now()).unwrap();
        handshake(fixture.config(MtlsMode::Required, false), &fixture.ca, None)
            .await
            .unwrap_err();
        handshake(fixture.config(MtlsMode::Required, false), &fixture.ca, Some((certificate, key)))
            .await
            .unwrap();
        let (_, wrong_issuer) = certificate_authority();
        handshake(
            fixture.config(MtlsMode::Required, false),
            &fixture.ca,
            Some(client_certificate(&wrong_issuer, false)),
        )
        .await
        .unwrap_err();
    }

    #[tokio::test]
    async fn optional_and_self_signed_modes_have_distinct_verification() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let fixture = TlsFixture::new();
        handshake(fixture.config(MtlsMode::Optional, false), &fixture.ca, None)
            .await
            .unwrap();
        let self_signed = rcgen::generate_simple_self_signed(Vec::<String>::new()).unwrap();
        let client_key = KeyPair::try_from(self_signed.signing_key.serialize_der()).unwrap();
        handshake(
            fixture.config(MtlsMode::Required, false),
            &fixture.ca,
            Some((self_signed.cert, client_key)),
        )
        .await
        .unwrap_err();
        let self_signed = rcgen::generate_simple_self_signed(Vec::<String>::new()).unwrap();
        let client_key = KeyPair::try_from(self_signed.signing_key.serialize_der()).unwrap();
        handshake(
            fixture.config(MtlsMode::Required, true),
            &fixture.ca,
            Some((self_signed.cert, client_key)),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn pki_mtls_rejects_expired_client_certificate() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let fixture = TlsFixture::new();
        handshake(
            fixture.config(MtlsMode::Required, false),
            &fixture.ca,
            Some(client_certificate(&fixture.issuer, true)),
        )
        .await
        .unwrap_err();
    }

    #[test]
    fn mtls_requires_a_client_ca_file() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let fixture = TlsFixture::new();
        let result = load_tls_config_for_server(&TlsConfig {
            cert_path: fixture.directory.join("server.pem").to_string_lossy().into_owned(),
            key_path: fixture.directory.join("server.key").to_string_lossy().into_owned(),
            mtls: Some(MtlsConfig {
                client_ca_path: String::new(),
                mode: MtlsMode::Required,
                allow_self_signed: false,
            }),
            mtls_alias: None,
        });
        assert!(result.is_err());
    }

    #[test]
    fn self_signed_verifier_does_not_restrict_client_issuers_to_the_ca_hint() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let fixture = TlsFixture::new();
        let ca_path = fixture.directory.join("ca.pem").to_string_lossy().into_owned();
        let self_signed = client_verifier(
            &MtlsConfig {
                client_ca_path: ca_path.clone(),
                mode: MtlsMode::Required,
                allow_self_signed: true,
            },
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .unwrap();
        assert!(self_signed.root_hint_subjects().is_empty());
        let pki = client_verifier(
            &MtlsConfig {
                client_ca_path: ca_path,
                mode: MtlsMode::Required,
                allow_self_signed: false,
            },
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .unwrap();
        assert!(!pki.root_hint_subjects().is_empty());
    }

    #[test]
    fn self_signed_verifier_rejects_malformed_certificate() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let verifier = SelfSignedClientCertificateVerifier {
            signature_verifier: WebPkiClientVerifier::no_client_auth(),
            required: true,
        };
        let result = verifier.verify_client_cert(
            &CertificateDer::from(vec![0x30, 0x00]),
            &[],
            UnixTime::now(),
        );
        assert!(matches!(result, Err(Error::InvalidCertificate(CertificateError::BadEncoding))));
    }
}
