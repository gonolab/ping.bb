//! TLS settings for the connection to the API.

use std::path::Path;
use std::sync::Arc;

use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use rustls::{ClientConfig, RootCertStore};

#[derive(Debug, thiserror::Error)]
pub enum TlsSetupError {
    #[error("cannot read certificates from {path}: {source}")]
    Read {
        path: String,
        source: rustls::pki_types::pem::Error,
    },
    #[error("{0} contains no certificate")]
    Empty(String),
    #[error("{0}")]
    Rustls(#[from] rustls::Error),
}

/// Builds the TLS configuration used for `wss://` URLs.
///
/// By default the API's certificate must chain to one of the Mozilla root
/// certificates compiled into the probe, so it works the same on a bare
/// container as on a full system. With `ca_file`, a PEM file, only the
/// certificates in that file are trusted instead: that is for an API behind
/// a private certificate authority.
pub fn client_config(ca_file: Option<&Path>) -> Result<Arc<ClientConfig>, TlsSetupError> {
    let mut roots = RootCertStore::empty();
    match ca_file {
        Some(path) => {
            let shown = path.display().to_string();
            let read_error = |source| TlsSetupError::Read {
                path: shown.clone(),
                source,
            };
            for certificate in CertificateDer::pem_file_iter(path).map_err(read_error)? {
                roots.add(certificate.map_err(read_error)?)?;
            }
            if roots.is_empty() {
                return Err(TlsSetupError::Empty(shown));
            }
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    Ok(with_roots(roots)?)
}

pub(crate) fn with_roots(roots: RootCertStore) -> Result<Arc<ClientConfig>, rustls::Error> {
    // The provider is named here rather than taken from the process default,
    // so the choice does not depend on which features other crates enable.
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// TLS servers for tests.
#[cfg(test)]
pub(crate) mod testing {
    use std::sync::Arc;

    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{RootCertStore, ServerConfig};
    use tokio_rustls::TlsAcceptor;

    /// A fresh self-signed certificate and what both ends need to use it.
    pub(crate) struct TestIdentity {
        pub certificate: CertificateDer<'static>,
        /// Accepts connections with the certificate.
        pub acceptor: TlsAcceptor,
        config: ServerConfig,
        /// Trusts exactly this certificate.
        pub roots: RootCertStore,
    }

    /// Generates a certificate that is valid for `names`.
    pub(crate) fn self_signed(names: &[&str]) -> TestIdentity {
        let names: Vec<String> = names.iter().map(|&name| name.to_owned()).collect();
        let generated =
            rcgen::generate_simple_self_signed(names).expect("a self-signed certificate");
        let certificate = generated.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der());

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], PrivateKeyDer::Pkcs8(key))
            .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(certificate.clone()).unwrap();

        TestIdentity {
            certificate,
            acceptor: TlsAcceptor::from(Arc::new(server_config.clone())),
            config: server_config,
            roots,
        }
    }

    impl TestIdentity {
        /// Accepts connections like `acceptor`, as a server that speaks
        /// `protocols`, in the order it prefers them.
        pub(crate) fn acceptor_speaking(&self, protocols: &[&[u8]]) -> TlsAcceptor {
            let mut config = self.config.clone();
            config.alpn_protocols = protocols.iter().map(|name| name.to_vec()).collect();
            TlsAcceptor::from(Arc::new(config))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    /// A file in the temporary directory that is removed when dropped.
    struct TempFile(PathBuf);

    impl TempFile {
        fn new(name: &str, contents: &str) -> Self {
            let file_name = format!("pingbb-probe-test-{}-{name}", std::process::id());
            let path = std::env::temp_dir().join(file_name);
            std::fs::write(&path, contents).unwrap();
            Self(path)
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn the_default_configuration_trusts_the_bundled_roots() {
        assert!(client_config(None).is_ok());
    }

    #[test]
    fn a_ca_file_is_loaded() {
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .unwrap()
            .cert
            .pem();
        let file = TempFile::new("ca.pem", &certificate);

        assert!(client_config(Some(&file.0)).is_ok());
    }

    #[test]
    fn a_ca_file_without_certificates_is_an_error() {
        let file = TempFile::new("empty.pem", "not a certificate\n");

        let error = client_config(Some(&file.0)).unwrap_err();

        assert!(matches!(error, TlsSetupError::Empty(_)), "{error}");
    }

    #[test]
    fn a_missing_ca_file_is_an_error() {
        let path = std::env::temp_dir().join("pingbb-probe-test-no-such-file.pem");

        let error = client_config(Some(&path)).unwrap_err();

        assert!(matches!(error, TlsSetupError::Read { .. }), "{error}");
    }
}
