//! Process-wide `rustls` crypto provider locked to ChaCha20-Poly1305 and X25519.

use anyhow::{Result, anyhow};
use rustls::crypto::CryptoProvider;
use rustls::crypto::ring;

/// Builds a `rustls` [`CryptoProvider`] restricted to
/// `TLS13_CHACHA20_POLY1305_SHA256` and `X25519`.
///
/// Restricting the provider forces Cloudflare's edge to negotiate ChaCha20-Poly1305
/// instead of software AES-GCM, which is significantly slower on 32-bit MIPS CPUs
/// without AES instructions.
pub fn chacha20_provider() -> CryptoProvider {
    let mut provider = ring::default_provider();
    provider.cipher_suites = vec![ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256];
    provider.kx_groups = vec![ring::kx_group::X25519];
    provider
}

/// Installs the ChaCha20-Poly1305 + X25519 crypto provider as the process default.
///
/// `libcfd` constructs its TLS configuration via `rustls::ClientConfig::builder()`,
/// which reads this process-wide default.
pub fn install_default_provider() -> Result<()> {
    chacha20_provider()
        .install_default()
        .map_err(|_| anyhow!("rustls CryptoProvider was already installed"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_exposes_only_chacha20_and_x25519_and_builds_client_config() {
        let provider = chacha20_provider();
        assert_eq!(provider.cipher_suites.len(), 1);
        assert_eq!(
            provider.cipher_suites[0].suite(),
            rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
        );
        assert_eq!(provider.kx_groups.len(), 1);
        assert_eq!(provider.kx_groups[0].name(), rustls::NamedGroup::X25519);

        let _ = install_default_provider();
        let _config = rustls::ClientConfig::builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
    }
}
