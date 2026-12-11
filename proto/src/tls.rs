//! The TLS provider of every native program.
//!
//! aws-lc-rs, not ring: it has the hybrid X25519MLKEM768 key exchange, so
//! recorded traffic stays secret even if X25519 is broken. The workspace
//! turns on `prefer-post-quantum`, so it is offered first, with plain
//! X25519 kept only for peers that lack it.

/// Make aws-lc-rs the process's TLS provider. Call it before the first TLS
/// connection or listener. Later calls do nothing.
///
/// Explicit, because a dependency can still turn on ring as well, and then
/// rustls has no single provider to fall back on.
pub fn install_provider() {
    // Fails only if a provider is already installed, which is then this one.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

#[cfg(test)]
mod tests {
    use rustls::NamedGroup;

    #[test]
    fn post_quantum_key_exchange_is_offered_first() {
        super::install_provider();
        let provider = rustls::crypto::CryptoProvider::get_default().unwrap();
        assert_eq!(provider.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
    }
}
