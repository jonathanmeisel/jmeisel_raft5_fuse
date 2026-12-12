//! TLS on both ports agrees on the hybrid X25519MLKEM768 key exchange, so
//! recorded traffic stays secret even if X25519 is broken.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use raft5fs_core::FsCore;
use raft5fs_server::auth::Signer;
use raft5fs_server::{FsService, WebPort, parse_origin, serve, serve_web};
use raft5fs_testkit::{TestCluster, fs_ca_der, server_tls};
use rustls::NamedGroup;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::net::{TcpListener, TcpStream};

/// The test that is the testkit's server mode; unused here, but every test
/// binary that links the testkit needs it.
#[test]
fn server_process_mode() {
    raft5fs_testkit::serve_if_requested();
}

/// The key exchange group a handshake with `addr` agrees on, for a client
/// on the process's provider that offers HTTP/2 and HTTP/1.1, as browsers do.
async fn negotiated_group(addr: SocketAddr) -> NamedGroup {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(fs_ca_der())).unwrap();
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    tls.get_ref()
        .1
        .negotiated_key_exchange_group()
        .unwrap()
        .name()
}

#[test]
fn both_ports_agree_on_post_quantum_key_exchange() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (_cluster, client) = TestCluster::start(&runtime);
    runtime.block_on(async {
        let core = FsCore::connect(client, 1 << 20, None).await.unwrap();
        let signer = Signer::new(&[9; 32], Duration::from_secs(3600));
        let fs = Arc::new(FsService::new(Arc::new(core), signer, Duration::ZERO));

        let native = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let native_addr = native.local_addr().unwrap();
        tokio::spawn(serve(
            Arc::clone(&fs),
            native,
            Some(server_tls()),
            std::future::pending(),
        ));
        let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let web_addr = web.local_addr().unwrap();
        let port = WebPort {
            listener: web,
            tls: Some(server_tls()),
            origin: parse_origin("https://app.example.test").unwrap(),
        };
        tokio::spawn(serve_web(fs, port, std::future::pending()));

        for addr in [native_addr, web_addr] {
            assert_eq!(negotiated_group(addr).await, NamedGroup::X25519MLKEM768);
        }
    });
}
