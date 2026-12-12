//! A filesystem moves to a new CA, with post-quantum keys, and its users'
//! devices follow by themselves. The steps are those of `deploy/certs.sh
//! new-ca fs-ca`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use raft5fs_client::cli::{
    Context, Overrides, Profile, check_claimed_id, install_profile, profile_ca_path, set_profile_ca,
};
use raft5fs_client::fs_id;
use raft5fs_client::remote::Remote;
use raft5fs_core::FsCore;
use raft5fs_proto::invite::{pem_to_der, pem_to_ders};
use raft5fs_server::auth::Signer;
use raft5fs_server::{FsService, InviteSettings, serve};
use raft5fs_testkit::{TestCluster, temp_dir};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
    PKCS_ML_DSA_65, SignatureAlgorithm,
};
use tokio::net::TcpListener;
use tonic::transport::{Identity, ServerTlsConfig};

/// The test that is the testkit's server mode; unused here, but every test
/// binary that links the testkit needs it.
#[test]
fn server_process_mode() {
    raft5fs_testkit::serve_if_requested();
}

struct Ca {
    issuer: Issuer<'static, KeyPair>,
    pem: String,
    alg: &'static SignatureAlgorithm,
}

impl Ca {
    fn new(name: &str, alg: &'static SignatureAlgorithm) -> Self {
        let key = KeyPair::generate_for(alg).unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name.push(DnType::CommonName, name);
        let pem = params.self_signed(&key).unwrap().pem();
        Self {
            issuer: Issuer::new(params, key),
            pem,
            alg,
        }
    }

    fn der(&self) -> Vec<u8> {
        pem_to_der(&self.pem).unwrap()
    }

    /// TLS for a server, with a certificate from this CA.
    fn server_tls(&self) -> ServerTlsConfig {
        let key = KeyPair::generate_for(self.alg).unwrap();
        let cert = CertificateParams::new(vec!["127.0.0.1".to_string()])
            .unwrap()
            .signed_by(&key, &self.issuer)
            .unwrap();
        ServerTlsConfig::new().identity(Identity::from_pem(cert.pem(), key.serialize_pem()))
    }
}

/// A server with a certificate from `signer`, which says to trust `cas`.
/// Returns its address.
async fn start(core: &Arc<FsCore>, signer: &Ca, cas: &[&Ca]) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("https://{}", listener.local_addr().unwrap());
    let fs = FsService::new(
        Arc::clone(core),
        Signer::new(&[9; 32], Duration::from_secs(3600)),
        Duration::ZERO,
    )
    .with_invites(Some(InviteSettings {
        servers: vec![address.clone()],
        tls_server_name: None,
        cas: cas.iter().map(|ca| ca.der()).collect(),
    }));
    tokio::spawn(serve(
        fs,
        listener,
        Some(signer.server_tls()),
        std::future::pending(),
    ));
    address
}

/// A device with one profile, `alice`, for the filesystem.
struct Device {
    base: PathBuf,
}

impl Device {
    fn new(label: &str, ca: &Ca) -> Self {
        let base = temp_dir(label);
        let profile = Profile {
            user: "alice".into(),
            servers: vec!["https://127.0.0.1:1".into()],
            ..Profile::default()
        };
        install_profile(&base, "alice", profile, Some(ca.pem.as_bytes())).unwrap();
        Self { base }
    }

    fn context(&self, server: &str) -> Context {
        let overrides = Overrides {
            servers: vec![server.to_string()],
            ..Overrides::default()
        };
        Context::resolve_in(&self.base, &overrides, true).unwrap()
    }

    /// What a command does when it connects: says hello, then learns the
    /// CAs it was told. `Err` if it doesn't trust the server.
    async fn visit(&self, server: &str) -> Result<Result<bool, String>, String> {
        let ctx = self.context(server);
        let served = Remote::served_cas(
            &ctx.servers,
            ctx.credentials(String::new()),
            ctx.tls.clone(),
        )
        .await?;
        Ok(ctx.learn_cas(&served).await.map(|tls| tls.is_some()))
    }

    fn cas(&self) -> Vec<Vec<u8>> {
        let path = profile_ca_path(&self.base, "alice");
        pem_to_ders(&std::fs::read_to_string(path).unwrap()).unwrap()
    }
}

#[test]
fn devices_follow_the_filesystem_to_a_post_quantum_ca() {
    raft5fs_proto::tls::install_provider();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (_cluster, client) = TestCluster::start(&runtime);
    runtime.block_on(async {
        let core = Arc::new(FsCore::connect(client, 1 << 20, None).await.unwrap());
        let old = Ca::new("raft5fs CA", &PKCS_ECDSA_P256_SHA256);
        let id = fs_id(&old.der());
        let new = Ca::new(&format!("raft5fs CA {id}"), &PKCS_ML_DSA_65);
        assert_eq!(fs_id(&new.der()), id);
        let device = Device::new("new-ca", &old);
        let away = Device::new("new-ca-away", &old);

        // Before: there is nothing to learn.
        let before = start(&core, &old, &[&old]).await;
        let pins = device.context(&before).known_keys;
        assert_eq!(device.visit(&before).await, Ok(Ok(false)));

        // The new CA is announced: the device now trusts both.
        let announced = start(&core, &old, &[&old, &new]).await;
        assert_eq!(device.visit(&announced).await, Ok(Ok(true)));
        assert_eq!(device.cas(), [old.der(), new.der()]);
        assert_eq!(device.visit(&announced).await, Ok(Ok(false)));

        // The servers switch. The device connects as before, and still
        // files its pins in the same place. One that was away can't connect
        // until its user gives it the new CA.
        let switched = start(&core, &new, &[&new, &old]).await;
        assert_eq!(device.visit(&switched).await, Ok(Ok(true)));
        assert_eq!(device.context(&switched).known_keys, pins);
        let why = away.visit(&switched).await.unwrap_err();
        // docs/user-guide/troubleshooting.md quotes this.
        assert!(why.contains("invalid peer certificate"), "{why}");
        set_profile_ca(&away.base, "alice", new.pem.as_bytes()).unwrap();
        assert!(away.visit(&switched).await.is_ok());

        // The old CA goes: the device stops trusting it too, so a server
        // with a certificate from it is refused.
        let finished = start(&core, &new, &[&new]).await;
        assert_eq!(device.visit(&finished).await, Ok(Ok(true)));
        assert_eq!(device.cas(), [new.der()]);
        assert_eq!(device.context(&finished).known_keys, pins);
        assert!(device.visit(&before).await.is_err());
        for device in [device, away] {
            let _ = std::fs::remove_dir_all(device.base);
        }
    });
}

#[test]
fn a_ca_that_is_wrong_or_not_in_use_changes_nothing() {
    raft5fs_proto::tls::install_provider();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (_cluster, client) = TestCluster::start(&runtime);
    runtime.block_on(async {
        let core = Arc::new(FsCore::connect(client, 1 << 20, None).await.unwrap());
        let old = Ca::new("raft5fs CA", &PKCS_ECDSA_P256_SHA256);
        let id = fs_id(&old.der());
        let new = Ca::new(&format!("raft5fs CA {id}"), &PKCS_ECDSA_P256_SHA256);
        let other = Ca::new("raft5fs CA", &PKCS_ECDSA_P256_SHA256);
        let device = Device::new("wrong-ca", &old);

        // Another filesystem's CA.
        let foreign = start(&core, &old, &[&old, &other]).await;
        assert!(device.visit(&foreign).await.unwrap().is_err());
        // The new CA alone, before any server has a certificate from it:
        // to trust only that would cut the device off.
        let early = start(&core, &old, &[&new]).await;
        assert!(device.visit(&early).await.unwrap().is_err());
        assert_eq!(device.cas(), [old.der()]);

        // By hand: only a CA for the same filesystem.
        assert!(set_profile_ca(&device.base, "alice", other.pem.as_bytes()).is_err());
        assert_eq!(device.cas(), [old.der()]);

        // A file that raft5fs didn't write stays as it is, with a warning.
        let own: &Path = &device.base.join("own.pem");
        std::fs::write(own, &old.pem).unwrap();
        let announced = start(&core, &old, &[&old, &new]).await;
        let overrides = Overrides {
            servers: vec![announced.clone()],
            ca: Some(own.to_path_buf()),
            ..Overrides::default()
        };
        let ctx = Context::resolve_in(&device.base, &overrides, true).unwrap();
        let cas = [old.der(), new.der()];
        let warning = ctx.learn_cas(&cas).await.unwrap_err();
        assert!(warning.contains("own.pem"), "{warning}");
        assert_eq!(std::fs::read_to_string(own).unwrap(), old.pem);

        // An invitation whose CA claims this filesystem is refused, until
        // the profile here has learned that CA from the servers.
        assert!(check_claimed_id(&device.base, new.pem.as_bytes()).is_err());
        assert!(check_claimed_id(&device.base, other.pem.as_bytes()).is_ok());
        assert_eq!(device.visit(&announced).await, Ok(Ok(true)));
        assert!(check_claimed_id(&device.base, new.pem.as_bytes()).is_ok());
        let _ = std::fs::remove_dir_all(device.base);
    });
}
