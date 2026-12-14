//! `grpc.coordinator_client_cert_sha256` pinning through the real `dkg-admin serve` mTLS
//! stack: a pinned coordinator certificate is accepted, and another certificate from the
//! same CA is rejected with `client_cert_fingerprint_mismatch`.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};
use tonic::Code;

use dkg_admin::config::AdminConfigV1;
use dkg_admin::proto::v1::dkg_admin_client::DkgAdminClient;
use dkg_admin::proto::v1::GetStatusRequest;
use dkg_admin::roster::{RosterOperatorV1, RosterV1};

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct ClientCert {
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
    sha256_hex: String,
}

struct TlsMaterial {
    ca_pem: Vec<u8>,
    server_cert_pem: Vec<u8>,
    server_key_pem: Vec<u8>,
    coordinator: ClientCert,
    other: ClientCert,
}

fn gen_tls_material() -> TlsMaterial {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose,
    };

    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::CrlSign,
    ];
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "junocash-test-ca");
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut server_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    server_params
        .distinguished_name
        .push(DnType::CommonName, "junocash-test-server");
    let server_key = KeyPair::generate().unwrap();
    let server_cert = server_params
        .signed_by(&server_key, &ca_cert, &ca_key)
        .unwrap();

    let client = |name: &str| {
        let mut params = CertificateParams::new(vec![name.to_string()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.distinguished_name.push(DnType::CommonName, name);
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &ca_cert, &ca_key).unwrap();
        ClientCert {
            cert_pem: cert.pem().into_bytes(),
            key_pem: key.serialize_pem().into_bytes(),
            sha256_hex: hex::encode(Sha256::digest(cert.der().as_ref())),
        }
    };

    TlsMaterial {
        ca_pem: ca_cert.pem().into_bytes(),
        server_cert_pem: server_cert.pem().into_bytes(),
        server_key_pem: server_key.serialize_pem().into_bytes(),
        coordinator: client("coordinator"),
        other: client("not-the-coordinator"),
    }
}

fn pick_unused_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn wait_for_tcp(port: u16, child: &mut Child, log_path: &Path) {
    let start = Instant::now();
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        if let Ok(Some(status)) = child.try_wait() {
            panic!(
                "dkg-admin serve exited ({status}): {}",
                std::fs::read_to_string(log_path).unwrap_or_default()
            );
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "dkg-admin serve did not listen on {port}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Starts `dkg-admin serve` with the given pin; returns the guard, port and ceremony hash.
fn start_server(dir: &Path, tls: &TlsMaterial, pin: Option<String>) -> (ChildGuard, u16, String) {
    std::fs::create_dir_all(dir.join("state")).unwrap();
    let write = |name: &str, bytes: &[u8]| -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    };
    let ca_path = write("ca.pem", &tls.ca_pem);
    let server_cert_path = write("server.pem", &tls.server_cert_pem);
    let server_key_path = write("server.key", &tls.server_key_pem);

    let operator = |id: &str| RosterOperatorV1 {
        operator_id: id.to_string(),
        grpc_endpoint: None,
        age_recipient: None,
    };
    let roster = RosterV1 {
        roster_version: 1,
        operators: vec![operator("0xaaa"), operator("0xbbb"), operator("0xccc")],
        coordinator_age_recipient: None,
    };
    let roster_hash_hex = roster.roster_hash_hex().unwrap();
    let port = pick_unused_port();

    let cfg_json = serde_json::json!({
        "config_version": 1,
        "ceremony_id": "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
        "operator_id": "0xaaa",
        "identifier": 1,
        "threshold": 2,
        "max_signers": 3,
        "network": "regtest",
        "roster": &roster,
        "roster_hash_hex": &roster_hash_hex,
        "state_dir": dir.join("state"),
        "age_identity_file": null,
        "grpc": {
            "listen_addr": format!("127.0.0.1:{port}"),
            "tls_ca_cert_pem_path": ca_path,
            "tls_server_cert_pem_path": server_cert_path,
            "tls_server_key_pem_path": server_key_path,
            "coordinator_client_cert_sha256": pin,
        }
    });
    let cfg_path = write(
        "config.json",
        &serde_json::to_vec_pretty(&cfg_json).unwrap(),
    );
    let ceremony_hash = AdminConfigV1::from_path(&cfg_path)
        .unwrap()
        .validate()
        .unwrap()
        .ceremony_hash_hex;

    let log_path = dir.join("serve.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_dkg-admin"))
        .arg("--config")
        .arg(&cfg_path)
        .arg("serve")
        .stdout(Stdio::from(log.try_clone().unwrap()))
        .stderr(Stdio::from(log))
        .spawn()
        .expect("spawn dkg-admin serve");
    wait_for_tcp(port, &mut child, &log_path);
    (ChildGuard(child), port, ceremony_hash)
}

async fn connect(port: u16, tls: &TlsMaterial, client: &ClientCert) -> DkgAdminClient<Channel> {
    let tls_cfg = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(&tls.ca_pem))
        .identity(Identity::from_pem(&client.cert_pem, &client.key_pem))
        .domain_name("localhost");
    let channel = Endpoint::from_shared(format!("https://127.0.0.1:{port}"))
        .unwrap()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .tls_config(tls_cfg)
        .unwrap()
        .connect()
        .await
        .expect("mTLS connect");
    DkgAdminClient::new(channel)
}

fn install_ring_provider() {
    // Same process-wide provider as dkg-admin's main.rs.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let _ = provider.install_default();
}

#[tokio::test]
async fn coordinator_fingerprint_pin_accepts_pinned_and_rejects_other_client() {
    install_ring_provider();
    let tmp = tempfile::TempDir::new().unwrap();
    let tls = gen_tls_material();
    assert_ne!(tls.coordinator.sha256_hex, tls.other.sha256_hex);

    let (_server, port, ceremony_hash) = start_server(
        &tmp.path().join("pinned"),
        &tls,
        Some(tls.coordinator.sha256_hex.clone()),
    );
    let request = || GetStatusRequest {
        ceremony_hash: ceremony_hash.clone(),
    };

    let status = connect(port, &tls, &tls.coordinator)
        .await
        .get_status(request())
        .await
        .expect("pinned coordinator cert accepted")
        .into_inner();
    assert_eq!(status.operator_id, "0xaaa");
    assert_eq!(status.identifier, 1);
    assert_eq!(status.ceremony_hash, ceremony_hash);

    // Chains to the same CA and completes the TLS handshake, but is not the pinned cert.
    let err = connect(port, &tls, &tls.other)
        .await
        .get_status(request())
        .await
        .expect_err("unpinned client cert rejected");
    assert_eq!(err.code(), Code::PermissionDenied);
    assert_eq!(err.message(), "client_cert_fingerprint_mismatch");
}

#[tokio::test]
async fn coordinator_fingerprint_pin_is_case_and_whitespace_insensitive() {
    install_ring_provider();
    let tmp = tempfile::TempDir::new().unwrap();
    let tls = gen_tls_material();

    let pin = format!(" {} ", tls.coordinator.sha256_hex.to_uppercase());
    let (_server, port, ceremony_hash) = start_server(&tmp.path().join("upper"), &tls, Some(pin));

    connect(port, &tls, &tls.coordinator)
        .await
        .get_status(GetStatusRequest {
            ceremony_hash: ceremony_hash.clone(),
        })
        .await
        .expect("uppercase pin with whitespace accepted");

    let err = connect(port, &tls, &tls.other)
        .await
        .get_status(GetStatusRequest { ceremony_hash })
        .await
        .expect_err("other client rejected");
    assert_eq!(err.message(), "client_cert_fingerprint_mismatch");
}

#[tokio::test]
async fn without_fingerprint_pin_any_ca_signed_client_is_accepted() {
    install_ring_provider();
    let tmp = tempfile::TempDir::new().unwrap();
    let tls = gen_tls_material();

    let (_server, port, ceremony_hash) = start_server(&tmp.path().join("unpinned"), &tls, None);

    connect(port, &tls, &tls.other)
        .await
        .get_status(GetStatusRequest { ceremony_hash })
        .await
        .expect("unpinned server accepts any CA-signed client");
}
