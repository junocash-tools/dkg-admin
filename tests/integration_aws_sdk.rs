//! Hermetic tests of the real AWS SDK request path used by `export-key-package`.
//!
//! The KMS and S3 clients are built from `aws_config::defaults` with no custom HTTP client,
//! so requests go through the SDK's default HTTPS client, SigV4 signing and Smithy
//! serialization. A local HTTP/1.1 stub stands in for AWS: no account or network needed.

use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_sdk_kms::config::{Credentials, Region};
use base64::Engine as _;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use dkg_admin::config::{AdminConfigV1, Network, ValidatedAdminConfig};
use dkg_admin::encrypt::{kms_decrypt, kms_encrypt, AwsKmsProvider};
use dkg_admin::export::{ExportArtifacts, Exporter};
use dkg_admin::roster::{RosterOperatorV1, RosterV1};

const ACCESS_KEY_ID: &str = "AKIDSTUBEXAMPLE";
const REGION: &str = "us-east-1";
const STUB_KMS_PREFIX: &[u8] = b"stubkms:";
const KMS_JSON: &str = "application/x-amz-json-1.1";

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

#[derive(Debug, Clone)]
struct RecordedRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl RecordedRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }

    fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or_default()
    }
}

type RequestLog = Arc<Mutex<Vec<RecordedRequest>>>;

struct StubResponse {
    status: &'static str,
    content_type: Option<&'static str>,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
}

impl StubResponse {
    fn json(body: Value) -> Self {
        Self {
            status: "200 OK",
            content_type: Some(KMS_JSON),
            headers: Vec::new(),
            body: body.to_string().into_bytes(),
        }
    }

    fn bad_request(reason: &str) -> Self {
        Self {
            status: "400 Bad Request",
            content_type: Some(KMS_JSON),
            headers: Vec::new(),
            body: json!({ "__type": "StubError", "message": reason })
                .to_string()
                .into_bytes(),
        }
    }
}

/// Starts the stub on an ephemeral 127.0.0.1 port and returns its endpoint URL.
async fn start_stub() -> (String, RequestLog) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind stub");
    let addr = listener.local_addr().expect("stub addr");
    let log = RequestLog::default();
    let accept_log = log.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve_conn(stream, accept_log.clone()));
        }
    });
    (format!("http://{addr}"), log)
}

async fn serve_conn(mut stream: TcpStream, log: RequestLog) {
    let mut buf = Vec::new();
    while let Some(req) = read_request(&mut stream, &mut buf).await {
        let resp = respond(&req);
        log.lock().unwrap().push(req);

        let mut head = format!(
            "HTTP/1.1 {}\r\ncontent-length: {}\r\nx-amzn-requestid: stub-request\r\n",
            resp.status,
            resp.body.len()
        );
        if let Some(ct) = resp.content_type {
            head.push_str(&format!("content-type: {ct}\r\n"));
        }
        for (name, value) in &resp.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");

        let mut out = head.into_bytes();
        out.extend_from_slice(&resp.body);
        if stream.write_all(&out).await.is_err() {
            return;
        }
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

async fn fill(stream: &mut TcpStream, buf: &mut Vec<u8>) -> bool {
    let mut chunk = [0u8; 8192];
    match stream.read(&mut chunk).await {
        Ok(0) | Err(_) => false,
        Ok(n) => {
            buf.extend_from_slice(&chunk[..n]);
            true
        }
    }
}

/// Decodes a complete chunked body (HTTP `chunked` or `aws-chunked`; chunk extensions and
/// trailers are skipped). Returns the payload and the bytes consumed, or `None` if
/// incomplete.
fn decode_chunked(data: &[u8]) -> Option<(Vec<u8>, usize)> {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let line_end = pos + find(&data[pos..], b"\r\n")?;
        let line = std::str::from_utf8(&data[pos..line_end]).ok()?;
        let size = usize::from_str_radix(line.split(';').next()?.trim(), 16).ok()?;
        pos = line_end + 2;
        if size == 0 {
            loop {
                let end = pos + find(&data[pos..], b"\r\n")?;
                let blank = end == pos;
                pos = end + 2;
                if blank {
                    return Some((out, pos));
                }
            }
        }
        if data.len() < pos + size + 2 {
            return None;
        }
        out.extend_from_slice(&data[pos..pos + size]);
        pos += size + 2;
    }
}

async fn read_request(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Option<RecordedRequest> {
    let head_end = loop {
        if let Some(pos) = find(buf, b"\r\n\r\n") {
            break pos;
        }
        if !fill(stream, buf).await {
            return None;
        }
    };
    let head = String::from_utf8(buf[..head_end].to_vec()).ok()?;
    buf.drain(..head_end + 4);

    let mut lines = head.split("\r\n");
    let mut request_line = lines.next()?.split(' ');
    let method = request_line.next()?.to_string();
    let target = request_line.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        let (name, value) = line.split_once(':')?;
        headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
    }

    if headers
        .get("expect")
        .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
    {
        stream
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .ok()?;
    }

    let mut body = if let Some(len) = headers.get("content-length") {
        let len: usize = len.parse().ok()?;
        while buf.len() < len {
            if !fill(stream, buf).await {
                return None;
            }
        }
        buf.drain(..len).collect()
    } else if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.eq_ignore_ascii_case("chunked"))
    {
        loop {
            if let Some((payload, consumed)) = decode_chunked(buf) {
                buf.drain(..consumed);
                break payload;
            }
            if !fill(stream, buf).await {
                return None;
            }
        }
    } else {
        Vec::new()
    };

    if headers
        .get("content-encoding")
        .is_some_and(|v| v.contains("aws-chunked"))
    {
        body = decode_chunked(&body)?.0;
    }

    Some(RecordedRequest {
        method,
        target,
        headers,
        body,
    })
}

fn b64_field(body: &[u8], field: &str) -> Result<(Value, Vec<u8>), String> {
    let v: Value = serde_json::from_slice(body).map_err(|e| format!("bad json: {e}"))?;
    let raw = v[field]
        .as_str()
        .ok_or_else(|| format!("missing {field}"))?;
    let bytes = B64
        .decode(raw)
        .map_err(|e| format!("bad base64 in {field}: {e}"))?;
    Ok((v, bytes))
}

fn respond(req: &RecordedRequest) -> StubResponse {
    let result = match req.header("x-amz-target") {
        Some("TrentService.Encrypt") => b64_field(&req.body, "Plaintext").map(|(v, pt)| {
            let mut ct = STUB_KMS_PREFIX.to_vec();
            ct.extend_from_slice(&pt);
            StubResponse::json(json!({
                "CiphertextBlob": B64.encode(ct),
                "KeyId": v["KeyId"],
                "EncryptionAlgorithm": "SYMMETRIC_DEFAULT",
            }))
        }),
        Some("TrentService.Decrypt") => {
            b64_field(&req.body, "CiphertextBlob").and_then(|(_, ct)| {
                let pt = ct
                    .strip_prefix(STUB_KMS_PREFIX)
                    .ok_or("ciphertext not from stub")?;
                Ok(StubResponse::json(json!({
                    "Plaintext": B64.encode(pt),
                    "KeyId": "arn:aws:kms:us-east-1:111122223333:key/stub",
                    "EncryptionAlgorithm": "SYMMETRIC_DEFAULT",
                })))
            })
        }
        None if req.method == "PUT" => Ok(StubResponse {
            status: "200 OK",
            content_type: None,
            headers: vec![("etag", "\"stub-etag\"".to_string())],
            body: Vec::new(),
        }),
        other => Err(format!("unexpected request {} {other:?}", req.method)),
    };
    result.unwrap_or_else(|reason| StubResponse::bad_request(&reason))
}

fn install_ring_provider() {
    // Mirrors main.rs: ring is the process default while aws-lc-rs is also linked.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let _ = provider.install_default();
}

async fn sdk_config(endpoint: &str) -> aws_config::SdkConfig {
    aws_config::defaults(aws_config::BehaviorVersion::latest())
        .endpoint_url(endpoint)
        .region(Region::new(REGION))
        .credentials_provider(Credentials::new(
            ACCESS_KEY_ID,
            "stub-secret-access-key",
            None,
            None,
            "static",
        ))
        .load()
        .await
}

async fn within_timeout<F: Future>(fut: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(30), fut)
        .await
        .expect("request timed out")
}

fn assert_sigv4(req: &RecordedRequest, service: &str) {
    let auth = req
        .header("authorization")
        .unwrap_or_else(|| panic!("no authorization header on {} {}", req.method, req.target));
    assert!(
        auth.starts_with(&format!("AWS4-HMAC-SHA256 Credential={ACCESS_KEY_ID}/")),
        "not SigV4: {auth}"
    );
    assert!(
        auth.contains(&format!("/{REGION}/{service}/aws4_request")),
        "wrong scope: {auth}"
    );
    assert!(auth.contains("SignedHeaders=") && auth.contains("Signature="));
    assert!(req.header("x-amz-date").is_some(), "no x-amz-date");
}

fn validated_config() -> ValidatedAdminConfig {
    let operator = |id: &str| RosterOperatorV1 {
        operator_id: id.to_string(),
        grpc_endpoint: None,
        age_recipient: None,
    };
    let roster = RosterV1 {
        roster_version: 1,
        operators: vec![operator("0xbbb"), operator("0xaaa"), operator("0xccc")],
        coordinator_age_recipient: None,
    };
    let roster_hash_hex = roster.roster_hash_hex().unwrap();
    AdminConfigV1 {
        config_version: 1,
        ceremony_id: "6ba7b810-9dad-11d1-80b4-00c04fd430c8".to_string(),
        operator_id: "0xaaa".to_string(),
        identifier: 1,
        threshold: 2,
        max_signers: 3,
        network: Network::Regtest,
        roster,
        roster_hash_hex,
        state_dir: PathBuf::from("state"),
        age_identity_file: None,
        grpc: None,
    }
    .validate()
    .unwrap()
}

#[tokio::test]
async fn aws_kms_provider_roundtrip_over_default_sdk_client() {
    install_ring_provider();
    let (endpoint, log) = start_stub().await;
    let kms = AwsKmsProvider::new(aws_sdk_kms::Client::new(&sdk_config(&endpoint).await));

    let key_id = "arn:aws:kms:us-east-1:111122223333:key/dkg-export";
    let plaintext = b"dkg key package plaintext";
    let mut rng = ChaCha20Rng::from_seed([9u8; 32]);

    let out = within_timeout(kms_encrypt(key_id, plaintext, &kms, &mut rng))
        .await
        .expect("kms_encrypt");
    let dek = out
        .encrypted_data_key
        .strip_prefix(STUB_KMS_PREFIX)
        .expect("CiphertextBlob round-tripped from stub")
        .to_vec();
    assert_eq!(dek.len(), 32);

    let got = within_timeout(kms_decrypt(
        &out.encrypted_data_key,
        &out.nonce,
        &out.ciphertext,
        &kms,
    ))
    .await
    .expect("kms_decrypt");
    assert_eq!(got, plaintext);

    let reqs = log.lock().unwrap().clone();
    assert_eq!(reqs.len(), 2, "requests: {reqs:#?}");

    let enc = &reqs[0];
    assert_eq!(enc.method, "POST");
    assert_eq!(enc.path(), "/");
    assert_eq!(enc.header("x-amz-target"), Some("TrentService.Encrypt"));
    assert_eq!(enc.header("content-type"), Some(KMS_JSON));
    assert_sigv4(enc, "kms");
    let (enc_body, enc_pt) = b64_field(&enc.body, "Plaintext").unwrap();
    assert_eq!(enc_body["KeyId"], key_id);
    assert_eq!(enc_pt, dek);

    let dec = &reqs[1];
    assert_eq!(dec.method, "POST");
    assert_eq!(dec.path(), "/");
    assert_eq!(dec.header("x-amz-target"), Some("TrentService.Decrypt"));
    assert_eq!(dec.header("content-type"), Some(KMS_JSON));
    assert_sigv4(dec, "kms");
    let (_, dec_ct) = b64_field(&dec.body, "CiphertextBlob").unwrap();
    assert_eq!(dec_ct, out.encrypted_data_key);
}

#[tokio::test]
async fn export_to_s3_puts_blob_and_receipt_over_default_sdk_client() {
    install_ring_provider();
    let (endpoint, log) = start_stub().await;
    let sdk = sdk_config(&endpoint).await;
    let s3 = aws_sdk_s3::Client::from_conf(
        aws_sdk_s3::config::Builder::from(&sdk)
            .force_path_style(true)
            .build(),
    );

    let bucket = "dkg-backups";
    let key = "operators/0xaaa/keypackage.json";
    let sse_kms_key_id = "arn:aws:kms:us-east-1:111122223333:key/sse";
    let artifacts = ExportArtifacts {
        blob_bytes: br#"{"envelope_version":"v1","ciphertext_b64":"AAAA"}"#.to_vec(),
        receipt_bytes: br#"{"receipt_version":"v1","keyset_id":"00"}"#.to_vec(),
    };

    within_timeout(Exporter::new(validated_config()).export_to_s3_with_client(
        &s3,
        artifacts.clone(),
        bucket,
        key,
        sse_kms_key_id,
    ))
    .await
    .expect("export_to_s3_with_client");

    let reqs = log.lock().unwrap().clone();
    assert_eq!(reqs.len(), 2, "requests: {reqs:#?}");

    let receipt_key = format!("{key}.KeyImportReceipt.json");
    let expected = [
        (key, &artifacts.blob_bytes),
        (receipt_key.as_str(), &artifacts.receipt_bytes),
    ];
    for (req, (object_key, body)) in reqs.iter().zip(expected) {
        assert_eq!(req.method, "PUT");
        assert_eq!(req.path(), format!("/{bucket}/{object_key}"));
        assert_sigv4(req, "s3");
        assert!(req.header("x-amz-content-sha256").is_some());
        assert_eq!(req.header("x-amz-server-side-encryption"), Some("aws:kms"));
        assert_eq!(
            req.header("x-amz-server-side-encryption-aws-kms-key-id"),
            Some(sse_kms_key_id)
        );
        assert_eq!(&req.body, body);
    }
}
