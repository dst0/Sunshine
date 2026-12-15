use rcgen::generate_simple_self_signed;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::ResolvesClientCert;
use rustls::crypto::{aws_lc_rs, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::sign::{CertifiedKey, SigningKey};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use sds_http_rs::client::{ClientSettings, HttpClientInstance};
use sds_http_rs::ffi::{sds_http_connection_control_release, SdsHttpConnectionControl};
use sds_http_rs::server::{
    peer_address_string, ConnectionControl, ErrorKind, HttpServerInstance, ResponseSenderHandle,
    ServerCallbacks, ServerRequestHeadFfi, ServerSettings,
};
use std::ffi::c_void;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("sds_http_rs_{name}_{}_{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct TempCertPair {
    _dir: PathBuf,
    cert_path: PathBuf,
    key_path: PathBuf,
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
}

fn generate_cert(name: &str, cn: &str) -> TempCertPair {
    let dir = temp_dir(name);
    let cert = generate_simple_self_signed(vec![cn.to_string()]).unwrap();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, &cert_pem).unwrap();
    std::fs::write(&key_path, &key_pem).unwrap();
    TempCertPair {
        _dir: dir,
        cert_path,
        key_path,
        cert_der: cert.cert.der().to_vec(),
        key_der: cert.key_pair.serialize_der(),
    }
}

#[derive(Debug)]
struct AcceptAllServerCerts {
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for AcceptAllServerCerts {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

struct TestServerState {
    bound_port: Mutex<Option<u16>>,
    live_connections: AtomicUsize,
    live_requests: AtomicUsize,
    dispatched_count: AtomicUsize,
    verify_called: AtomicUsize,
    verify_failed_called: AtomicUsize,
    errors: Mutex<Vec<ErrorKind>>,
    allow_client_verify: AtomicBool,
    reject_header_if_body_gt: AtomicUsize,
    delay_response_ms: AtomicUsize,
    abort_response: AtomicBool,
    close_after_response: AtomicBool,
    emit_keep_alive_header: AtomicBool,
    expected_client_der: Mutex<Option<Vec<u8>>>,
    controls: Mutex<Vec<Arc<ConnectionControl>>>,
    authenticate_on_attach: AtomicBool,
    parked: Mutex<Vec<ResponseSenderHandle>>,
}

impl TestServerState {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            bound_port: Mutex::new(None),
            live_connections: AtomicUsize::new(0),
            live_requests: AtomicUsize::new(0),
            dispatched_count: AtomicUsize::new(0),
            verify_called: AtomicUsize::new(0),
            verify_failed_called: AtomicUsize::new(0),
            errors: Mutex::new(Vec::new()),
            allow_client_verify: AtomicBool::new(true),
            reject_header_if_body_gt: AtomicUsize::new(usize::MAX),
            delay_response_ms: AtomicUsize::new(0),
            abort_response: AtomicBool::new(false),
            close_after_response: AtomicBool::new(false),
            emit_keep_alive_header: AtomicBool::new(false),
            expected_client_der: Mutex::new(None),
            controls: Mutex::new(Vec::new()),
            authenticate_on_attach: AtomicBool::new(false),
            parked: Mutex::new(Vec::new()),
        })
    }
}

struct ConnCtx {
    state: Arc<TestServerState>,
}

impl Drop for ConnCtx {
    fn drop(&mut self) {
        self.state.live_connections.fetch_sub(1, Ordering::SeqCst);
    }
}

struct ReqCtx {
    state: Arc<TestServerState>,
    content_length: usize,
    body: Vec<u8>,
    path: String,
}

impl Drop for ReqCtx {
    fn drop(&mut self) {
        self.state.live_requests.fetch_sub(1, Ordering::SeqCst);
    }
}

extern "C" fn attach_control_cb(
    ud: *mut c_void,
    _conn: *mut c_void,
    control: *mut SdsHttpConnectionControl,
) {
    let state = unsafe { &*(ud as *const TestServerState) };
    let shared = unsafe { (&*control).0.clone() };
    if state.authenticate_on_attach.load(Ordering::SeqCst) {
        shared.mark_authenticated();
    }
    state.controls.lock().unwrap().push(shared);
    unsafe { sds_http_connection_control_release(control) };
}

extern "C" fn on_bound_cb(ud: *mut c_void, port: u16) {
    let state = unsafe { &*(ud as *const TestServerState) };
    *state.bound_port.lock().unwrap() = Some(port);
}

extern "C" fn create_conn_cb(
    ud: *mut c_void,
    _conn_id: u64,
    _la: *const u8,
    _la_len: usize,
    _lp: u16,
    _ra: *const u8,
    _ra_len: usize,
    _rp: u16,
) -> *mut c_void {
    let state = unsafe { Arc::from_raw(ud as *const TestServerState) };
    let cloned = state.clone();
    std::mem::forget(state);
    cloned.live_connections.fetch_add(1, Ordering::SeqCst);
    Box::into_raw(Box::new(ConnCtx { state: cloned })) as *mut c_void
}

extern "C" fn drop_conn_cb(_ud: *mut c_void, ptr: *mut c_void) {
    unsafe { drop(Box::from_raw(ptr as *mut ConnCtx)) };
}

extern "C" fn verify_client_cb(
    ud: *mut c_void,
    _conn_id: u64,
    der: *const u8,
    der_len: usize,
) -> bool {
    let state = unsafe { &*(ud as *const TestServerState) };
    state.verify_called.fetch_add(1, Ordering::SeqCst);
    let cert = unsafe { std::slice::from_raw_parts(der, der_len) };
    if let Some(expected) = state.expected_client_der.lock().unwrap().as_ref() {
        if cert != expected.as_slice() {
            return false;
        }
    }
    state.allow_client_verify.load(Ordering::SeqCst)
}

extern "C" fn verify_failed_cb(
    ud: *mut c_void,
    _conn: *mut c_void,
    sender: *mut ResponseSenderHandle,
) {
    let state = unsafe { &*(ud as *const TestServerState) };
    state.verify_failed_called.fetch_add(1, Ordering::SeqCst);
    let body = b"unauthorized";
    let resp = format!(
        "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut wire = resp.into_bytes();
    wire.extend_from_slice(body);
    unsafe { Box::from_raw(sender) }.send(wire, true);
}

extern "C" fn create_req_cb(
    ud: *mut c_void,
    _conn: *mut c_void,
    head: *const ServerRequestHeadFfi,
) -> *mut c_void {
    let state = unsafe { Arc::from_raw(ud as *const TestServerState) };
    let cloned = state.clone();
    std::mem::forget(state);
    cloned.live_requests.fetch_add(1, Ordering::SeqCst);
    let h = unsafe { &*head };
    let path = String::from_utf8_lossy(unsafe { std::slice::from_raw_parts(h.path, h.path_len) })
        .into_owned();
    let hdrs = if h.headers.is_null() || h.header_count == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(h.headers, h.header_count) }
    };
    let mut cl = 0usize;
    for hdr in hdrs {
        let name = unsafe { std::slice::from_raw_parts(hdr.name, hdr.name_len) };
        if name.eq_ignore_ascii_case(b"content-length") {
            let val = unsafe { std::slice::from_raw_parts(hdr.value, hdr.value_len) };
            cl = std::str::from_utf8(val)
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        }
    }
    Box::into_raw(Box::new(ReqCtx {
        state: cloned,
        content_length: cl,
        body: Vec::new(),
        path,
    })) as *mut c_void
}

extern "C" fn drop_req_cb(_ud: *mut c_void, ptr: *mut c_void) {
    unsafe { drop(Box::from_raw(ptr as *mut ReqCtx)) };
}

extern "C" fn on_req_header_cb(ud: *mut c_void, req_ptr: *mut c_void) -> bool {
    let state = unsafe { &*(ud as *const TestServerState) };
    let req = unsafe { &*(req_ptr as *const ReqCtx) };
    req.content_length <= state.reject_header_if_body_gt.load(Ordering::SeqCst)
}

extern "C" fn attach_body_cb(_ud: *mut c_void, req_ptr: *mut c_void, body: *const u8, len: usize) {
    let req = unsafe { &mut *(req_ptr as *mut ReqCtx) };
    if !body.is_null() && len > 0 {
        req.body = unsafe { std::slice::from_raw_parts(body, len) }.to_vec();
    }
}

extern "C" fn dispatch_cb(
    ud: *mut c_void,
    req_ptr: *mut c_void,
    sender: *mut ResponseSenderHandle,
) {
    let state = unsafe { Arc::from_raw(ud as *const TestServerState) };
    let cloned = state.clone();
    std::mem::forget(state);
    cloned.dispatched_count.fetch_add(1, Ordering::SeqCst);

    let req = unsafe { &*(req_ptr as *const ReqCtx) };
    let body_out = if req.path == "/echo" {
        req.body.clone()
    } else {
        b"ok".to_vec()
    };

    let delay = cloned.delay_response_ms.load(Ordering::SeqCst);
    let abort = cloned.abort_response.load(Ordering::SeqCst);
    let close = cloned.close_after_response.load(Ordering::SeqCst);
    let emit_ka = cloned.emit_keep_alive_header.load(Ordering::SeqCst);

    let handle = unsafe { *Box::from_raw(sender) };
    if req.path == "/park" {
        // Park the response like a pairing request waiting for the operator's PIN.
        handle.set_wait_limit_ms(3000);
        cloned.parked.lock().unwrap().push(handle);
        return;
    }
    let build_reply = move || {
        let extra = if emit_ka {
            "Connection: keep-alive\r\n"
        } else {
            ""
        };
        let head = format!(
            "HTTP/1.1 200 OK\r\n{extra}Content-Length: {}\r\n\r\n",
            body_out.len()
        );
        let mut wire = head.into_bytes();
        wire.extend_from_slice(&body_out);
        wire
    };
    if delay > 0 || abort {
        // Send asynchronously from a background thread (matching sds::worker / nvhttp::pin)
        thread::spawn(move || {
            if delay > 0 {
                thread::sleep(Duration::from_millis(delay as u64));
            }
            if abort {
                handle.abort();
                return;
            }
            handle.send(build_reply(), close);
        });
    } else {
        handle.send(build_reply(), close);
    }
}

extern "C" fn on_error_cb(
    ud: *mut c_void,
    _conn: *mut c_void,
    _req: *mut c_void,
    kind: ErrorKind,
    _msg: *const u8,
    _len: usize,
) {
    let state = unsafe { &*(ud as *const TestServerState) };
    state.errors.lock().unwrap().push(kind);
}

struct RunningTestServer {
    state: Arc<TestServerState>,
    port: u16,
    stop_fn: Arc<dyn Fn() + Send + Sync>,
    join_handle: Option<thread::JoinHandle<()>>,
}

impl RunningTestServer {
    fn start(mut settings: ServerSettings, with_verify: bool) -> Self {
        let state = TestServerState::new();
        settings.port = 0;
        let ud = Arc::as_ptr(&state) as usize;

        let callbacks = ServerCallbacks {
            user_data: ud,
            on_bound: Some(on_bound_cb),
            create_connection: create_conn_cb,
            drop_connection: drop_conn_cb,
            on_connection_accepted: None,
            on_verify_client: if with_verify {
                Some(verify_client_cb)
            } else {
                None
            },
            on_verify_failed: if with_verify {
                Some(verify_failed_cb)
            } else {
                None
            },
            on_connection_authenticated: None,
            create_request: create_req_cb,
            drop_request: drop_req_cb,
            on_request_header: Some(on_req_header_cb),
            attach_request_body: attach_body_cb,
            dispatch_request: dispatch_cb,
            on_error: Some(on_error_cb),
            attach_connection_control: Some(attach_control_cb),
        };

        let srv = Arc::new(HttpServerInstance::create(settings, callbacks).unwrap());
        let state_bg = state.clone();
        let srv_run = srv.clone();

        let join_handle = thread::spawn(move || {
            srv_run.run().unwrap();
        });

        let port = loop {
            if let Some(p) = *state_bg.bound_port.lock().unwrap() {
                break p;
            }
            thread::sleep(Duration::from_millis(5));
        };

        let srv_stop = srv.clone();
        let stop_fn = Arc::new(move || {
            srv_stop.stop();
        });

        Self {
            state,
            port,
            stop_fn,
            join_handle: Some(join_handle),
        }
    }

    fn stop(&mut self) {
        if let Some(h) = self.join_handle.take() {
            (self.stop_fn)();
            h.join().unwrap();
        }
    }
}

impl Drop for RunningTestServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn wait_until(pred: impl Fn() -> bool) -> bool {
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(10));
    }
    pred()
}

#[test]
fn pq_tls13_only_rejects_tls12_and_classical_kx() {
    let srv_creds = generate_cert("pq_srv", "localhost");
    let srv = RunningTestServer::start(
        ServerSettings {
            port: 0,
            thread_pool_size: 2,
            timeout_request_secs: 5,
            timeout_content_secs: 5,
            max_request_streambuf_size: 64 * 1024,
            max_request_header_size: 64 * 1024,
            address: "127.0.0.1".into(),
            reuse_address: true,
            is_https: true,
            cert_file: Some(srv_creds.cert_path.to_string_lossy().into_owned()),
            key_file: Some(srv_creds.key_path.to_string_lossy().into_owned()),
            verify_file: None,
            allow_unverified_pairing_path: false,
            require_client_cert: false,
            timeout_handshake_ms: 0,
            pre_auth_lifetime_ms: 0,
        },
        false,
    );

    // 1. Hardened PQ client succeeds and negotiates X25519MLKEM768 over TLS 1.3.
    let client = HttpClientInstance::create(ClientSettings {
        host: "127.0.0.1".into(),
        port: srv.port,
        default_port: 443,
        is_https: true,
        verify_certificate: false,
        cert_file: None,
        key_file: None,
        verify_file: None,
    })
    .unwrap();
    let resp = client
        .request("GET", "/hello", &[], &[], 5, 5, 1024 * 1024)
        .unwrap();
    assert_eq!(resp.status_code, "200 OK");
    assert_eq!(resp.body, b"ok");

    let rt = tokio::runtime::Runtime::new().unwrap();

    // 2. Raw TLS 1.2-only ClientHello (no supported_versions TLS 1.3 extension) MUST fail handshake.
    let tls12_reply = rt.block_on(async {
        let mut tcp = TcpStream::connect(("127.0.0.1", srv.port)).await.unwrap();
        // Handshake ClientHello body: TLS 1.2 (0x0303), 32-byte zero random,
        // 0-byte session_id, 2 cipher suites (0xc02f, 0xc02b), null compression, no extensions.
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x11; 32]);
        body.push(0x00); // session_id_len = 0
        body.extend_from_slice(&[0x00, 0x04, 0xc0, 0x2f, 0xc0, 0x2b]);
        body.extend_from_slice(&[0x01, 0x00]); // compression methods: [null]
        body.extend_from_slice(&[0x00, 0x00]); // extensions_len = 0

        let hs_len = (body.len() as u32).to_be_bytes();
        let rec_len = ((body.len() + 4) as u16).to_be_bytes();
        let mut record = vec![
            0x16, 0x03, 0x01, rec_len[0], rec_len[1], 0x01, hs_len[1], hs_len[2], hs_len[3],
        ];
        record.extend_from_slice(&body);

        tcp.write_all(&record).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut out = Vec::new();
            let mut tmp = [0u8; 64];
            while let Ok(k) = tcp.read(&mut tmp).await {
                if k == 0 {
                    break;
                }
                out.extend_from_slice(&tmp[..k]);
            }
            out
        })
        .await
        .expect("server must respond or close promptly on TLS 1.2 ClientHello")
    });
    assert!(
        tls12_reply.is_empty()
            || (tls12_reply.len() >= 7 && tls12_reply[0] == 0x15 && tls12_reply[5] == 0x02),
        "TLS 1.2 ClientHello must fail with fatal TLS alert or immediate close, got: {:02x?}",
        tls12_reply
    );

    // 3. Classical TLS 1.3 client (X25519 + secp256r1 only, NO X25519MLKEM768) MUST fail handshake.
    let mut classical_provider = aws_lc_rs::default_provider();
    classical_provider.kx_groups =
        vec![aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1];
    let classical_cfg = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(classical_provider.clone()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAllServerCerts {
                algs: classical_provider.signature_verification_algorithms,
            }))
            .with_no_client_auth(),
    );
    let classical_res = rt.block_on(async {
        let tcp = TcpStream::connect(("127.0.0.1", srv.port)).await.unwrap();
        TlsConnector::from(classical_cfg)
            .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
            .await
    });
    assert!(
        classical_res.is_err(),
        "Classical-only TLS 1.3 client must be rejected"
    );

    // 4. Verify PQ client explicitly confirms negotiated KX group is X25519MLKEM768.
    let mut pq_provider = aws_lc_rs::default_provider();
    pq_provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    let pq_cfg = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(pq_provider.clone()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAllServerCerts {
                algs: pq_provider.signature_verification_algorithms,
            }))
            .with_no_client_auth(),
    );
    let pq_stream = rt
        .block_on(async {
            let tcp = TcpStream::connect(("127.0.0.1", srv.port)).await.unwrap();
            TlsConnector::from(pq_cfg)
                .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
                .await
        })
        .unwrap();
    assert_eq!(
        pq_stream
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name(),
        rustls::NamedGroup::X25519MLKEM768
    );
    assert_eq!(
        pq_stream
            .get_ref()
            .1
            .negotiated_cipher_suite()
            .unwrap()
            .suite(),
        rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
    );

    // 5. Verify CNSA 2.0 MLKEM1024 + TLS13_AES_256_GCM_SHA384 succeeds.
    let mut mlkem1024_provider = aws_lc_rs::default_provider();
    mlkem1024_provider.kx_groups = vec![aws_lc_rs::kx_group::MLKEM1024];
    mlkem1024_provider.cipher_suites = vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384];
    let mlkem1024_cfg = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(mlkem1024_provider.clone()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAllServerCerts {
                algs: mlkem1024_provider.signature_verification_algorithms,
            }))
            .with_no_client_auth(),
    );
    let mlkem1024_stream = rt
        .block_on(async {
            let tcp = TcpStream::connect(("127.0.0.1", srv.port)).await.unwrap();
            TlsConnector::from(mlkem1024_cfg)
                .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
                .await
        })
        .unwrap();
    assert_eq!(
        mlkem1024_stream
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name(),
        rustls::NamedGroup::MLKEM1024
    );
    assert_eq!(
        mlkem1024_stream
            .get_ref()
            .1
            .negotiated_cipher_suite()
            .unwrap()
            .suite(),
        rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
    );

    // 6. Downgrade rejection: TLS 1.3 client offering only AES-128-GCM-SHA256 / ChaCha20 MUST fail.
    let mut weak_cipher_provider = aws_lc_rs::default_provider();
    weak_cipher_provider.kx_groups = vec![
        aws_lc_rs::kx_group::MLKEM1024,
        aws_lc_rs::kx_group::X25519MLKEM768,
    ];
    weak_cipher_provider.cipher_suites = vec![
        aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
        aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    let weak_cfg = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(weak_cipher_provider.clone()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAllServerCerts {
                algs: weak_cipher_provider.signature_verification_algorithms,
            }))
            .with_no_client_auth(),
    );
    let weak_res = rt.block_on(async {
        let tcp = TcpStream::connect(("127.0.0.1", srv.port)).await.unwrap();
        TlsConnector::from(weak_cfg)
            .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
            .await
    });
    assert!(
        weak_res.is_err(),
        "Non-CNSA-2.0 TLS 1.3 cipher suites (AES-128-GCM / ChaCha20) must be rejected"
    );
}

#[derive(Debug)]
struct MismatchedKeyClientResolver {
    cert: CertificateDer<'static>,
    wrong_key: Arc<dyn SigningKey>,
}

impl ResolvesClientCert for MismatchedKeyClientResolver {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(Arc::new(CertifiedKey::new(
            vec![self.cert.clone()],
            self.wrong_key.clone(),
        )))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

#[test]
fn mtls_rejects_missing_cert_mismatched_signature_and_calls_verify_failed() {
    let srv_creds = generate_cert("mtls_srv", "localhost");
    let client_ok = generate_cert("mtls_cli_ok", "client-ok");
    let client_bad = generate_cert("mtls_cli_bad", "client-bad");

    let srv = RunningTestServer::start(
        ServerSettings {
            port: 0,
            thread_pool_size: 2,
            timeout_request_secs: 5,
            timeout_content_secs: 5,
            max_request_streambuf_size: 64 * 1024,
            max_request_header_size: 64 * 1024,
            address: "127.0.0.1".into(),
            reuse_address: true,
            is_https: true,
            cert_file: Some(srv_creds.cert_path.to_string_lossy().into_owned()),
            key_file: Some(srv_creds.key_path.to_string_lossy().into_owned()),
            verify_file: None,
            allow_unverified_pairing_path: false,
            require_client_cert: true,
            timeout_handshake_ms: 0,
            pre_auth_lifetime_ms: 0,
        },
        true,
    );
    *srv.state.expected_client_der.lock().unwrap() = Some(client_ok.cert_der.clone());

    // 1. Missing client certificate is rejected at TLS handshake (verify callback never reached).
    let anon = HttpClientInstance::create(ClientSettings {
        host: "127.0.0.1".into(),
        port: srv.port,
        default_port: 443,
        is_https: true,
        verify_certificate: false,
        cert_file: None,
        key_file: None,
        verify_file: None,
    })
    .unwrap();
    let anon_res = anon.request("GET", "/test", &[], &[], 5, 5, 1024 * 1024);
    assert!(anon_res.is_err());
    assert_eq!(srv.state.verify_called.load(Ordering::SeqCst), 0);

    // 2. Forged client presenting client_ok's cert but signing CertificateVerify with client_bad's key!
    let mut pq_provider = aws_lc_rs::default_provider();
    pq_provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    let wrong_key = pq_provider
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(client_bad.key_der.clone().into()))
        .unwrap();
    let resolver = Arc::new(MismatchedKeyClientResolver {
        cert: CertificateDer::from(client_ok.cert_der.clone()),
        wrong_key,
    });
    let forged_cfg = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(pq_provider.clone()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAllServerCerts {
                algs: pq_provider.signature_verification_algorithms,
            }))
            .with_client_cert_resolver(resolver),
    );
    let rt = tokio::runtime::Runtime::new().unwrap();
    let forged_res = rt.block_on(async {
        let tcp = TcpStream::connect(("127.0.0.1", srv.port)).await.unwrap();
        let mut tls = TlsConnector::from(forged_cfg)
            .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
            .await?;
        tls.write_all(b"GET /test HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await?;
        tls.flush().await?;
        let mut buf = [0u8; 64];
        tls.read(&mut buf).await
    });
    assert!(
        forged_res.is_err(),
        "Mismatched CertificateVerify signature MUST fail TLS handshake"
    );
    assert_eq!(srv.state.verify_called.load(Ordering::SeqCst), 0);

    // 3. Unpaired valid client cert completes TLS handshake, hits verify callback, triggers on_verify_failed 401 and closes.
    let bad_cli = HttpClientInstance::create(ClientSettings {
        host: "127.0.0.1".into(),
        port: srv.port,
        default_port: 443,
        is_https: true,
        verify_certificate: false,
        cert_file: Some(client_bad.cert_path.to_string_lossy().into_owned()),
        key_file: Some(client_bad.key_path.to_string_lossy().into_owned()),
        verify_file: None,
    })
    .unwrap();
    let bad_resp = bad_cli
        .request("GET", "/test", &[], &[], 5, 5, 1024 * 1024)
        .unwrap();
    assert_eq!(bad_resp.status_code, "401 Unauthorized");
    assert_eq!(bad_resp.body, b"unauthorized");
    assert_eq!(srv.state.verify_failed_called.load(Ordering::SeqCst), 1);
    assert_eq!(srv.state.dispatched_count.load(Ordering::SeqCst), 0);

    // 4. Paired client cert succeeds end-to-end.
    let ok_cli = HttpClientInstance::create(ClientSettings {
        host: "127.0.0.1".into(),
        port: srv.port,
        default_port: 443,
        is_https: true,
        verify_certificate: false,
        cert_file: Some(client_ok.cert_path.to_string_lossy().into_owned()),
        key_file: Some(client_ok.key_path.to_string_lossy().into_owned()),
        verify_file: None,
    })
    .unwrap();
    let ok_resp = ok_cli
        .request("GET", "/test", &[], &[], 5, 5, 1024 * 1024)
        .unwrap();
    assert_eq!(ok_resp.status_code, "200 OK");
    assert_eq!(srv.state.dispatched_count.load(Ordering::SeqCst), 1);
    drop(ok_cli);
    assert!(wait_until(|| srv
        .state
        .live_connections
        .load(Ordering::SeqCst)
        == 0));
}

#[test]
fn http_framing_smuggling_timeout_and_lifecycle() {
    let mut srv = RunningTestServer::start(
        ServerSettings {
            port: 0,
            thread_pool_size: 2,
            timeout_request_secs: 2,
            timeout_content_secs: 1,
            max_request_streambuf_size: 4096,
            max_request_header_size: 1024,
            address: "127.0.0.1".into(),
            reuse_address: true,
            is_https: false,
            cert_file: None,
            key_file: None,
            verify_file: None,
            allow_unverified_pairing_path: false,
            require_client_cert: false,
            timeout_handshake_ms: 0,
            pre_auth_lifetime_ms: 0,
        },
        false,
    );

    // Reject malformed heads / Transfer-Encoding / duplicate CL / oversized header without dispatch
    let bad_payloads: &[&[u8]] = &[
        b"GET /x HTTP/1.1\nHost: a\r\n\r\n",
        b"GET /\0 HTTP/1.1\r\nHost: a\r\n\r\n",
        b"GET /x HTTP/1.1\r\nHost: a\r\n folded\r\n\r\n",
        b"GET /x HTTP/1.1\r\nBad Name: 1\r\n\r\n",
        b"POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\na",
        b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: +1\r\n\r\na",
        b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 5000\r\n\r\n",
    ];
    for payload in bad_payloads {
        let mut s = std::net::TcpStream::connect(("127.0.0.1", srv.port)).unwrap();
        let _ = s.write_all(payload);
        let mut buf = [0u8; 64];
        let n = std::io::Read::read(&mut s, &mut buf).unwrap_or(0);
        assert_eq!(
            n,
            0,
            "expected immediate close without body for {:?}",
            String::from_utf8_lossy(payload)
        );
    }
    assert_eq!(srv.state.dispatched_count.load(Ordering::SeqCst), 0);

    // Oversized header (> 1024 bytes) closes immediately
    {
        let mut s = std::net::TcpStream::connect(("127.0.0.1", srv.port)).unwrap();
        let big = format!("GET /x HTTP/1.1\r\nX-Pad: {}\r\n\r\n", "a".repeat(2048));
        let _ = s.write_all(big.as_bytes());
        let mut buf = [0u8; 64];
        let n = std::io::Read::read(&mut s, &mut buf).unwrap_or(0);
        assert_eq!(n, 0);
    }

    // on_request_header rejects before body is read
    srv.state
        .reject_header_if_body_gt
        .store(100, Ordering::SeqCst);
    {
        let mut s = std::net::TcpStream::connect(("127.0.0.1", srv.port)).unwrap();
        s.write_all(b"POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 200\r\n\r\n")
            .unwrap();
        let mut buf = [0u8; 64];
        let n = std::io::Read::read(&mut s, &mut buf).unwrap_or(0);
        assert_eq!(n, 0);
    }
    srv.state
        .reject_header_if_body_gt
        .store(usize::MAX, Ordering::SeqCst);
    assert_eq!(srv.state.dispatched_count.load(Ordering::SeqCst), 0);

    // timeout_content fires on stalled partial body and drops request lease
    {
        let mut s = std::net::TcpStream::connect(("127.0.0.1", srv.port)).unwrap();
        s.write_all(b"POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 500\r\n\r\nhi")
            .unwrap();
        let mut buf = [0u8; 64];
        let n = std::io::Read::read(&mut s, &mut buf).unwrap_or(0);
        assert_eq!(n, 0);
    }
    assert!(wait_until(|| srv
        .state
        .live_requests
        .load(Ordering::SeqCst)
        == 0));

    // Keep-alive multiple requests + async background reply releases per-request lease every cycle
    srv.state.delay_response_ms.store(30, Ordering::SeqCst);
    let client = HttpClientInstance::create(ClientSettings {
        host: "127.0.0.1".into(),
        port: srv.port,
        default_port: 80,
        is_https: false,
        verify_certificate: false,
        cert_file: None,
        key_file: None,
        verify_file: None,
    })
    .unwrap();
    for i in 0..3 {
        let payload = format!("msg-{i}");
        let r = client
            .request("POST", "/echo", &[], payload.as_bytes(), 5, 5, 1024 * 1024)
            .unwrap();
        assert_eq!(r.status_code, "200 OK");
        assert_eq!(r.body, payload.as_bytes());
        assert!(wait_until(|| srv
            .state
            .live_requests
            .load(Ordering::SeqCst)
            == 0));
        assert_eq!(srv.state.live_connections.load(Ordering::SeqCst), 1);
    }

    // Response::abort() closes cleanly without hanging
    srv.state.delay_response_ms.store(0, Ordering::SeqCst);
    srv.state.abort_response.store(true, Ordering::SeqCst);
    assert!(client
        .request("GET", "/abort", &[], &[], 5, 5, 1024 * 1024)
        .is_err());
    assert!(wait_until(|| srv
        .state
        .live_requests
        .load(Ordering::SeqCst)
        == 0));
    assert!(wait_until(|| srv
        .state
        .live_connections
        .load(Ordering::SeqCst)
        == 0));

    // close_connection_after_response injects Connection: close and drops socket
    srv.state.abort_response.store(false, Ordering::SeqCst);
    srv.state.close_after_response.store(true, Ordering::SeqCst);
    let r_close = client
        .request("GET", "/close", &[], &[], 5, 5, 1024 * 1024)
        .unwrap();
    assert_eq!(r_close.status_code, "200 OK");
    assert!(r_close
        .headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("connection") && v.eq_ignore_ascii_case("close")));
    assert!(wait_until(|| srv
        .state
        .live_connections
        .load(Ordering::SeqCst)
        == 0));

    drop(client);
    srv.stop();
    assert_eq!(srv.state.live_connections.load(Ordering::SeqCst), 0);
    assert_eq!(srv.state.live_requests.load(Ordering::SeqCst), 0);
}

#[test]
fn slowloris_header_drip_times_out_within_single_deadline() {
    let mut srv = RunningTestServer::start(
        ServerSettings {
            port: 0,
            thread_pool_size: 2,
            timeout_request_secs: 1,
            timeout_content_secs: 1,
            max_request_streambuf_size: 4096,
            max_request_header_size: 1024,
            address: "127.0.0.1".into(),
            reuse_address: true,
            is_https: false,
            cert_file: None,
            key_file: None,
            verify_file: None,
            allow_unverified_pairing_path: false,
            require_client_cert: false,
            timeout_handshake_ms: 0,
            pre_auth_lifetime_ms: 0,
        },
        false,
    );

    let start = std::time::Instant::now();
    let mut sock = std::net::TcpStream::connect(("127.0.0.1", srv.port)).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    // Drip bytes slower than total completion within 1s, faster than 1s per-read
    let msg = b"GET /slow HTTP/1.1\r\nHost: localhost\r\n";
    let mut i = 0;
    while start.elapsed() < Duration::from_secs(3) {
        let byte = if i < msg.len() { msg[i] } else { b'X' };
        i += 1;
        if sock.write_all(&[byte]).is_err() {
            break;
        }
        let mut buf = [0u8; 8];
        sock.set_nonblocking(true).unwrap();
        match std::io::Read::read(&mut sock, &mut buf) {
            Ok(0) => break,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => break,
            Ok(_) => {}
        }
        sock.set_nonblocking(false).unwrap();
        thread::sleep(Duration::from_millis(250));
    }
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "slowloris drip must time out promptly"
    );
    assert!(wait_until(|| srv
        .state
        .errors
        .lock()
        .unwrap()
        .contains(&ErrorKind::TimedOut)));
    assert_eq!(srv.state.dispatched_count.load(Ordering::SeqCst), 0);
    srv.stop();
}

/// Blocks until the peer closes `sock` (EOF or reset) or `limit` elapses; returns the wait.
fn wait_for_peer_close(sock: &mut std::net::TcpStream, limit: Duration) -> Option<Duration> {
    let start = std::time::Instant::now();
    sock.set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let mut buf = [0u8; 256];
    while start.elapsed() < limit {
        match std::io::Read::read(sock, &mut buf) {
            Ok(0) => return Some(start.elapsed()),
            Ok(_) => {}
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(_) => return Some(start.elapsed()),
        }
    }
    None
}

#[test]
fn silent_sockets_are_closed_by_the_handshake_and_first_byte_deadline() {
    let srv_creds = generate_cert("hs_deadline_srv", "localhost");
    let settings = |is_https: bool| ServerSettings {
        port: 0,
        thread_pool_size: 2,
        timeout_request_secs: 5,
        timeout_content_secs: 5,
        max_request_streambuf_size: 4096,
        max_request_header_size: 4096,
        address: "127.0.0.1".into(),
        reuse_address: true,
        is_https,
        cert_file: is_https.then(|| srv_creds.cert_path.to_string_lossy().into_owned()),
        key_file: is_https.then(|| srv_creds.key_path.to_string_lossy().into_owned()),
        verify_file: None,
        allow_unverified_pairing_path: false,
        require_client_cert: false,
        timeout_handshake_ms: 300,
        pre_auth_lifetime_ms: 0,
    };

    // Plain HTTP: a socket that never sends its first byte is closed after ~300 ms, well
    // before the 5 s request timeout that used to bound it.
    let mut plain = RunningTestServer::start(settings(false), false);
    let mut silent = std::net::TcpStream::connect(("127.0.0.1", plain.port)).unwrap();
    let waited = wait_for_peer_close(&mut silent, Duration::from_secs(4))
        .expect("silent plain socket stays open");
    assert!(waited < Duration::from_secs(2), "closed after {waited:?}");
    assert!(wait_until(|| plain
        .state
        .errors
        .lock()
        .unwrap()
        .contains(&ErrorKind::TimedOut)));
    assert_eq!(plain.state.dispatched_count.load(Ordering::SeqCst), 0);

    // The deadline only covers the first request: an idle keep-alive gap longer than it is fine.
    let mut keep_alive = std::net::TcpStream::connect(("127.0.0.1", plain.port)).unwrap();
    keep_alive
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut buf = [0u8; 256];
    for _ in 0..2 {
        keep_alive
            .write_all(b"GET /a HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let n = std::io::Read::read(&mut keep_alive, &mut buf).unwrap();
        assert!(buf[..n].starts_with(b"HTTP/1.1 200"));
        thread::sleep(Duration::from_millis(700));
    }
    assert_eq!(plain.state.dispatched_count.load(Ordering::SeqCst), 2);
    plain.stop();

    // HTTPS: a TCP peer that never sends a ClientHello is dropped by the handshake deadline.
    let mut tls = RunningTestServer::start(settings(true), false);
    let mut no_hello = std::net::TcpStream::connect(("127.0.0.1", tls.port)).unwrap();
    let waited = wait_for_peer_close(&mut no_hello, Duration::from_secs(4))
        .expect("silent TLS socket stays open");
    assert!(waited < Duration::from_secs(2), "closed after {waited:?}");
    assert!(wait_until(|| tls
        .state
        .live_connections
        .load(Ordering::SeqCst)
        == 0));
    assert_eq!(tls.state.dispatched_count.load(Ordering::SeqCst), 0);
    tls.stop();
}

/// Sends `GET /a` on a keep-alive connection every `gap` until the server closes it or `limit`
/// elapses; returns the number of responses and whether the server closed the connection.
fn keep_alive_until_closed(port: u16, gap: Duration, limit: Duration) -> (usize, bool) {
    let mut sock = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let start = std::time::Instant::now();
    let mut answered = 0;
    let mut buf = [0u8; 512];
    while start.elapsed() < limit {
        if sock
            .write_all(b"GET /a HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .is_err()
        {
            return (answered, true);
        }
        match std::io::Read::read(&mut sock, &mut buf) {
            Ok(0) | Err(_) => return (answered, true),
            Ok(_) => answered += 1,
        }
        thread::sleep(gap);
    }
    (answered, false)
}

#[test]
fn unauthenticated_connections_hit_the_lifetime_cap_and_can_be_evicted() {
    let mut srv = RunningTestServer::start(
        ServerSettings {
            port: 0,
            thread_pool_size: 2,
            timeout_request_secs: 5,
            timeout_content_secs: 5,
            max_request_streambuf_size: 4096,
            max_request_header_size: 4096,
            address: "127.0.0.1".into(),
            reuse_address: true,
            is_https: false,
            cert_file: None,
            key_file: None,
            verify_file: None,
            allow_unverified_pairing_path: false,
            require_client_cert: false,
            timeout_handshake_ms: 0,
            pre_auth_lifetime_ms: 600,
        },
        false,
    );

    // Keep-alive requests do not extend an unauthenticated connection past its lifetime.
    let start = std::time::Instant::now();
    let (answered, closed) =
        keep_alive_until_closed(srv.port, Duration::from_millis(150), Duration::from_secs(4));
    assert!(
        closed,
        "an unauthenticated keep-alive holder must be closed"
    );
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "closed after {:?}",
        start.elapsed()
    );
    assert!((1..=6).contains(&answered), "{answered} responses");
    assert!(wait_until(|| srv
        .state
        .errors
        .lock()
        .unwrap()
        .contains(&ErrorKind::TimedOut)));

    // Once the embedder marks it authenticated, the cap no longer applies.
    srv.state
        .authenticate_on_attach
        .store(true, Ordering::SeqCst);
    let (answered, closed) = keep_alive_until_closed(
        srv.port,
        Duration::from_millis(150),
        Duration::from_millis(1500),
    );
    assert!(!closed, "an authenticated connection keeps its keep-alive");
    assert!(answered >= 6, "{answered} responses");
    srv.state
        .authenticate_on_attach
        .store(false, Ordering::SeqCst);

    // Admission control can evict a connection at any time through its control handle.
    let mut victim = std::net::TcpStream::connect(("127.0.0.1", srv.port)).unwrap();
    assert!(wait_until(|| srv.state.controls.lock().unwrap().len() == 3));
    let control = srv.state.controls.lock().unwrap().last().unwrap().clone();
    assert!(!control.is_closed());
    let start = std::time::Instant::now();
    control.close();
    let waited = wait_for_peer_close(&mut victim, Duration::from_secs(3))
        .expect("evicted socket stays open");
    assert!(
        waited < Duration::from_secs(1),
        "closed after {waited:?} (started {:?} ago)",
        start.elapsed()
    );
    assert!(wait_until(|| srv
        .state
        .live_connections
        .load(Ordering::SeqCst)
        == 0));
    srv.stop();
}

#[test]
fn parked_responses_outlive_the_content_timeout_and_die_with_their_client() {
    let srv_creds = generate_cert("park_srv", "localhost");
    let settings = |is_https: bool| ServerSettings {
        port: 0,
        thread_pool_size: 2,
        timeout_request_secs: 5,
        timeout_content_secs: 1,
        max_request_streambuf_size: 4096,
        max_request_header_size: 4096,
        address: "127.0.0.1".into(),
        reuse_address: true,
        is_https,
        cert_file: is_https.then(|| srv_creds.cert_path.to_string_lossy().into_owned()),
        key_file: is_https.then(|| srv_creds.key_path.to_string_lossy().into_owned()),
        verify_file: None,
        allow_unverified_pairing_path: false,
        require_client_cert: false,
        timeout_handshake_ms: 0,
        pre_auth_lifetime_ms: 0,
    };
    let mut srv = RunningTestServer::start(settings(false), false);

    // A parked response may take longer than timeout_content, and its connection counts as busy.
    let mut client = std::net::TcpStream::connect(("127.0.0.1", srv.port)).unwrap();
    client
        .write_all(b"GET /park HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    assert!(wait_until(|| srv.state.parked.lock().unwrap().len() == 1));
    let control = srv.state.controls.lock().unwrap().last().unwrap().clone();
    assert!(
        control.is_busy(),
        "a request waiting for its response is in flight"
    );
    thread::sleep(Duration::from_millis(1600));
    let parked = srv.state.parked.lock().unwrap().pop().unwrap();
    parked.send(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
        false,
    );
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut buf = [0u8; 256];
    let n = std::io::Read::read(&mut client, &mut buf).unwrap();
    assert!(
        buf[..n].starts_with(b"HTTP/1.1 200"),
        "{:?}",
        String::from_utf8_lossy(&buf[..n])
    );
    assert!(
        wait_until(|| !control.is_busy()),
        "an idle keep-alive connection is not busy"
    );
    drop(client);
    assert!(wait_until(|| srv
        .state
        .live_connections
        .load(Ordering::SeqCst)
        == 0));

    // A client that goes away while its response is parked releases the connection at once.
    let mut gone = std::net::TcpStream::connect(("127.0.0.1", srv.port)).unwrap();
    gone.write_all(b"GET /park HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    assert!(wait_until(|| srv.state.parked.lock().unwrap().len() == 1));
    let start = std::time::Instant::now();
    drop(gone);
    assert!(wait_until(|| srv
        .state
        .live_connections
        .load(Ordering::SeqCst)
        == 0));
    assert!(
        start.elapsed() < Duration::from_millis(900),
        "released after {:?}",
        start.elapsed()
    );
    assert!(srv.state.errors.lock().unwrap().contains(&ErrorKind::Eof));
    srv.state.parked.lock().unwrap().clear();

    // Writing the response is not protected either: a client that stops reading stays evictable.
    let mut slow_reader = std::net::TcpStream::connect(("127.0.0.1", srv.port)).unwrap();
    slow_reader
        .write_all(b"GET /park HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    assert!(wait_until(|| srv.state.parked.lock().unwrap().len() == 1));
    let control = srv.state.controls.lock().unwrap().last().unwrap().clone();
    assert!(control.is_busy(), "a parked response is protected");
    let mut big = b"HTTP/1.1 200 OK\r\nContent-Length: 16777216\r\n\r\n".to_vec();
    big.resize(big.len() + 16 * 1024 * 1024, b'x');
    srv.state
        .parked
        .lock()
        .unwrap()
        .pop()
        .unwrap()
        .send(big, false);
    thread::sleep(Duration::from_millis(300));
    assert!(
        !control.is_busy(),
        "a response being written (to a peer that does not read) is not protected"
    );
    drop(slow_reader);

    // A client still sending its request is not busy: stalling the body keeps it evictable.
    let before = srv.state.controls.lock().unwrap().len();
    let mut slow = std::net::TcpStream::connect(("127.0.0.1", srv.port)).unwrap();
    slow.write_all(b"POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\nab")
        .unwrap();
    assert!(wait_until(
        || srv.state.controls.lock().unwrap().len() > before
    ));
    let control = srv.state.controls.lock().unwrap().last().unwrap().clone();
    thread::sleep(Duration::from_millis(150));
    assert!(
        !control.is_busy(),
        "a request still being received is not in flight"
    );
    drop(slow);
    srv.stop();

    // A TLS handshake is never busy, not even once its bytes start arriving: one byte would
    // otherwise protect a socket for the whole handshake deadline.
    let mut tls = RunningTestServer::start(settings(true), false);
    let mut stalled = std::net::TcpStream::connect(("127.0.0.1", tls.port)).unwrap();
    assert!(wait_until(|| !tls
        .state
        .controls
        .lock()
        .unwrap()
        .is_empty()));
    let control = tls.state.controls.lock().unwrap().last().unwrap().clone();
    stalled.write_all(&[0x16, 0x03, 0x01]).unwrap();
    thread::sleep(Duration::from_millis(150));
    assert!(!control.is_busy(), "a stalled handshake stays evictable");
    drop(stalled);
    tls.stop();
}

#[test]
fn rfc9112_host_header_enforcement_and_connection_close_rewrite() {
    let mut srv = RunningTestServer::start(
        ServerSettings {
            port: 0,
            thread_pool_size: 2,
            timeout_request_secs: 2,
            timeout_content_secs: 2,
            max_request_streambuf_size: 4096,
            max_request_header_size: 1024,
            address: "127.0.0.1".into(),
            reuse_address: true,
            is_https: false,
            cert_file: None,
            key_file: None,
            verify_file: None,
            allow_unverified_pairing_path: false,
            require_client_cert: false,
            timeout_handshake_ms: 0,
            pre_auth_lifetime_ms: 0,
        },
        false,
    );

    for bad in [
        &b"GET /x HTTP/1.1\r\n\r\n"[..],
        &b"GET /x HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"[..],
        &b"GET /x HTTP/1.1\r\nHost: bad host\r\n\r\n"[..],
    ] {
        let mut s = std::net::TcpStream::connect(("127.0.0.1", srv.port)).unwrap();
        s.write_all(bad).unwrap();
        let mut buf = [0u8; 64];
        let n = std::io::Read::read(&mut s, &mut buf).unwrap_or(0);
        assert_eq!(n, 0);
    }
    assert_eq!(srv.state.dispatched_count.load(Ordering::SeqCst), 0);

    // HTTP/1.0 without Host succeeds
    {
        let mut s = std::net::TcpStream::connect(("127.0.0.1", srv.port)).unwrap();
        s.write_all(b"GET /ok HTTP/1.0\r\n\r\n").unwrap();
        let mut raw = String::new();
        std::io::Read::read_to_string(&mut s, &mut raw).unwrap();
        assert!(raw.starts_with("HTTP/1.1 200 OK"));
        assert!(raw.ends_with("ok"));
    }

    // Handler emitting Connection: keep-alive with close_connection=true must rewrite to Connection: close
    srv.state
        .emit_keep_alive_header
        .store(true, Ordering::SeqCst);
    srv.state.close_after_response.store(true, Ordering::SeqCst);
    let client = HttpClientInstance::create(ClientSettings {
        host: "127.0.0.1".into(),
        port: srv.port,
        default_port: 80,
        is_https: false,
        verify_certificate: false,
        cert_file: None,
        key_file: None,
        verify_file: None,
    })
    .unwrap();
    let resp = client
        .request("GET", "/rewrite", &[], &[], 5, 5, 1024 * 1024)
        .unwrap();
    assert_eq!(resp.status_code, "200 OK");
    assert!(resp
        .headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("connection") && v.eq_ignore_ascii_case("close")));
    assert!(!resp.headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("connection") && v.to_ascii_lowercase().contains("keep-alive")
    }));
    assert!(wait_until(|| srv
        .state
        .live_connections
        .load(Ordering::SeqCst)
        == 0));
    srv.stop();
}

#[test]
fn client_default_port_crlf_rejection_and_response_smuggling_rejection() {
    let mut srv = RunningTestServer::start(
        ServerSettings {
            port: 0,
            thread_pool_size: 2,
            timeout_request_secs: 2,
            timeout_content_secs: 2,
            max_request_streambuf_size: 4096,
            max_request_header_size: 1024,
            address: "127.0.0.1".into(),
            reuse_address: true,
            is_https: false,
            cert_file: None,
            key_file: None,
            verify_file: None,
            allow_unverified_pairing_path: false,
            require_client_cert: false,
            timeout_handshake_ms: 0,
            pre_auth_lifetime_ms: 0,
        },
        false,
    );

    // 1. port == 0 falls back to default_port
    let cli = HttpClientInstance::create(ClientSettings {
        host: "127.0.0.1".into(),
        port: 0,
        default_port: srv.port,
        is_https: false,
        verify_certificate: false,
        cert_file: None,
        key_file: None,
        verify_file: None,
    })
    .unwrap();
    let r = cli
        .request("GET", "/ok", &[], &[], 5, 5, 1024 * 1024)
        .unwrap();
    assert_eq!(r.status_code, "200 OK");
    assert_eq!(r.body, b"ok");

    // 2. Reject CRLF/CTL injection in method, path, header name, and header value
    assert_eq!(
        cli.request("GET\r\n", "/", &[], &[], 5, 5, 1024)
            .err()
            .map(|e| e.0),
        Some(ErrorKind::Protocol)
    );
    assert_eq!(
        cli.request("GET", "/bad\r\npath", &[], &[], 5, 5, 1024)
            .err()
            .map(|e| e.0),
        Some(ErrorKind::Protocol)
    );
    assert_eq!(
        cli.request(
            "GET",
            "/",
            &[("Bad Name".into(), "ok".into())],
            &[],
            5,
            5,
            1024
        )
        .err()
        .map(|e| e.0),
        Some(ErrorKind::Protocol)
    );
    assert_eq!(
        cli.request(
            "GET",
            "/",
            &[("X-Test".into(), "ok\r\nInjected: 1".into())],
            &[],
            5,
            5,
            1024
        )
        .err()
        .map(|e| e.0),
        Some(ErrorKind::Protocol)
    );
    srv.stop();

    // 3. Mock server responses testing duplicate CL, TE+CL, and HTTP/1.1 close-delimited body
    let run_mock = |raw_resp: &'static [u8]| -> Result<sds_http_rs::client::ClientResponseData, (ErrorKind, String)> {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut req_buf = [0u8; 512];
            let _ = std::io::Read::read(&mut conn, &mut req_buf);
            let _ = conn.write_all(raw_resp);
            let _ = conn.shutdown(std::net::Shutdown::Both);
        });
        let mock_cli = HttpClientInstance::create(ClientSettings {
            host: "127.0.0.1".into(),
            port,
            default_port: 80,
            is_https: false,
            verify_certificate: false,
            cert_file: None,
            key_file: None,
            verify_file: None,
        })
        .unwrap();
        let res = mock_cli.request("GET", "/", &[], &[], 5, 5, 1024 * 1024);
        handle.join().unwrap();
        res
    };

    assert_eq!(
        run_mock(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nab")
            .err()
            .map(|e| e.0),
        Some(ErrorKind::Protocol)
    );
    assert_eq!(
        run_mock(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n2\r\nab\r\n0\r\n\r\n")
            .err()
            .map(|e| e.0),
        Some(ErrorKind::Protocol)
    );
    let eof_ok = run_mock(b"HTTP/1.1 200 OK\r\n\r\nhello-eof").unwrap();
    assert_eq!(eof_ok.body, b"hello-eof");
}

#[test]
fn pq_tls13_http_upgrade_raw_binary_stream_and_backpressure() {
    let srv_cert = generate_cert("upg_srv", "127.0.0.1");
    let cli_cert = generate_cert("upg_cli", "moonlight-client");

    #[derive(Default)]
    struct UpgradeState {
        stream: Mutex<Option<Arc<sds_http_rs::server::RawStreamHandle>>>,
        client_rx: Mutex<Vec<u8>>,
        closed: AtomicBool,
    }

    extern "C" fn on_client_data(ud: *mut c_void, data: *const u8, len: usize) {
        let st = unsafe { &*(ud as *const UpgradeState) };
        let slice = unsafe { std::slice::from_raw_parts(data, len) };
        st.client_rx.lock().unwrap().extend_from_slice(slice);
    }

    extern "C" fn on_closed(ud: *mut c_void) {
        let st = unsafe { &*(ud as *const UpgradeState) };
        st.closed.store(true, Ordering::Release);
    }

    struct Ctx {
        bound_port: Mutex<Option<u16>>,
        state: Arc<UpgradeState>,
    }

    extern "C" fn on_bound(ud: *mut c_void, port: u16) {
        let ctx = unsafe { &*(ud as *const Ctx) };
        *ctx.bound_port.lock().unwrap() = Some(port);
    }
    extern "C" fn create_conn(
        _: *mut c_void,
        _: u64,
        _: *const u8,
        _: usize,
        _: u16,
        _: *const u8,
        _: usize,
        _: u16,
    ) -> *mut c_void {
        Box::into_raw(Box::new(1u8)) as *mut c_void
    }
    extern "C" fn drop_conn(_: *mut c_void, p: *mut c_void) {
        if !p.is_null() {
            unsafe { drop(Box::from_raw(p as *mut u8)) };
        }
    }
    extern "C" fn create_req(
        _: *mut c_void,
        _: *mut c_void,
        _: *const ServerRequestHeadFfi,
    ) -> *mut c_void {
        Box::into_raw(Box::new(2u8)) as *mut c_void
    }
    extern "C" fn drop_req(_: *mut c_void, p: *mut c_void) {
        if !p.is_null() {
            unsafe { drop(Box::from_raw(p as *mut u8)) };
        }
    }
    extern "C" fn attach_body(_: *mut c_void, _: *mut c_void, _: *const u8, _: usize) {}
    extern "C" fn dispatch_req(ud: *mut c_void, _: *mut c_void, sender: *mut ResponseSenderHandle) {
        let ctx = unsafe { &*(ud as *const Ctx) };
        let sender = unsafe { Box::from_raw(sender) };
        let head = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: sds-lossless-v1\r\n\r\n".to_vec();
        let st_ptr = Arc::as_ptr(&ctx.state) as usize;
        let raw = sender
            .upgrade(head, 2, Some(on_client_data), Some(on_closed), st_ptr)
            .expect("upgrade should succeed");
        *ctx.state.stream.lock().unwrap() = Some(raw);
    }

    let state = Arc::new(UpgradeState::default());
    let ctx = Box::new(Ctx {
        bound_port: Mutex::new(None),
        state: state.clone(),
    });
    let ctx_ptr = Box::into_raw(ctx);

    let cbs = ServerCallbacks {
        user_data: ctx_ptr as usize,
        on_bound: Some(on_bound),
        create_connection: create_conn,
        drop_connection: drop_conn,
        on_connection_accepted: None,
        on_verify_client: None,
        on_verify_failed: None,
        on_connection_authenticated: None,
        create_request: create_req,
        drop_request: drop_req,
        on_request_header: None,
        attach_request_body: attach_body,
        dispatch_request: dispatch_req,
        on_error: None,
        attach_connection_control: None,
    };

    let srv = Arc::new(
        HttpServerInstance::create(
            ServerSettings {
                port: 0,
                thread_pool_size: 2,
                timeout_request_secs: 5,
                timeout_content_secs: 5,
                max_request_streambuf_size: 64 * 1024,
                max_request_header_size: 16 * 1024,
                address: "127.0.0.1".into(),
                reuse_address: true,
                is_https: true,
                cert_file: Some(srv_cert.cert_path.to_string_lossy().into_owned()),
                key_file: Some(srv_cert.key_path.to_string_lossy().into_owned()),
                verify_file: None,
                allow_unverified_pairing_path: false,
                require_client_cert: true,
                timeout_handshake_ms: 0,
                pre_auth_lifetime_ms: 0,
            },
            cbs,
        )
        .unwrap(),
    );

    let srv_run = srv.clone();
    let srv_thread = thread::spawn(move || {
        srv_run.run().unwrap();
    });

    let port = loop {
        let p = unsafe { (*ctx_ptr).bound_port.lock().unwrap() };
        if let Some(port) = *p {
            break port;
        }
        drop(p);
        thread::sleep(Duration::from_millis(5));
    };

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
        let verifier = Arc::new(AcceptAllServerCerts {
            algs: provider.signature_verification_algorithms,
        });
        let cert_der = CertificateDer::from(cli_cert.cert_der.clone());
        let key_der = PrivateKeyDer::try_from(cli_cert.key_der.clone()).unwrap();
        let client_cfg = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(vec![cert_der], key_der)
            .unwrap();

        let connector = TlsConnector::from(Arc::new(client_cfg));
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let sni = ServerName::try_from("127.0.0.1").unwrap();
        let mut tls = connector.connect(sni, tcp).await.unwrap();

        tls.write_all(
            b"GET /sds/v1/lossless-stream HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: sds-lossless-v1\r\n\r\n",
        )
        .await
        .unwrap();
        tls.flush().await.unwrap();

        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            let n = tls.read(&mut b).await.unwrap();
            assert!(n > 0);
            head.push(b[0]);
        }
        assert!(std::str::from_utf8(&head).unwrap().starts_with("HTTP/1.1 101 "));

        let raw = loop {
            if let Some(r) = state.stream.lock().unwrap().clone() {
                break r;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        };

        // Send 2 binary frames (bounded channel) and confirm client receives them intact
        let p1 = vec![0x53u8, 0x44, 0x4C, 0x4C, 1, 2, 3, 4];
        let p2 = vec![0xAAu8; 65536];
        assert!(raw.try_send(p1.clone()).is_ok());
        assert!(raw.try_send(p2.clone()).is_ok());

        let mut got = vec![0u8; p1.len() + p2.len()];
        tls.read_exact(&mut got).await.unwrap();
        assert_eq!(&got[..p1.len()], p1.as_slice());
        assert_eq!(&got[p1.len()..], p2.as_slice());

        // Send 12-byte SDLC control msg client -> server
        let ctrl = [b'S', b'D', b'L', b'C', 1, 0, 1, 0, 42, 0, 0, 0];
        tls.write_all(&ctrl).await.unwrap();
        tls.flush().await.unwrap();

        for _ in 0..100 {
            if state.client_rx.lock().unwrap().len() >= ctrl.len() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(state.client_rx.lock().unwrap().as_slice(), &ctrl);

        raw.close();
        drop(tls);
    });

    for _ in 0..100 {
        if state.closed.load(Ordering::Acquire) {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(state.closed.load(Ordering::Acquire));

    srv.stop();
    srv_thread.join().unwrap();
    unsafe { drop(Box::from_raw(ctx_ptr)) };
}

#[test]
fn upgrade_stream_closes_cleanly_on_server_shutdown_and_fires_on_closed_once() {
    let srv_cert = generate_cert("srv_up_shut", "127.0.0.1");
    let cli_cert = generate_cert("cli_up_shut", "client");

    #[derive(Default)]
    struct State {
        stream: Mutex<Option<Arc<sds_http_rs::server::RawStreamHandle>>>,
        closed_count: AtomicUsize,
    }
    struct Ctx {
        bound_port: Mutex<Option<u16>>,
        state: Arc<State>,
    }

    extern "C" fn on_bound(ud: *mut c_void, port: u16) {
        let ctx = unsafe { &*(ud as *const Ctx) };
        *ctx.bound_port.lock().unwrap() = Some(port);
    }
    extern "C" fn create_conn(
        _: *mut c_void,
        _: u64,
        _: *const u8,
        _: usize,
        _: u16,
        _: *const u8,
        _: usize,
        _: u16,
    ) -> *mut c_void {
        Box::into_raw(Box::new(1u8)) as *mut c_void
    }
    extern "C" fn drop_conn(_: *mut c_void, p: *mut c_void) {
        if !p.is_null() {
            unsafe { drop(Box::from_raw(p as *mut u8)) };
        }
    }
    extern "C" fn create_req(
        _: *mut c_void,
        _: *mut c_void,
        _: *const ServerRequestHeadFfi,
    ) -> *mut c_void {
        Box::into_raw(Box::new(2u8)) as *mut c_void
    }
    extern "C" fn drop_req(_: *mut c_void, p: *mut c_void) {
        if !p.is_null() {
            unsafe { drop(Box::from_raw(p as *mut u8)) };
        }
    }
    extern "C" fn attach_body(_: *mut c_void, _: *mut c_void, _: *const u8, _: usize) {}
    extern "C" fn on_closed_cb(ud: *mut c_void) {
        let st = unsafe { &*(ud as *const State) };
        st.closed_count.fetch_add(1, Ordering::AcqRel);
    }
    extern "C" fn dispatch_req(ud: *mut c_void, _: *mut c_void, sender: *mut ResponseSenderHandle) {
        let ctx = unsafe { &*(ud as *const Ctx) };
        let sender = unsafe { Box::from_raw(sender) };
        let head = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: sds-lossless-v1\r\n\r\n".to_vec();
        let st_ptr = Arc::as_ptr(&ctx.state) as usize;
        let raw = sender
            .upgrade(head, 2, None, Some(on_closed_cb), st_ptr)
            .expect("upgrade should succeed");
        *ctx.state.stream.lock().unwrap() = Some(raw);
    }

    let state = Arc::new(State::default());
    let ctx = Box::new(Ctx {
        bound_port: Mutex::new(None),
        state: state.clone(),
    });
    let ctx_ptr = Box::into_raw(ctx);

    let cbs = ServerCallbacks {
        user_data: ctx_ptr as usize,
        on_bound: Some(on_bound),
        create_connection: create_conn,
        drop_connection: drop_conn,
        on_connection_accepted: None,
        on_verify_client: None,
        on_verify_failed: None,
        on_connection_authenticated: None,
        create_request: create_req,
        drop_request: drop_req,
        on_request_header: None,
        attach_request_body: attach_body,
        dispatch_request: dispatch_req,
        on_error: None,
        attach_connection_control: None,
    };

    let srv = Arc::new(
        HttpServerInstance::create(
            ServerSettings {
                port: 0,
                thread_pool_size: 2,
                timeout_request_secs: 5,
                timeout_content_secs: 5,
                max_request_streambuf_size: 64 * 1024,
                max_request_header_size: 16 * 1024,
                address: "127.0.0.1".into(),
                reuse_address: true,
                is_https: true,
                cert_file: Some(srv_cert.cert_path.to_string_lossy().into_owned()),
                key_file: Some(srv_cert.key_path.to_string_lossy().into_owned()),
                verify_file: None,
                allow_unverified_pairing_path: false,
                require_client_cert: true,
                timeout_handshake_ms: 0,
                pre_auth_lifetime_ms: 0,
            },
            cbs,
        )
        .unwrap(),
    );

    let srv_run = srv.clone();
    let srv_thread = thread::spawn(move || {
        srv_run.run().unwrap();
    });

    let port = loop {
        let p = unsafe { (*ctx_ptr).bound_port.lock().unwrap() };
        if let Some(port) = *p {
            break port;
        }
        drop(p);
        thread::sleep(Duration::from_millis(5));
    };

    let rt = tokio::runtime::Runtime::new().unwrap();
    let _kept_tls = rt.block_on(async {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
        let verifier = Arc::new(AcceptAllServerCerts {
            algs: provider.signature_verification_algorithms,
        });
        let cert_der = CertificateDer::from(cli_cert.cert_der.clone());
        let key_der = PrivateKeyDer::try_from(cli_cert.key_der.clone()).unwrap();
        let client_cfg = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(vec![cert_der], key_der)
            .unwrap();
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let sni = ServerName::try_from("127.0.0.1").unwrap();
        let mut tls = connector.connect(sni, tcp).await.unwrap();
        tls.write_all(
            b"GET /sds/v1/lossless-stream HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: sds-lossless-v1\r\n\r\n",
        )
        .await
        .unwrap();
        tls.flush().await.unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            let n = tls.read(&mut b).await.unwrap();
            assert!(n > 0);
            head.push(b[0]);
        }
        tls
    });

    // Server stop while client TLS socket is still open must NOT hang and must fire on_closed once
    srv.stop();
    srv_thread.join().unwrap();
    assert_eq!(state.closed_count.load(Ordering::Acquire), 1);
    if let Some(h) = state.stream.lock().unwrap().take() {
        assert!(h.is_closed());
    }
    unsafe { drop(Box::from_raw(ctx_ptr)) };
}

#[test]
fn link_local_peers_keep_their_scope() {
    use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
    let link_local: Ipv6Addr = "fe80::1".parse().unwrap();
    let on_two = SocketAddr::V6(SocketAddrV6::new(link_local, 4000, 0, 2));
    let on_three = SocketAddr::V6(SocketAddrV6::new(link_local, 4000, 0, 3));
    assert_eq!(peer_address_string(&on_two), "fe80::1%2");
    assert_ne!(peer_address_string(&on_two), peer_address_string(&on_three));
    // Global and unscoped addresses are unchanged.
    let global = SocketAddr::V6(SocketAddrV6::new(
        "2001:db8::1".parse().unwrap(),
        4000,
        0,
        2,
    ));
    assert_eq!(peer_address_string(&global), "2001:db8::1");
    let unscoped = SocketAddr::V6(SocketAddrV6::new(link_local, 4000, 0, 0));
    assert_eq!(peer_address_string(&unscoped), "fe80::1");
    assert_eq!(
        peer_address_string(&"192.0.2.1:4000".parse().unwrap()),
        "192.0.2.1"
    );
}

#[test]
fn unverified_tls_client_only_reaches_get_pair_v2_and_serverinfo_and_is_rejected_everywhere_else() {
    let srv_creds = generate_cert("pairv2_srv", "localhost");
    let cli_creds = generate_cert("pairv2_cli", "client");
    let srv = RunningTestServer::start(
        ServerSettings {
            port: 0,
            thread_pool_size: 2,
            timeout_request_secs: 5,
            timeout_content_secs: 5,
            max_request_streambuf_size: 64 * 1024,
            max_request_header_size: 64 * 1024,
            address: "127.0.0.1".into(),
            reuse_address: true,
            is_https: true,
            cert_file: Some(srv_creds.cert_path.to_string_lossy().into_owned()),
            key_file: Some(srv_creds.key_path.to_string_lossy().into_owned()),
            verify_file: None,
            allow_unverified_pairing_path: true,
            require_client_cert: true,
            timeout_handshake_ms: 0,
            pre_auth_lifetime_ms: 0,
        },
        true,
    );
    srv.state.allow_client_verify.store(false, Ordering::SeqCst);

    let client = HttpClientInstance::create(ClientSettings {
        host: "127.0.0.1".into(),
        port: srv.port,
        default_port: 443,
        is_https: true,
        verify_certificate: false,
        cert_file: Some(cli_creds.cert_path.to_string_lossy().into_owned()),
        key_file: Some(cli_creds.key_path.to_string_lossy().into_owned()),
        verify_file: None,
    })
    .unwrap();

    // 1. Unverified client CAN reach GET /pair-v2 and GET /serverinfo
    for path in ["/pair-v2?phrase=init", "/serverinfo"] {
        let r = client
            .request("GET", path, &[], &[], 5, 5, 64 * 1024)
            .unwrap();
        assert_eq!(r.status_code, "200 OK", "path={path}");
    }
    assert_eq!(srv.state.verify_failed_called.load(Ordering::SeqCst), 0);

    // 2. Unverified client is rejected on POST /serverinfo, GET /applist, legacy /pair, and POST /pair-v2
    for (method, path) in [
        ("POST", "/serverinfo"),
        ("GET", "/applist"),
        ("GET", "/pair?phrase=getservercert"),
        ("POST", "/pair-v2"),
    ] {
        let resp = client
            .request(method, path, &[], &[], 5, 5, 64 * 1024)
            .unwrap();
        assert_eq!(resp.status_code, "401 Unauthorized");
    }
    assert_eq!(srv.state.verify_failed_called.load(Ordering::SeqCst), 4);

    // 3. Keep-alive downgrade check: GET /serverinfo followed by GET /applist on same socket fails
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let srv_certs = sds_http_rs::tls::load_certs(&srv_creds.cert_path).unwrap();
        let cli_certs = sds_http_rs::tls::load_certs(&cli_creds.cert_path).unwrap();
        let cli_key = sds_http_rs::tls::load_private_key(&cli_creds.key_path).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        for c in srv_certs {
            roots.add(c).unwrap();
        }
        let cfg =
            rustls::ClientConfig::builder_with_provider(sds_http_rs::tls::pq_crypto_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_client_auth_cert(cli_certs, cli_key)
                .unwrap();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let tcp = TcpStream::connect(("127.0.0.1", srv.port)).await.unwrap();
        let sni = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls = connector.connect(sni, tcp).await.unwrap();

        tls.write_all(
            b"GET /serverinfo HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n",
        )
        .await
        .unwrap();
        tls.flush().await.unwrap();
        let mut buf = [0u8; 512];
        let n = tls.read(&mut buf).await.unwrap();
        let first = String::from_utf8_lossy(&buf[..n]);
        assert!(
            first.starts_with("HTTP/1.1 200 OK"),
            "unexpected first reply: {first}"
        );

        tls.write_all(
            b"GET /applist HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n",
        )
        .await
        .unwrap();
        tls.flush().await.unwrap();
        let mut rest = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), tls.read_to_end(&mut rest)).await;
        let second = String::from_utf8_lossy(&rest);
        assert!(
            second.starts_with("HTTP/1.1 401 Unauthorized"),
            "unexpected second reply: {second}"
        );
    });
    assert_eq!(srv.state.verify_failed_called.load(Ordering::SeqCst), 5);

    // 4. Once verified, /serverinfo succeeds
    srv.state.allow_client_verify.store(true, Ordering::SeqCst);
    let ok = client
        .request("GET", "/serverinfo", &[], &[], 5, 5, 64 * 1024)
        .unwrap();
    assert_eq!(ok.status_code, "200 OK");
}
