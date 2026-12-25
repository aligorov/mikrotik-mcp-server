use crate::clients::binary_protocol::{
    build_sentence_words, encode_sentence, BuildSentenceOptions, DecodedSentence, ReplyType,
    SentenceStreamParser,
};
use crate::config::RouterProfile;
use crate::errors::{describe_trap_category, AppResult, MikroTikError, MikroTikProtocol};
use md5::{Digest as Md5Digest, Md5};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use tokio_rustls::TlsConnector;

#[derive(Debug)]
struct NoCertVerifier(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for NoCertVerifier {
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
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[allow(deprecated)]
fn build_tls_connector(
    profile: &RouterProfile,
    root_ca_pem: Option<&str>,
) -> Result<TlsConnector, MikroTikError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| {
            MikroTikError::new(format!("TLS config error: {e}"), MikroTikProtocol::Api)
                .with_router(&profile.id)
        })?;

    let cfg = if !profile.api.tls_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerifier(provider)))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        // Always include WebPKI roots and append any custom CA (matching REST client semantics).
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let trimmed_root_ca = root_ca_pem.map(str::trim).filter(|s| !s.is_empty());
        if trimmed_root_ca.is_some() || profile.api.ca_cert_path.is_some() {
            let pem_bytes: Vec<u8> = if let Some(ca_path) = &profile.api.ca_cert_path {
                let meta = std::fs::symlink_metadata(ca_path).map_err(|_| {
                    MikroTikError::new(
                        "Unable to read configured Binary API CA certificate.",
                        MikroTikProtocol::Api,
                    )
                    .with_router(&profile.id)
                })?;
                if !meta.file_type().is_file() || meta.len() > 1024 * 1024 {
                    return Err(MikroTikError::new(
                        "Configured Binary API CA certificate path must be a regular file <= 1 MiB.",
                        MikroTikProtocol::Api,
                    )
                    .with_router(&profile.id));
                }
                std::fs::read(ca_path).map_err(|_| {
                    MikroTikError::new(
                        "Unable to read configured Binary API CA certificate.",
                        MikroTikProtocol::Api,
                    )
                    .with_router(&profile.id)
                    .with_hint("Check api.caCertPath points to a readable CA certificate file.")
                })?
            } else {
                trimmed_root_ca.unwrap_or_default().as_bytes().to_vec()
            };
            let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&pem_bytes)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| {
                    MikroTikError::new(
                        "Invalid Binary API CA certificate PEM.",
                        MikroTikProtocol::Api,
                    )
                    .with_router(&profile.id)
                })?;
            for c in certs {
                roots.add(c).map_err(|_| {
                    MikroTikError::new(
                        "Failed adding Binary API CA certificate.",
                        MikroTikProtocol::Api,
                    )
                    .with_router(&profile.id)
                })?;
            }
        }
        builder.with_root_certificates(roots).with_no_client_auth()
    };

    Ok(TlsConnector::from(Arc::new(cfg)))
}

type SentenceChan = mpsc::UnboundedSender<Result<DecodedSentence, MikroTikError>>;

struct MultiplexState {
    pending_by_tag: HashMap<String, SentenceChan>,
    untagged_queue: VecDeque<SentenceChan>,
}

struct ActiveConnection {
    write_tx: mpsc::UnboundedSender<Vec<u8>>,
    mux: Arc<Mutex<MultiplexState>>,
    alive: Arc<AtomicBool>,
    logged_in: AtomicBool,
    reader_task: tokio::task::JoinHandle<()>,
}

impl Drop for ActiveConnection {
    fn drop(&mut self) {
        // The peer may never send EOF on a stale TCP connection. The writer
        // drains queued cancellation frames when write_tx is dropped.
        self.reader_task.abort();
    }
}

struct PendingTagGuard<'a> {
    conn: &'a ActiveConnection,
    tag: String,
    cancel_tag: String,
    completed: bool,
}

impl Drop for PendingTagGuard<'_> {
    fn drop(&mut self) {
        self.conn.mux.lock().unwrap_or_else(|e| e.into_inner())
            .pending_by_tag.remove(&self.tag);
        if !self.completed && self.conn.alive.load(Ordering::Acquire) {
            let _ = self.conn.send_bytes(encode_sentence(&[
                "/cancel".to_string(), format!("=tag={}", self.tag), format!(".tag={}", self.cancel_tag),
            ]));
        }
    }
}

impl ActiveConnection {
    fn is_ready(&self) -> bool {
        self.alive.load(Ordering::Acquire) && self.logged_in.load(Ordering::Acquire)
    }

    fn send_bytes(&self, bytes: Vec<u8>) -> Result<(), MikroTikError> {
        self.write_tx
            .send(bytes)
            .map_err(|_| MikroTikError::new("Binary API socket is not connected", MikroTikProtocol::Api))
    }
}

#[derive(Debug, Clone, Default)]
pub struct ApiCommandOptions {
    pub command: String,
    pub params: Option<BTreeMap<String, String>>,
    pub queries: Option<Vec<String>>,
    pub proplist: Option<String>,
    pub order_by: Option<String>,
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct ApiCommandResult {
    pub items: Vec<BTreeMap<String, String>>,
    pub done_attributes: BTreeMap<String, String>,
    pub empty: bool,
}

#[derive(Debug, Clone)]
pub struct ApiStreamOptions {
    pub command: String,
    pub params: Option<BTreeMap<String, String>>,
    pub queries: Option<Vec<String>>,
    pub proplist: Option<String>,
    pub order_by: Option<String>,
    pub duration_ms: u64,
    pub max_items: usize,
}

#[derive(Debug, Clone)]
pub struct ApiStreamResult {
    pub items: Vec<BTreeMap<String, String>>,
    pub cancelled: bool,
}

pub struct RouterOsBinaryClient {
    profile: RouterProfile,
    root_ca_pem: Option<String>,
    conn_lock: AsyncMutex<Option<Arc<ActiveConnection>>>,
    tag_counter: AtomicU64,
}

impl RouterOsBinaryClient {
    pub fn new(profile: RouterProfile) -> Self {
        Self::with_root_ca(profile, None)
    }

    pub(crate) fn with_root_ca(profile: RouterProfile, root_ca_pem: Option<String>) -> Self {
        Self {
            profile,
            root_ca_pem,
            conn_lock: AsyncMutex::new(None),
            tag_counter: AtomicU64::new(0),
        }
    }

    fn next_tag(&self) -> String {
        let n = (self.tag_counter.fetch_add(1, Ordering::Relaxed) + 1) % 1_000_000_000;
        format!("t{n}")
    }

    fn retire(&self, conn: &Arc<ActiveConnection>) {
        // Existing tags keep their connection until they finish. A later command
        // must log in again; never replay the command that timed out.
        conn.logged_in.store(false, Ordering::Release);
        if let Ok(mut cached) = self.conn_lock.try_lock() {
            if cached.as_ref().is_some_and(|current| Arc::ptr_eq(current, conn)) {
                cached.take();
            }
        }
    }

    fn spawn_io<S>(router_id: String, stream: S) -> Arc<ActiveConnection>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (write_tx, mut write_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let mux = Arc::new(Mutex::new(MultiplexState {
            pending_by_tag: HashMap::new(),
            untagged_queue: VecDeque::new(),
        }));
        let alive = Arc::new(AtomicBool::new(true));

        let alive_w = Arc::clone(&alive);
        let mux_w = Arc::clone(&mux);
        let router_id_w = router_id.clone();
        tokio::spawn(async move {
            while let Some(frame) = write_rx.recv().await {
                let write = async {
                    writer.write_all(&frame).await?;
                    writer.flush().await
                };
                if !matches!(tokio::time::timeout(Duration::from_secs(30), write).await, Ok(Ok(()))) {
                    alive_w.store(false, Ordering::Release);
                    let werr = MikroTikError::new(
                        "Binary API socket write failed",
                        MikroTikProtocol::Api,
                    )
                    .with_router(&router_id_w);
                    let mut guard = mux_w.lock().unwrap_or_else(|e| e.into_inner());
                    for (_, tx) in guard.pending_by_tag.drain() {
                        let _ = tx.send(Err(werr.clone()));
                    }
                    for tx in guard.untagged_queue.drain(..) {
                        let _ = tx.send(Err(werr.clone()));
                    }
                    break;
                }
            }
            let _ = tokio::time::timeout(Duration::from_secs(1), writer.shutdown()).await;
        });

        let mux_r = Arc::clone(&mux);
        let alive_r = Arc::clone(&alive);
        let reader_task = tokio::spawn(async move {
            let mut parser = SentenceStreamParser::new();
            let mut buf = [0u8; 8192];
            let disconnect_err = loop {
                match reader.read(&mut buf).await {
                    Ok(0) => {
                        break MikroTikError::new(
                            "Binary API socket closed unexpectedly",
                            MikroTikProtocol::Api,
                        )
                        .with_router(&router_id);
                    }
                    Ok(n) => match parser.push(&buf[..n]) {
                        Ok(sentences) => {
                            let mut fatal_opt: Option<MikroTikError> = None;
                            {
                                let mut guard = mux_r.lock().unwrap();
                                for s in sentences {
                                    if s.reply_type == ReplyType::Fatal {
                                        let msg = s
                                            .attributes
                                            .get("message")
                                            .cloned()
                                            .or_else(|| {
                                                (s.words.len() > 1).then(|| s.words[1..].join(" "))
                                            })
                                            .unwrap_or_else(|| "Fatal API error from router".to_string());
                                        let ferr = MikroTikError::new(
                                            format!("Router fatal error: {msg}"),
                                            MikroTikProtocol::Api,
                                        )
                                        .with_router(&router_id);
                                        if let Some(tag) = &s.tag {
                                            if let Some(tx) = guard.pending_by_tag.remove(tag) {
                                                let _ = tx.send(Err(ferr.clone()));
                                            }
                                        }
                                        fatal_opt = Some(ferr);
                                        break;
                                    }
                                    if let Some(tag) = &s.tag {
                                        if let Some(tx) = guard.pending_by_tag.get(tag) {
                                            let _ = tx.send(Ok(s));
                                        }
                                    } else if let Some(tx) = guard.untagged_queue.front() {
                                        let _ = tx.send(Ok(s));
                                    }
                                }
                            }
                            if let Some(ferr) = fatal_opt {
                                break ferr;
                            }
                        }
                        Err(parse_err) => {
                            break MikroTikError::new(parse_err, MikroTikProtocol::Api)
                                .with_router(&router_id);
                        }
                    },
                    Err(io_err) => {
                        break MikroTikError::new(
                            format!("Binary API socket error: {io_err}"),
                            MikroTikProtocol::Api,
                        )
                        .with_router(&router_id);
                    }
                }
            };

            alive_r.store(false, Ordering::Release);
            let mut guard = mux_r.lock().unwrap();
            for (_, tx) in guard.pending_by_tag.drain() {
                let _ = tx.send(Err(disconnect_err.clone()));
            }
            for tx in guard.untagged_queue.drain(..) {
                let _ = tx.send(Err(disconnect_err.clone()));
            }
        });

        Arc::new(ActiveConnection {
            write_tx,
            mux,
            alive,
            logged_in: AtomicBool::new(false),
            reader_task,
        })
    }

    async fn send_untagged(
        &self,
        conn: &ActiveConnection,
        words: Vec<String>,
        timeout_ms: u64,
    ) -> Result<ApiCommandResult, MikroTikError> {
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut guard = conn.mux.lock().unwrap();
            guard.untagged_queue.push_back(tx);
        }
        let cmd_name = words.first().cloned().unwrap_or_default();
        if let Err(e) = conn.send_bytes(encode_sentence(&words)) {
            let mut guard = conn.mux.lock().unwrap();
            let _ = guard.untagged_queue.pop_back();
            return Err(e.with_router(&self.profile.id));
        }

        let res = tokio::time::timeout(Duration::from_millis(timeout_ms), async {
            let mut items = Vec::new();
            let mut empty = false;
            let mut trap_msg: Option<String> = None;
            let mut trap_cat: Option<u32> = None;

            while let Some(evt) = rx.recv().await {
                let sentence = evt?;
                match sentence.reply_type {
                    ReplyType::Re => items.push(sentence.attributes),
                    ReplyType::Empty => empty = true,
                    ReplyType::Trap => {
                        trap_msg = Some(
                            sentence
                                .attributes
                                .get("message")
                                .cloned()
                                .unwrap_or_else(|| "RouterOS API trap".to_string()),
                        );
                        trap_cat = sentence
                            .attributes
                            .get("category")
                            .and_then(|c| c.parse::<u32>().ok());
                    }
                    ReplyType::Done => {
                        let done_attributes = sentence.attributes;
                        if let Some(msg) = trap_msg {
                            return Err(MikroTikError::new(msg, MikroTikProtocol::Api)
                                .with_router(&self.profile.id)
                                .with_category(trap_cat)
                                .with_opt_detail(describe_trap_category(trap_cat).map(ToString::to_string))
                                .with_hint("Verify command path, parameters, and user group 'api' permissions."));
                        }
                        return Ok(ApiCommandResult {
                            items,
                            done_attributes,
                            empty,
                        });
                    }
                    _ => {}
                }
            }
            Err(
                MikroTikError::new("Binary API connection closed during command", MikroTikProtocol::Api)
                    .with_router(&self.profile.id),
            )
        })
        .await;

        {
            let mut guard = conn.mux.lock().unwrap_or_else(|e| e.into_inner());
            guard.untagged_queue.retain(|c| !c.is_closed());
        }

        match res {
            Ok(inner) => inner,
            Err(_) => Err(MikroTikError::new(
                format!("Binary API command '{cmd_name}' timed out after {timeout_ms}ms"),
                MikroTikProtocol::Api,
            )
            .with_router(&self.profile.id)
            .with_timeout(true, false)),
        }
    }

    async fn connect(&self) -> AppResult<Arc<ActiveConnection>> {
        let mut guard = self.conn_lock.lock().await;
        if let Some(existing) = guard.as_ref() {
            if existing.is_ready() {
                return Ok(Arc::clone(existing));
            }
        }

        let api = &self.profile.api;
        let port = api.resolved_port();
        let timeout_ms = api.timeout_ms;
        let target_addr = if self.profile.host.contains(':') && !self.profile.host.starts_with('[') {
            format!("[{}]:{port}", self.profile.host)
        } else {
            format!("{}:{port}", self.profile.host)
        };

        let hint = if api.tls {
            "Verify api-ssl (port 8729) is enabled with a certificate in /ip/service, or set api.tlsVerify=false for self-signed certs."
        } else {
            "Verify api (port 8728) is enabled in /ip/service and reachable through firewall."
        };

        let tcp = tokio::time::timeout(
            Duration::from_millis(timeout_ms),
            TcpStream::connect(&target_addr),
        )
        .await
        .map_err(|_| {
            MikroTikError::new(
                format!(
                    "Binary API connection to {}:{} failed: Connection timed out after {timeout_ms}ms",
                    self.profile.host, port
                ),
                MikroTikProtocol::Api,
            )
            .with_router(&self.profile.id)
            .with_hint(hint)
        })?
        .map_err(|e| {
            MikroTikError::new(
                format!("Binary API connection to {}:{} failed: {e}", self.profile.host, port),
                MikroTikProtocol::Api,
            )
            .with_router(&self.profile.id)
            .with_hint(hint)
        })?;
        let _ = tcp.set_nodelay(true);

        let active = if api.tls {
            let connector = build_tls_connector(&self.profile, self.root_ca_pem.as_deref())?;
            let clean_host = self
                .profile
                .host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_string();
            let server_name = ServerName::try_from(clean_host).map_err(|_| {
                MikroTikError::new(
                    format!("Invalid TLS server name '{}'", self.profile.host),
                    MikroTikProtocol::Api,
                )
                .with_router(&self.profile.id)
            })?;
            let tls_stream = tokio::time::timeout(
                Duration::from_millis(timeout_ms),
                connector.connect(server_name, tcp),
            )
            .await
            .map_err(|_| {
                MikroTikError::new(
                    format!(
                        "Binary API TLS handshake with {}:{} timed out after {timeout_ms}ms",
                        self.profile.host, port
                    ),
                    MikroTikProtocol::Api,
                )
                .with_router(&self.profile.id)
                .with_hint(hint)
            })?
            .map_err(|e| {
                MikroTikError::new(
                    format!("Binary API connection to {}:{} failed: {e}", self.profile.host, port),
                    MikroTikProtocol::Api,
                )
                .with_router(&self.profile.id)
                .with_hint(hint)
            })?;
            Self::spawn_io(self.profile.id.clone(), tls_stream)
        } else {
            Self::spawn_io(self.profile.id.clone(), tcp)
        };

        let login_res = self
            .send_untagged(
                &active,
                vec![
                    "/login".to_string(),
                    format!("=name={}", self.profile.username),
                    format!("=password={}", self.profile.password),
                ],
                timeout_ms,
            )
            .await?;

        if let Some(ret_hex) = login_res.done_attributes.get("ret") {
            let challenge = hex::decode(ret_hex).ok().filter(|b| !b.is_empty()).ok_or_else(|| {
                MikroTikError::new(
                    "Invalid empty or non-hex RouterOS /login challenge",
                    MikroTikProtocol::Api,
                )
                .with_router(&self.profile.id)
            })?;
            let mut hasher = Md5::new();
            hasher.update([0x00]);
            hasher.update(self.profile.password.as_bytes());
            hasher.update(&challenge);
            let digest = hex::encode(hasher.finalize());
            self.send_untagged(
                &active,
                vec![
                    "/login".to_string(),
                    format!("=name={}", self.profile.username),
                    format!("=response=00{digest}"),
                ],
                timeout_ms,
            )
            .await?;
        }

        active.logged_in.store(true, Ordering::Release);
        *guard = Some(Arc::clone(&active));
        Ok(active)
    }

    pub async fn execute(&self, opts: ApiCommandOptions) -> AppResult<ApiCommandResult> {
        let conn = self.connect().await?;
        let tag = self.next_tag();
        let words = build_sentence_words(&BuildSentenceOptions {
            command: opts.command.clone(),
            params: opts.params,
            queries: opts.queries,
            proplist: opts.proplist,
            order_by: opts.order_by,
            tag: Some(tag.clone()),
        });
        let effective_timeout = opts.timeout_ms.unwrap_or(self.profile.api.timeout_ms);
        // Only known read commands are unambiguous. /print may write a file.
        let command = words[0].trim_end_matches('/');
        let read_only = (command.ends_with("/print") || command.ends_with("/listen")
            || matches!(command, "/console/inspect" | "/safe-mode/status"))
            && !words.iter().skip(1).any(|word| {
                let key = word.trim_start_matches(['?', '=']).split('=').next().unwrap_or("");
                key.eq_ignore_ascii_case("file") || key.eq_ignore_ascii_case("append")
            });

        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut guard = conn.mux.lock().unwrap_or_else(|e| e.into_inner());
            guard.pending_by_tag.insert(tag.clone(), tx);
        }

        let mut pending_guard = PendingTagGuard {
            conn: &conn,
            tag: tag.clone(),
            cancel_tag: self.next_tag(),
            completed: false,
        };

        if let Err(e) = conn.send_bytes(encode_sentence(&words)) {
            pending_guard.completed = true;
            return Err(e.with_router(&self.profile.id).into());
        }

        let outcome = tokio::time::timeout(Duration::from_millis(effective_timeout), async {
            const MAX_API_ITEMS: usize = 100_000;
            let mut items = Vec::new();
            let mut empty = false;
            let mut trap_msg: Option<String> = None;
            let mut trap_cat: Option<u32> = None;

            while let Some(evt) = rx.recv().await {
                let sentence = evt?;
                match sentence.reply_type {
                    ReplyType::Re => {
                        if items.len() >= MAX_API_ITEMS {
                            return Err(MikroTikError::new(
                                format!("Binary API response exceeded {MAX_API_ITEMS} item limit"),
                                MikroTikProtocol::Api,
                            )
                            .with_router(&self.profile.id));
                        }
                        items.push(sentence.attributes);
                    }
                    ReplyType::Empty => empty = true,
                    ReplyType::Trap => {
                        trap_msg = Some(
                            sentence
                                .attributes
                                .get("message")
                                .cloned()
                                .unwrap_or_else(|| "RouterOS API trap".to_string()),
                        );
                        trap_cat = sentence
                            .attributes
                            .get("category")
                            .and_then(|c| c.parse::<u32>().ok());
                    }
                    ReplyType::Done => {
                        pending_guard.completed = true;
                        let done_attributes = sentence.attributes;
                        if let Some(msg) = trap_msg {
                            return Err(MikroTikError::new(msg, MikroTikProtocol::Api)
                                .with_router(&self.profile.id)
                                .with_category(trap_cat)
                                .with_opt_detail(describe_trap_category(trap_cat).map(ToString::to_string))
                                .with_hint("Verify command syntax with mikrotik_console_inspect."));
                        }
                        return Ok(ApiCommandResult {
                            items,
                            done_attributes,
                            empty,
                        });
                    }
                    _ => {}
                }
            }
            Err(
                MikroTikError::new("Binary API socket closed during command", MikroTikProtocol::Api)
                    .with_router(&self.profile.id),
            )
        })
        .await;

        drop(pending_guard);

        match outcome {
            Ok(Ok(res)) => Ok(res),
            Ok(Err(e)) if !read_only && !conn.alive.load(Ordering::Acquire) => Err(e
                .with_timeout(false, true)
                .with_hint("Connection lost after dispatch. Reconcile router state before retrying this write.")
                .into()),
            Ok(Err(e)) => Err(e.into()),
            Err(_) => {
                self.retire(&conn);
                Err(MikroTikError::new(
                    format!(
                        "Binary API command '{}' timed out after {effective_timeout}ms",
                        opts.command
                    ),
                    MikroTikProtocol::Api,
                )
                .with_router(&self.profile.id)
                .with_timeout(true, !read_only)
                .with_hint(if read_only {
                    "Check router reachability or use a streaming diagnostic for long-running reads."
                } else {
                    "The command may have completed. Reconcile router state before retrying this write."
                })
                .into())
            }
        }
    }

    pub async fn stream(&self, opts: ApiStreamOptions) -> AppResult<ApiStreamResult> {
        let conn = self.connect().await?;
        let tag = self.next_tag();
        let words = build_sentence_words(&BuildSentenceOptions {
            command: opts.command.clone(),
            params: opts.params,
            queries: opts.queries,
            proplist: opts.proplist,
            order_by: opts.order_by,
            tag: Some(tag.clone()),
        });

        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut guard = conn.mux.lock().unwrap();
            guard.pending_by_tag.insert(tag.clone(), tx);
        }

        if let Err(e) = conn.send_bytes(encode_sentence(&words)) {
            conn.mux.lock().unwrap().pending_by_tag.remove(&tag);
            return Err(e.with_router(&self.profile.id).into());
        }

        let mut pending = PendingTagGuard {
            conn: &conn, tag: tag.clone(), cancel_tag: self.next_tag(), completed: false,
        };
        let mut items = Vec::new();
        let mut cancel_sent = false;
        let mut trap_error: Option<MikroTikError> = None;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(opts.duration_ms);
        let mut cancel_grace_deadline: Option<tokio::time::Instant> = None;

        let mut send_cancel = |cancel_sent: &mut bool,
                           grace: &mut Option<tokio::time::Instant>| {
            if !*cancel_sent && conn.alive.load(Ordering::Acquire) {
                *cancel_sent = true;
                pending.completed = true;
                let _ = conn.send_bytes(encode_sentence(&[
                    "/cancel".to_string(),
                    format!("=tag={tag}"),
                    format!(".tag={}", pending.cancel_tag),
                ]));
                *grace = Some(tokio::time::Instant::now() + Duration::from_millis(1000));
            }
        };

        loop {
            let next_wakeup = cancel_grace_deadline.unwrap_or(deadline);
            tokio::select! {
                _ = tokio::time::sleep_until(next_wakeup) => {
                    if cancel_grace_deadline.is_some() {
                        self.retire(&conn);
                        break;
                    }
                    send_cancel(&mut cancel_sent, &mut cancel_grace_deadline);
                }
                maybe_evt = rx.recv() => {
                    let Some(evt) = maybe_evt else {
                        break;
                    };
                    match evt {
                        Ok(sentence) => match sentence.reply_type {
                            ReplyType::Re => {
                                if items.len() < opts.max_items {
                                    items.push(sentence.attributes);
                                }
                                if items.len() >= opts.max_items {
                                    send_cancel(&mut cancel_sent, &mut cancel_grace_deadline);
                                }
                            }
                            ReplyType::Trap => {
                                let msg = sentence.attributes.get("message").cloned().unwrap_or_default();
                                let cat = sentence.attributes.get("category").and_then(|c| c.parse::<u32>().ok());
                                if cat != Some(2) && !msg.to_ascii_lowercase().contains("interrupted") {
                                    trap_error = Some(
                                        MikroTikError::new(
                                            if msg.is_empty() { "Streaming API trap".to_string() } else { msg },
                                            MikroTikProtocol::Api,
                                        )
                                        .with_router(&self.profile.id)
                                        .with_category(cat)
                                        .with_opt_detail(describe_trap_category(cat).map(ToString::to_string)),
                                    );
                                }
                            }
                            ReplyType::Done => break,
                            _ => {}
                        },
                        Err(e) => return Err(e.into()),
                    }
                }
            }
        }

        pending.completed = true;

        if let Some(terr) = trap_error {
            if items.is_empty() {
                return Err(terr.into());
            }
        }

        Ok(ApiStreamResult {
            items,
            cancelled: cancel_sent,
        })
    }

    pub async fn close(&self) {
        let mut guard = self.conn_lock.lock().await;
        if let Some(conn) = guard.take() {
            conn.logged_in.store(false, Ordering::Release);
            conn.alive.store(false, Ordering::Release);
            let _ = conn.send_bytes(encode_sentence(&["/quit".to_string()]));
            let close_err = MikroTikError::new(
                "Binary API client closed",
                MikroTikProtocol::Api,
            )
            .with_router(&self.profile.id);
            let mut mux = conn.mux.lock().unwrap();
            for (_, tx) in mux.pending_by_tag.drain() {
                let _ = tx.send(Err(close_err.clone()));
            }
            for tx in mux.untagged_queue.drain(..) {
                let _ = tx.send(Err(close_err.clone()));
            }
        }
    }
}
