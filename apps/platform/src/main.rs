use axum::{
    body::{to_bytes, Body},
    extract::{ConnectInfo, RawQuery, Request, State},
    http::{
        header::{AUTHORIZATION, CACHE_CONTROL, WWW_AUTHENTICATE, X_CONTENT_TYPE_OPTIONS},
        HeaderMap, HeaderValue, StatusCode,
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use hyper::{body::Incoming, server::conn::http1};
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    server::graceful::GracefulShutdown,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    collections::HashSet,
    fmt::Display,
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, Read, Seek, SeekFrom, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, MutexGuard, PoisonError,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{net::TcpListener, sync::Semaphore};
use tower::ServiceExt;
use tower_http::{timeout::TimeoutLayer, trace::TraceLayer};

#[derive(Serialize)]
struct Health {
    status: &'static str,
    version: &'static str,
}

#[derive(Serialize)]
struct Me {
    user: &'static str,
    plan: &'static str,
    role: &'static str,
}

#[derive(Serialize, Deserialize, Clone)]
struct Event {
    ts: u64,
    label: String,
    /// The id a CLI gave the event it sent. Absent for `/v1/admin/record`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sent_id: Option<String>,
}

/// An event as returned by `/v1/admin/events`: `id` is its 1-based position in
/// the log, usable as the `after` cursor for the next page.
#[derive(Serialize)]
struct ListedEvent {
    id: u64,
    ts: u64,
    label: String,
}

#[derive(Deserialize)]
struct RecordRequest {
    label: Option<String>,
}

/// The body of `/v1/admin/receipts`: what a CLI says about finished
/// operations. A field that is not listed here is refused, not ignored, so
/// that nothing else can be sent by mistake.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SentEvents {
    events: Vec<SentEvent>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SentEvent {
    /// Chosen by the CLI. An id that is already in the log is not added again.
    id: String,
    /// When the operation ended, in seconds.
    ts: u64,
    label: String,
}

/// How many of the sent events are new, and how many were here already.
#[derive(Serialize)]
struct Receipts {
    recorded: usize,
    known: usize,
}

const MAX_SENT_EVENTS: usize = 100;
const MAX_LABEL_BYTES: usize = 256;
const MAX_BODY_BYTES: usize = 64 * 1024;
const DEFAULT_PAGE: u64 = 100;
const MAX_PAGE: u64 = 1000;
/// Offsets scan the log from the start, so they stay bounded; larger ones are
/// rejected (use the `after` cursor instead).
const MAX_OFFSET: u64 = 1_000_000;
/// JavaScript's `Number.MAX_SAFE_INTEGER`, so both implementations accept the
/// same pagination values.
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// Time a client gets to send a complete request head. Hyper also applies it
/// while an idle keep-alive connection waits for its next request.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Time a handler, including reading the request body, may take.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Open connections beyond this wait in the kernel accept backlog.
const MAX_CONNECTIONS: usize = 256;
/// Docker sends SIGKILL 10 seconds after SIGTERM by default.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(8);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Viewer,
    Admin,
}

impl Role {
    fn as_str(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Admin => "admin",
        }
    }
}

/// Tokens are loaded once at startup. The admin token is optional; when set it
/// unlocks the `/v1/admin/*` endpoints. The viewer token is required.
struct Tokens {
    viewer: String,
    admin: Option<String>,
}

#[derive(Clone)]
struct AppState {
    tokens: Arc<Tokens>,
    store: EventStore,
}

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

/// Accepts IPv4 and IPv6 literals; IPv6 may be bracketed (`[::1]`).
fn addr_from(bind: &str, port: &str) -> Result<SocketAddr, String> {
    let port: u16 = port
        .trim()
        .parse()
        .map_err(|_| format!("PLATFORM_PORT must be 0-65535, got {port:?}"))?;
    let host = bind.trim();
    let host = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    let ip: IpAddr = host
        .parse()
        .map_err(|_| format!("PLATFORM_BIND must be an IPv4 or IPv6 address, got {bind:?}"))?;
    Ok(SocketAddr::new(ip, port))
}

fn server_addr() -> Result<SocketAddr, String> {
    addr_from(
        &env_or("PLATFORM_BIND", "127.0.0.1"),
        &env_or("PLATFORM_PORT", "8080"),
    )
}

/// Example values from `.env.example` and similar well-known placeholders.
/// Anyone can read them, so a service configured with one is open to all.
fn token_is_placeholder(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    lower.starts_with("replace-with-")
        || matches!(lower.as_str(), "changeme" | "change-me" | "change_me")
}

/// Bearer tokens travel in a header; `HeaderValue::to_str` accepts only
/// visible ASCII, so any other token could never authenticate.
fn token_is_printable(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

fn check_token(name: &str, token: &str) -> Result<(), String> {
    if token.is_empty() {
        return Err(format!("{name} must not be empty"));
    }
    if !token_is_printable(token) {
        return Err(format!(
            "{name} must contain only visible ASCII characters (no spaces)"
        ));
    }
    if token_is_placeholder(token) {
        return Err(format!(
            "{name} is still a published placeholder; generate a random value, e.g. `openssl rand -hex 32`"
        ));
    }
    Ok(())
}

fn check_tokens(viewer: &str, admin: Option<&str>) -> Result<(), String> {
    check_token("PLATFORM_TOKEN", viewer)?;
    if let Some(admin) = admin {
        check_token("PLATFORM_ADMIN_TOKEN", admin)?;
        // The admin token is checked first, so equal tokens would make every
        // viewer an administrator. Fail closed instead of silently collapsing
        // the two roles.
        if constant_time_eq::constant_time_eq(admin.as_bytes(), viewer.as_bytes()) {
            return Err("PLATFORM_TOKEN and PLATFORM_ADMIN_TOKEN must be different".into());
        }
    }
    Ok(())
}

fn load_tokens() -> Result<Tokens, String> {
    let viewer = std::env::var("PLATFORM_TOKEN")
        .map_err(|_| "PLATFORM_TOKEN must be set (see .env.example)".to_string())?;
    let admin = std::env::var("PLATFORM_ADMIN_TOKEN").ok();
    check_tokens(&viewer, admin.as_deref())?;
    Ok(Tokens { viewer, admin })
}

/// HTTP auth schemes are case-insensitive; only the token itself is opaque.
fn bearer_token(header: Option<&str>) -> Option<&str> {
    let value = header?;
    let prefix = "Bearer ";
    if !value.get(..prefix.len())?.eq_ignore_ascii_case(prefix) {
        return None;
    }
    Some(&value[prefix.len()..])
}

fn label_is_valid(label: &str) -> bool {
    !label.is_empty() && label.len() <= MAX_LABEL_BYTES && !label.chars().any(|c| c.is_control())
}

fn sent_id_is_valid(id: &str) -> bool {
    (8..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn parse_sent_events(body: serde_json::Value) -> Option<Vec<SentEvent>> {
    let SentEvents { events } = serde_json::from_value(body).ok()?;
    let valid = (1..=MAX_SENT_EVENTS).contains(&events.len())
        && events.iter().all(|event| {
            sent_id_is_valid(&event.id)
                && event.ts <= MAX_SAFE_INTEGER
                && label_is_valid(&event.label)
        });
    valid.then_some(events)
}

fn authenticate(tokens: &Tokens, header: Option<&str>) -> Option<Role> {
    let provided = bearer_token(header)?;
    if tokens.admin.as_deref().is_some_and(|expected| {
        constant_time_eq::constant_time_eq(provided.as_bytes(), expected.as_bytes())
    }) {
        Some(Role::Admin)
    } else if constant_time_eq::constant_time_eq(provided.as_bytes(), tokens.viewer.as_bytes()) {
        Some(Role::Viewer)
    } else {
        None
    }
}

/// Minimal persistent audit log: newline-delimited JSON, append-only.
#[derive(Clone)]
struct EventStore {
    path: PathBuf,
    lock: Arc<Mutex<()>>,
}

impl EventStore {
    fn new(dir: &Path) -> Self {
        Self {
            path: dir.join("events.jsonl"),
            lock: Arc::new(Mutex::new(())),
        }
    }

    /// The mutex guards no data, so a panic while it was held leaves nothing
    /// inconsistent; recover instead of failing every later request.
    fn guard(&self) -> MutexGuard<'_, ()> {
        self.lock.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn append(&self, label: &str) -> Result<(), std::io::Error> {
        let _guard = self.guard();
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.write(&[Event {
            ts,
            label: label.to_string(),
            sent_id: None,
        }])
    }

    /// Adds the events whose id is not in the log yet, and returns how many
    /// those were.
    fn append_sent(&self, sent: Vec<SentEvent>) -> Result<usize, std::io::Error> {
        let _guard = self.guard();
        let mut known = HashSet::new();
        self.read(|_, event| {
            known.extend(event.sent_id);
            true
        })?;
        let new: Vec<Event> = sent
            .into_iter()
            .filter(|event| known.insert(event.id.clone()))
            .map(|event| Event {
                ts: event.ts,
                label: event.label,
                sent_id: Some(event.id),
            })
            .collect();
        if !new.is_empty() {
            self.write(&new)?;
        }
        Ok(new.len())
    }

    /// Appends to the log. The caller holds the lock.
    fn write(&self, events: &[Event]) -> Result<(), std::io::Error> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut lines = String::new();
        for event in events {
            lines += &serde_json::to_string(event)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            lines.push('\n');
        }
        let mut options = OpenOptions::new();
        options.read(true).create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&self.path)?;
        repair_tail(&mut file)?;
        // One write: a crash can no longer separate an event from its newline.
        file.write_all(lines.as_bytes())?;
        file.sync_data()
    }

    /// Skips `skip` events and returns at most `limit`, stopping once the page
    /// is full.
    fn list_page(&self, skip: u64, limit: usize) -> Result<Vec<ListedEvent>, std::io::Error> {
        let _guard = self.guard();
        let mut events = Vec::new();
        self.read(|id, event| {
            if id > skip {
                events.push(ListedEvent {
                    id,
                    ts: event.ts,
                    label: event.label,
                });
            }
            events.len() < limit
        })?;
        Ok(events)
    }

    /// Streaming read, until `visit` returns false. Every line up to there must
    /// parse (tamper evidence); only an unterminated final line, the trace of
    /// an interrupted append, is ignored. The caller holds the lock.
    fn read(&self, mut visit: impl FnMut(u64, Event) -> bool) -> Result<(), std::io::Error> {
        let file = match File::open(&self.path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        let mut reader = BufReader::new(file);
        let mut line = Vec::new();
        let mut line_number = 0u64;
        let mut id = 0u64;
        loop {
            line.clear();
            if reader.read_until(b'\n', &mut line)? == 0 || line.last() != Some(&b'\n') {
                return Ok(());
            }
            line_number += 1;
            if line.trim_ascii().is_empty() {
                continue;
            }
            let event = serde_json::from_slice::<Event>(&line).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("malformed audit event at line {line_number}"),
                )
            })?;
            id += 1;
            if !visit(id, event) {
                return Ok(());
            }
        }
    }
}

/// A crash or a short write (ENOSPC) can leave the log ending in a partial
/// line. Drop that fragment so the next event starts on a line of its own and
/// the log stays readable.
fn repair_tail(file: &mut File) -> Result<(), std::io::Error> {
    let len = file.metadata()?.len();
    let mut end = len;
    let mut buffer = [0u8; 4096];
    let keep = loop {
        if end == 0 {
            break 0;
        }
        let start = end.saturating_sub(buffer.len() as u64);
        let chunk = &mut buffer[..(end - start) as usize];
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(chunk)?;
        if let Some(position) = chunk.iter().rposition(|&byte| byte == b'\n') {
            break start + position as u64 + 1;
        }
        end = start;
    };
    if keep < len {
        tracing::warn!(
            discarded_bytes = len - keep,
            "audit log ended in a partial event; truncated it before appending"
        );
        file.set_len(keep)?;
    }
    Ok(())
}

/// API security headers. This service is a JSON-only control plane; browsers
/// should neither cache responses nor render them as a document. Also logs
/// authentication and authorization failures, which have no other record.
async fn security_headers(request: Request, next: Next) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(peer)| *peer);
    let mut response = next.run(request).await;
    let status = response.status();
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(
        axum::http::header::X_FRAME_OPTIONS,
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        axum::http::header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        axum::http::header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    if status == StatusCode::UNAUTHORIZED {
        headers.insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    // Never log the Authorization header or request bodies.
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        let peer = peer.map_or_else(|| "unknown".to_string(), |peer| peer.to_string());
        tracing::warn!(%method, %path, %peer, status = status.as_u16(), "request rejected");
    }
    response
}

/// Logs the cause server-side and returns only a correlation reference.
fn internal_error(context: &str, error: &dyn Display) -> Response {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let reference = format!("{secs:x}-{:x}", NEXT.fetch_add(1, Ordering::Relaxed));
    tracing::error!(%reference, "{context}: {error}");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        format!("internal error (reference {reference})"),
    )
        .into_response()
}

fn auth_header(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
}

fn require(role: Option<Role>) -> Option<Response> {
    match role {
        Some(_) => None,
        None => Some((StatusCode::UNAUTHORIZED, "Unauthorized").into_response()),
    }
}

fn require_admin(role: Option<Role>) -> Option<Response> {
    match role {
        Some(Role::Admin) => None,
        Some(Role::Viewer) => {
            Some((StatusCode::FORBIDDEN, "Admin access required").into_response())
        }
        // Missing or invalid token is an authentication failure, not an
        // authorization one.
        None => Some((StatusCode::UNAUTHORIZED, "Unauthorized").into_response()),
    }
}

struct Page {
    /// Number of events to skip (`offset`, or the `after` cursor id).
    skip: u64,
    limit: usize,
}

/// Parses `limit`, `offset` and `after` with the Worker's rules: non-negative
/// integers up to 2^53-1, each given at most once, `offset` at most 1,000,000
/// and not combined with `after`. `limit` is clamped to 1-1000.
fn parse_page(query: Option<&str>) -> Option<Page> {
    let (mut limit, mut offset, mut after) = (None, None, None);
    for pair in query
        .unwrap_or("")
        .split('&')
        .filter(|pair| !pair.is_empty())
    {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let slot = match key {
            "limit" => &mut limit,
            "offset" => &mut offset,
            "after" => &mut after,
            _ => continue,
        };
        if slot.is_some() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *slot = Some(
            value
                .parse::<u64>()
                .ok()
                .filter(|n| *n <= MAX_SAFE_INTEGER)?,
        );
    }
    if (offset.is_some() && after.is_some()) || offset.is_some_and(|n| n > MAX_OFFSET) {
        return None;
    }
    Some(Page {
        skip: after.or(offset).unwrap_or(0),
        limit: limit.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE) as usize,
    })
}

async fn health() -> Json<Health> {
    Json(Health {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
    })
}

async fn me(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let role = match authenticate(&state.tokens, auth_header(&headers)) {
        Some(role) => role,
        None => return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response(),
    };
    Json(Me {
        user: "self-hosted",
        plan: "community",
        role: role.as_str(),
    })
    .into_response()
}

/// Authenticates before looking at the query, so anonymous callers get 401
/// with a Bearer challenge and viewers 403 whatever the pagination says.
async fn admin_events(
    State(state): State<AppState>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    if let Some(response) = require_admin(authenticate(&state.tokens, auth_header(&headers))) {
        return response;
    }
    let Some(page) = parse_page(query.as_deref()) else {
        return (StatusCode::BAD_REQUEST, "Invalid pagination").into_response();
    };
    let store = state.store.clone();
    let result = tokio::task::spawn_blocking(move || store.list_page(page.skip, page.limit)).await;
    match result {
        Ok(Ok(events)) => Json(events).into_response(),
        Ok(Err(e)) => internal_error("event store read failed", &e),
        Err(e) => internal_error("event store read task failed", &e),
    }
}

async fn read_json<T: DeserializeOwned>(body: Body) -> Result<T, (StatusCode, &'static str)> {
    let bytes = to_bytes(body, MAX_BODY_BYTES)
        .await
        .map_err(|_| (StatusCode::PAYLOAD_TOO_LARGE, "request body too large"))?;
    serde_json::from_slice(&bytes).map_err(|_| (StatusCode::BAD_REQUEST, "invalid JSON body"))
}

async fn admin_record(State(state): State<AppState>, headers: HeaderMap, body: Body) -> Response {
    if let Some(response) = require_admin(authenticate(&state.tokens, auth_header(&headers))) {
        return response;
    }
    let payload: RecordRequest = match read_json(body).await {
        Ok(payload) => payload,
        Err(refusal) => return refusal.into_response(),
    };
    let label = payload.label.unwrap_or_default();
    if !label_is_valid(&label) {
        return (StatusCode::BAD_REQUEST, "invalid label").into_response();
    }
    // fsync blocks; keep it off the async worker threads.
    let store = state.store.clone();
    match tokio::task::spawn_blocking(move || store.append(&label)).await {
        Ok(Ok(())) => (StatusCode::CREATED, "recorded").into_response(),
        Ok(Err(e)) => internal_error("event store append failed", &e),
        Err(e) => internal_error("event store append task failed", &e),
    }
}

/// Finished operations, as `vaultly platform send` reports them.
async fn admin_receipts(State(state): State<AppState>, headers: HeaderMap, body: Body) -> Response {
    if let Some(response) = require_admin(authenticate(&state.tokens, auth_header(&headers))) {
        return response;
    }
    let body = match read_json(body).await {
        Ok(body) => body,
        Err(refusal) => return refusal.into_response(),
    };
    let Some(events) = parse_sent_events(body) else {
        return (StatusCode::BAD_REQUEST, "invalid events").into_response();
    };
    let sent = events.len();
    let store = state.store.clone();
    match tokio::task::spawn_blocking(move || store.append_sent(events)).await {
        Ok(Ok(recorded)) => Json(Receipts {
            recorded,
            known: sent - recorded,
        })
        .into_response(),
        Ok(Err(e)) => internal_error("event store append failed", &e),
        Err(e) => internal_error("event store append task failed", &e),
    }
}

async fn status(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(response) = require(authenticate(&state.tokens, auth_header(&headers))) {
        return response;
    }
    Json(serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "persistence": state.store.path.exists(),
    }))
    .into_response()
}

fn app(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/v1/me", get(me))
        .route("/v1/status", get(status))
        .route("/v1/admin/events", get(admin_events))
        .route("/v1/admin/record", post(admin_record))
        .route("/v1/admin/receipts", post(admin_receipts))
        .with_state(state)
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ))
        .layer(middleware::from_fn(security_headers))
        // The default span records method, URI and version, never headers.
        .layer(TraceLayer::new_for_http())
}

async fn shutdown_signal() {
    let interrupt = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    // `docker stop` sends SIGTERM, and as PID 1 the default action is ignored.
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = interrupt => {}
        () = terminate => {}
    }
    tracing::info!("shutdown signal received; draining connections");
}

/// Serves HTTP/1.1 with a header-read/idle timeout and a connection cap, which
/// `axum::serve` does not configure, then drains connections on shutdown.
async fn serve(listener: TcpListener, app: Router) {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let graceful = GracefulShutdown::new();
    let mut shutdown = std::pin::pin!(shutdown_signal());
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT)
        .keep_alive(true);
    loop {
        let permit = tokio::select! {
            permit = slots.clone().acquire_owned() => permit.expect("connection semaphore is never closed"),
            () = &mut shutdown => break,
        };
        let (stream, peer) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    // Typically EMFILE; back off instead of spinning.
                    tracing::warn!(%error, "accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            () = &mut shutdown => break,
        };
        let app = app.clone();
        let service = hyper::service::service_fn(move |mut request: hyper::Request<Incoming>| {
            request.extensions_mut().insert(ConnectInfo(peer));
            app.clone().oneshot(request)
        });
        let connection = graceful.watch(builder.serve_connection(TokioIo::new(stream), service));
        tokio::spawn(async move {
            if let Err(error) = connection.await {
                tracing::debug!(%peer, %error, "connection ended with an error");
            }
            drop(permit);
        });
    }
    drop(listener);
    tokio::select! {
        () = graceful.shutdown() => tracing::info!("all connections closed"),
        () = tokio::time::sleep(SHUTDOWN_GRACE) => {
            tracing::warn!("shutdown grace period elapsed with connections still open");
        }
    }
}

/// `vaultly-platform healthcheck`: probes `/health` on the configured address
/// with the same environment as the service, so container health checks need
/// no curl and follow PLATFORM_BIND / PLATFORM_PORT.
fn healthcheck() -> ExitCode {
    let addr = match server_addr() {
        Ok(addr) => addr,
        Err(error) => {
            eprintln!("healthcheck: {error}");
            return ExitCode::FAILURE;
        }
    };
    let ip = match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    let target = SocketAddr::new(ip, addr.port());
    let probe = || -> std::io::Result<bool> {
        let timeout = Duration::from_secs(2);
        let mut stream = TcpStream::connect_timeout(&target, timeout)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        stream
            .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
        let mut response = Vec::new();
        stream.take(64 * 1024).read_to_end(&mut response)?;
        let response = String::from_utf8_lossy(&response);
        Ok(response.starts_with("HTTP/1.1 200 ") && response.contains(r#""status":"ok""#))
    };
    match probe() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => {
            eprintln!("healthcheck: {target}/health did not report ok");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("healthcheck: {target}: {error}");
            ExitCode::FAILURE
        }
    }
}

/// RUST_LOG takes a single level (error, warn, info, debug, trace or off).
fn log_level() -> tracing_subscriber::filter::LevelFilter {
    env_or("RUST_LOG", "info")
        .trim()
        .parse()
        .unwrap_or(tracing_subscriber::filter::LevelFilter::INFO)
}

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        None => {}
        Some("healthcheck") => return healthcheck(),
        Some(other) => {
            eprintln!(
                "vaultly-platform: unknown argument {other:?} (expected none or `healthcheck`)"
            );
            return ExitCode::from(2);
        }
    }
    // Colour only for a terminal; container logs stay plain text.
    tracing_subscriber::fmt()
        .with_max_level(log_level())
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
        .init();

    // Fail fast with clear messages before binding a port.
    let tokens = match load_tokens() {
        Ok(tokens) => tokens,
        Err(error) => {
            eprintln!("vaultly-platform: {error}");
            return ExitCode::FAILURE;
        }
    };
    let addr = match server_addr() {
        Ok(addr) => addr,
        Err(error) => {
            eprintln!("vaultly-platform: {error}");
            return ExitCode::FAILURE;
        }
    };
    if tokens.admin.is_none() {
        tracing::warn!("PLATFORM_ADMIN_TOKEN is not set — /v1/admin/* is disabled");
    }
    let state = AppState {
        tokens: Arc::new(tokens),
        store: EventStore::new(&PathBuf::from(env_or("PLATFORM_DATA_DIR", "/data"))),
    };

    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("vaultly-platform: failed to start the async runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(async move {
        let listener = match TcpListener::bind(addr).await {
            Ok(listener) => listener,
            Err(error) => {
                eprintln!("vaultly-platform: failed to bind {addr}: {error}");
                return ExitCode::FAILURE;
            }
        };
        tracing::info!("Vaultly Platform listening on {addr}");
        serve(listener, app(state)).await;
        ExitCode::SUCCESS
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Method;

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "vaultly-platform-{name}-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn test_app(dir: &Path) -> Router {
        app(AppState {
            tokens: Arc::new(Tokens {
                viewer: "test-viewer".into(),
                admin: Some("test-admin".into()),
            }),
            store: EventStore::new(dir),
        })
    }

    async fn send(
        app: &Router,
        method: Method,
        uri: &str,
        authorization: Option<&str>,
        body: Option<Vec<u8>>,
    ) -> (StatusCode, HeaderMap, String) {
        let mut request = Request::builder().method(method).uri(uri);
        if let Some(value) = authorization {
            request = request.header(AUTHORIZATION, value);
        }
        let request = request
            .body(body.map(Body::from).unwrap_or_else(Body::empty))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, headers, String::from_utf8(bytes.to_vec()).unwrap())
    }

    async fn get(app: &Router, uri: &str, token: Option<&str>) -> (StatusCode, HeaderMap, String) {
        let authorization = token.map(|token| format!("Bearer {token}"));
        send(app, Method::GET, uri, authorization.as_deref(), None).await
    }

    async fn post_to(app: &Router, uri: &str, token: &str, body: &[u8]) -> (StatusCode, String) {
        let authorization = format!("Bearer {token}");
        let body = Some(body.to_vec());
        let (status, _, answer) = send(app, Method::POST, uri, Some(&authorization), body).await;
        (status, answer)
    }

    async fn record(app: &Router, token: &str, body: &[u8]) -> StatusCode {
        post_to(app, "/v1/admin/record", token, body).await.0
    }

    #[test]
    fn health_payload_has_status_and_version() {
        let health = serde_json::to_value(Health {
            status: "ok",
            version: env!("CARGO_PKG_VERSION"),
        })
        .unwrap();
        assert_eq!(health["status"], "ok");
        assert_eq!(health["version"], env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn me_payload_includes_role() {
        let me = serde_json::to_value(Me {
            user: "self-hosted",
            plan: "community",
            role: "admin",
        })
        .unwrap();
        assert_eq!(me["role"], "admin");
    }

    #[test]
    fn bearer_token_is_scheme_case_insensitive() {
        assert_eq!(bearer_token(Some("Bearer secret")), Some("secret"));
        assert_eq!(bearer_token(Some("bearer secret")), Some("secret"));
        assert_eq!(bearer_token(Some("BEARER secret")), Some("secret"));
        assert_eq!(bearer_token(Some("Token secret")), None);
        assert_eq!(bearer_token(Some("Bearer")), None);
        assert_eq!(bearer_token(Some("Béarer x")), None);
        assert_eq!(bearer_token(None), None);
    }

    #[test]
    fn constant_time_comparison_is_exact() {
        assert!(constant_time_eq::constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq::constant_time_eq(b"secret", b"secreT"));
        assert!(!constant_time_eq::constant_time_eq(b"secret", b"secre"));
        assert!(!constant_time_eq::constant_time_eq(b"secret", b"secret "));
    }

    #[test]
    fn tokens_must_be_non_empty_and_distinct() {
        assert!(check_tokens("viewer", Some("admin")).is_ok());
        assert!(check_tokens("viewer", None).is_ok());
        assert!(check_tokens("", Some("admin")).is_err());
        assert!(check_tokens("viewer", Some("")).is_err());
        assert!(check_tokens("same", Some("same")).is_err());
    }

    #[test]
    fn published_placeholder_tokens_are_rejected() {
        // The exact values that .env.example used to ship.
        let error = check_tokens("replace-with-a-long-random-viewer-token", None).unwrap_err();
        assert!(error.contains("PLATFORM_TOKEN"), "{error}");
        let error = check_tokens(
            "real-viewer",
            Some("replace-with-a-different-long-random-admin-token"),
        )
        .unwrap_err();
        assert!(error.contains("PLATFORM_ADMIN_TOKEN"), "{error}");
        assert!(check_tokens("REPLACE-WITH-anything", None).is_err());
        assert!(check_tokens("changeme", None).is_err());
    }

    #[test]
    fn tokens_must_be_visible_ascii() {
        assert!(check_tokens("has space", None).is_err());
        assert!(check_tokens("tab\there", None).is_err());
        assert!(check_tokens("viewer", Some("ünicode")).is_err());
        assert!(check_tokens("trailing\n", None).is_err());
        assert!(check_tokens("!~printable~!", None).is_ok());
    }

    #[test]
    fn labels_are_bounded_and_printable() {
        assert!(label_is_valid("deployment"));
        assert!(!label_is_valid(""));
        assert!(!label_is_valid(&"x".repeat(MAX_LABEL_BYTES + 1)));
        assert!(!label_is_valid("line\nbreak"));
    }

    #[test]
    fn server_address_defaults_to_loopback() {
        let addr = addr_from("127.0.0.1", "8080").unwrap();
        assert_eq!(addr.port(), 8080);
        assert!(addr.ip().is_loopback());
    }

    #[test]
    fn server_address_accepts_ipv6() {
        assert!(addr_from("::", "8080").unwrap().ip().is_unspecified());
        assert!(addr_from("::1", "8080").unwrap().ip().is_loopback());
        let bracketed = addr_from("[::1]", "9000").unwrap();
        assert!(bracketed.ip().is_loopback() && bracketed.is_ipv6());
        assert_eq!(bracketed.port(), 9000);
        assert!(addr_from("0.0.0.0", "8080").unwrap().ip().is_unspecified());
    }

    #[test]
    fn server_address_errors_name_the_value() {
        let error = addr_from("localhost", "8080").unwrap_err();
        assert!(
            error.contains("PLATFORM_BIND") && error.contains("localhost"),
            "{error}"
        );
        let error = addr_from("127.0.0.1", "70000").unwrap_err();
        assert!(
            error.contains("PLATFORM_PORT") && error.contains("70000"),
            "{error}"
        );
    }

    #[test]
    fn pagination_follows_the_worker_rules() {
        let page = parse_page(None).unwrap();
        assert_eq!((page.skip, page.limit), (0, 100));
        let page = parse_page(Some("limit=0&offset=5")).unwrap();
        assert_eq!((page.skip, page.limit), (5, 1));
        let page = parse_page(Some("limit=5000&after=7&other=x")).unwrap();
        assert_eq!((page.skip, page.limit), (7, 1000));
        assert_eq!(parse_page(Some("offset=1000000")).unwrap().skip, 1_000_000);
        for bad in [
            "limit=abc",
            "limit=-3",
            "limit=",
            "limit",
            "limit=1&limit=2",
            "offset=1000001",
            "offset=1&after=1",
            "after=9007199254740992",
            "limit=99999999999999999999",
        ] {
            assert!(parse_page(Some(bad)).is_none(), "accepted {bad}");
        }
    }

    #[test]
    fn event_store_appends_and_reads() {
        let dir = test_dir("append");
        let store = EventStore::new(&dir);
        assert!(store.list_page(0, usize::MAX).unwrap().is_empty());
        store.append("first").unwrap();
        store.append("second").unwrap();
        let events = store.list_page(0, usize::MAX).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!((events[0].id, events[0].label.as_str()), (1, "first"));
        assert_eq!((events[1].id, events[1].label.as_str()), (2, "second"));
        assert!(events[0].ts > 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn event_store_list_page_is_bounded() {
        let dir = test_dir("range");
        let store = EventStore::new(&dir);
        for i in 0..5 {
            store.append(&format!("event-{i}")).unwrap();
        }
        let page = store.list_page(1, 2).unwrap();
        assert_eq!(page.len(), 2);
        assert_eq!(page[0].label, "event-1");
        assert_eq!(page[1].label, "event-2");
        assert!(store.list_page(5, 10).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn event_store_rejects_malformed_lines() {
        let dir = test_dir("malformed");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("events.jsonl"), "{not json}\n").unwrap();
        let store = EventStore::new(&dir);
        let error = match store.list_page(0, usize::MAX) {
            Ok(_) => panic!("malformed event was silently accepted"),
            Err(error) => error.to_string(),
        };
        assert!(error.contains("line 1"), "unexpected error: {error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn event_store_rejects_mid_file_corruption() {
        let dir = test_dir("midfile");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("events.jsonl"),
            "{\"ts\":1,\"label\":\"a\"}\n{\"ts\":2,\"lab\n{\"ts\":3,\"label\":\"c\"}\n",
        )
        .unwrap();
        let store = EventStore::new(&dir);
        let error = store.list_page(0, 10).err().expect("corruption accepted");
        assert!(error.to_string().contains("line 2"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn event_store_ignores_and_repairs_a_torn_final_line() {
        let dir = test_dir("torn");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.jsonl");
        std::fs::write(&path, "{\"ts\":1,\"label\":\"a\"}\n{\"ts\":2,\"la").unwrap();
        let store = EventStore::new(&dir);
        let events = store.list_page(0, 10).unwrap();
        assert_eq!(events.len(), 1);
        store.append("b").unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(
            raw.starts_with("{\"ts\":1,\"label\":\"a\"}\n{\"ts\":"),
            "{raw}"
        );
        assert_eq!(raw.lines().count(), 2);
        let labels: Vec<_> = store
            .list_page(0, 10)
            .unwrap()
            .into_iter()
            .map(|event| event.label)
            .collect();
        assert_eq!(labels, ["a", "b"]);
        // A file holding only a fragment is truncated to empty.
        std::fs::write(&path, "{\"ts\"").unwrap();
        store.append("c").unwrap();
        assert_eq!(store.list_page(0, 10).unwrap()[0].label, "c");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn event_store_recovers_from_a_poisoned_lock() {
        let dir = test_dir("poison");
        let store = EventStore::new(&dir);
        let poisoner = store.clone();
        let _ = std::thread::spawn(move || {
            let _guard = poisoner.lock.lock().unwrap();
            panic!("poison the audit lock");
        })
        .join();
        assert!(store.lock.is_poisoned());
        store.append("after-panic").unwrap();
        assert_eq!(store.list_page(0, 10).unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn router_sets_security_headers_everywhere() {
        let dir = test_dir("headers");
        let app = test_app(&dir);
        for (method, uri) in [
            (Method::GET, "/health"),
            (Method::GET, "/v1/me"),
            (Method::GET, "/missing"),
            (Method::POST, "/health"),
        ] {
            let (_, headers, _) = send(&app, method, uri, None, None).await;
            assert_eq!(headers["cache-control"], "no-store", "{uri}");
            assert_eq!(headers["x-content-type-options"], "nosniff", "{uri}");
            assert_eq!(headers["x-frame-options"], "DENY", "{uri}");
            assert_eq!(headers["referrer-policy"], "no-referrer", "{uri}");
            assert_eq!(
                headers["content-security-policy"], "default-src 'none'; frame-ancestors 'none'",
                "{uri}"
            );
        }
    }

    #[tokio::test]
    async fn router_authenticates_and_assigns_roles() {
        let dir = test_dir("auth");
        let app = test_app(&dir);
        let (status, headers, body) = get(&app, "/health", None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains(r#""status":"ok""#));
        assert!(!headers.contains_key(WWW_AUTHENTICATE));
        for authorization in [None, Some("Bearer wrong"), Some("Basic dGVzdC12aWV3ZXI=")] {
            let (status, headers, _) = send(&app, Method::GET, "/v1/me", authorization, None).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{authorization:?}");
            assert_eq!(headers[WWW_AUTHENTICATE], "Bearer");
        }
        let (status, _, body) = send(
            &app,
            Method::GET,
            "/v1/me",
            Some("bearer test-viewer"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains(r#""role":"viewer""#));
        let (_, _, body) = get(&app, "/v1/me", Some("test-admin")).await;
        assert!(body.contains(r#""role":"admin""#));
        assert_eq!(
            get(&app, "/v1/status", None).await.0,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn router_admin_endpoints_enforce_rbac_before_parsing() {
        let dir = test_dir("rbac");
        let app = test_app(&dir);
        for uri in [
            "/v1/admin/events",
            "/v1/admin/events?limit=abc",
            "/v1/admin/events?limit=-1",
            "/v1/admin/events?offset=1&offset=2",
            "/v1/admin/events?offset=99999999999999999999",
        ] {
            let (status, headers, _) = get(&app, uri, None).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri}");
            assert_eq!(headers[WWW_AUTHENTICATE], "Bearer", "{uri}");
            assert_eq!(
                get(&app, uri, Some("test-viewer")).await.0,
                StatusCode::FORBIDDEN,
                "{uri}"
            );
            let admin = get(&app, uri, Some("test-admin")).await;
            if uri == "/v1/admin/events" {
                assert_eq!(admin.0, StatusCode::OK);
            } else {
                assert_eq!(
                    (admin.0, admin.2.as_str()),
                    (StatusCode::BAD_REQUEST, "Invalid pagination"),
                    "{uri}"
                );
            }
        }
        assert_eq!(
            record(&app, "test-viewer", br#"{"label":"x"}"#).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            record(&app, "wrong", br#"{"label":"x"}"#).await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn router_validates_recorded_events() {
        let dir = test_dir("record");
        let app = test_app(&dir);
        assert_eq!(
            record(&app, "test-admin", b"{not json").await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            record(&app, "test-admin", b"").await,
            StatusCode::BAD_REQUEST
        );
        for body in [
            r#"{}"#,
            r#"{"label":""}"#,
            r#"{"label":42}"#,
            r#"{"label":"line\nbreak"}"#,
        ] {
            assert_eq!(
                record(&app, "test-admin", body.as_bytes()).await,
                StatusCode::BAD_REQUEST,
                "{body}"
            );
        }
        let long = format!(r#"{{"label":"{}"}}"#, "é".repeat(129));
        assert_eq!(
            record(&app, "test-admin", long.as_bytes()).await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            record(&app, "test-admin", &[b'{', 0xff, b'}']).await,
            StatusCode::BAD_REQUEST
        );
        let oversize = vec![b' '; MAX_BODY_BYTES + 1];
        assert_eq!(
            record(&app, "test-admin", &oversize).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        let (_, _, body) = get(&app, "/v1/status", Some("test-viewer")).await;
        assert!(body.contains(r#""persistence":false"#), "{body}");
        assert_eq!(
            record(&app, "test-admin", br#"{"label":"ok"}"#).await,
            StatusCode::CREATED
        );
        let (_, _, body) = get(&app, "/v1/status", Some("test-viewer")).await;
        assert!(body.contains(r#""persistence":true"#), "{body}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn router_takes_a_receipt_once_and_no_other_field() {
        let dir = test_dir("receipts");
        let app = test_app(&dir);
        let sent = |token: &'static str, body: String| {
            let app = app.clone();
            async move { post_to(&app, "/v1/admin/receipts", token, body.as_bytes()).await }
        };
        let event =
            |id: &str| format!(r#"{{"id":"{id}","ts":1700000000,"label":"owner: deploy"}}"#);
        let body = |events: &[String]| format!(r#"{{"events":[{}]}}"#, events.join(","));

        for (token, status) in [
            ("wrong", StatusCode::UNAUTHORIZED),
            ("test-viewer", StatusCode::FORBIDDEN),
        ] {
            assert_eq!(sent(token, body(&[event("op_00000001")])).await.0, status);
        }
        for bad in [
            body(&[]),
            body(&vec![event("op_00000001"); MAX_SENT_EVENTS + 1]),
            body(&[event("short")]),
            body(&[event("op_0000/0001")]),
            event("op_00000001"),
            r#"{"events":[{"id":"op_00000001","ts":-1,"label":"x"}]}"#.into(),
            r#"{"events":[{"id":"op_00000001","ts":1,"label":"two\nlines"}]}"#.into(),
            r#"{"events":[{"id":"op_00000001","ts":1,"label":"x","value":"y"}]}"#.into(),
            r#"{"events":[{"id":"op_00000001","ts":1,"label":"x"}],"value":"y"}"#.into(),
        ] {
            let (status, answer) = sent("test-admin", bad.clone()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
            assert_eq!(answer, "invalid events", "{bad}");
        }
        assert!(!dir.exists(), "a refused request wrote something");

        assert_eq!(
            record(&app, "test-admin", br#"{"label":"manual"}"#).await,
            201
        );
        let both = body(&[event("op_00000001"), event("op_00000002")]);
        let (status, answer) = sent("test-admin", both.clone()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(answer, r#"{"recorded":2,"known":0}"#);
        // Again, also twice in one request, and after a restart.
        let app = test_app(&dir);
        let again = body(&[
            event("op_00000002"),
            event("op_00000003"),
            event("op_00000003"),
        ]);
        for (request, expected) in [
            (both, r#"{"recorded":0,"known":2}"#),
            (again, r#"{"recorded":1,"known":2}"#),
        ] {
            let sent = post_to(&app, "/v1/admin/receipts", "test-admin", request.as_bytes()).await;
            assert_eq!(sent.1, expected);
        }
        let events = EventStore::new(&dir).list_page(0, 10).unwrap();
        assert_eq!(
            events.iter().map(|e| e.id).collect::<Vec<_>>(),
            [1, 2, 3, 4]
        );
        assert_eq!(
            (events[1].ts, &*events[1].label),
            (1_700_000_000, "owner: deploy")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn router_paginates_with_offsets_and_cursors() {
        let dir = test_dir("pages");
        let app = test_app(&dir);
        for label in ["one", "two", "three"] {
            let body = format!(r#"{{"label":"{label}"}}"#);
            assert_eq!(
                record(&app, "test-admin", body.as_bytes()).await,
                StatusCode::CREATED
            );
        }
        let page = |uri: &'static str| {
            let app = app.clone();
            async move {
                let (status, _, body) = get(&app, uri, Some("test-admin")).await;
                assert_eq!(status, StatusCode::OK, "{uri}");
                serde_json::from_str::<serde_json::Value>(&body).unwrap()
            }
        };
        let all = page("/v1/admin/events").await;
        assert_eq!(all.as_array().unwrap().len(), 3);
        assert_eq!(all[0]["id"], 1);
        assert_eq!(all[2]["label"], "three");
        let first = page("/v1/admin/events?limit=0").await;
        assert_eq!(first.as_array().unwrap().len(), 1);
        let next = page("/v1/admin/events?after=1&limit=1").await;
        assert_eq!(
            (next[0]["id"].as_u64(), next[0]["label"].as_str()),
            (Some(2), Some("two"))
        );
        let offset = page("/v1/admin/events?offset=2").await;
        assert_eq!(offset[0]["label"], "three");
        assert!(page("/v1/admin/events?offset=1000000")
            .await
            .as_array()
            .unwrap()
            .is_empty());
        assert!(page("/v1/admin/events?after=3")
            .await
            .as_array()
            .unwrap()
            .is_empty());
        let (status, _, _) = get(&app, "/v1/admin/events?offset=1000001", Some("test-admin")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn router_unknown_routes_methods_and_head() {
        let dir = test_dir("routes");
        let app = test_app(&dir);
        assert_eq!(get(&app, "/nope", None).await.0, StatusCode::NOT_FOUND);
        // The D1 registry exists only on the Worker. The native backend
        // must not expose vault names or accept registration requests.
        for token in ["test-viewer", "test-admin"] {
            assert_eq!(
                get(&app, "/v1/vaults", Some(token)).await.0,
                StatusCode::NOT_FOUND
            );
            let authorization = format!("Bearer {token}");
            let (status, _, _) = send(
                &app,
                Method::PUT,
                "/v1/admin/vaults",
                Some(&authorization),
                Some(br#"{"name":"example"}"#.to_vec()),
            )
            .await;
            assert_eq!(status, StatusCode::NOT_FOUND);
        }
        let (status, headers, _) = send(&app, Method::POST, "/health", None, None).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        assert!(headers["allow"].to_str().unwrap().contains("GET"));
        let (status, _, _) = send(&app, Method::GET, "/v1/admin/record", None, None).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        let (status, _, body) = send(&app, Method::HEAD, "/health", None, None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn store_failures_return_a_generic_500() {
        let dir = test_dir("failure");
        // A directory where the log file should be makes every read fail.
        std::fs::create_dir_all(dir.join("events.jsonl")).unwrap();
        let app = test_app(&dir);
        let (status, _, body) = get(&app, "/v1/admin/events", Some("test-admin")).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(body.starts_with("internal error (reference "), "{body}");
        assert!(
            !body.contains("directory") && !body.contains("os error"),
            "{body}"
        );
        assert_eq!(
            record(&app, "test-admin", br#"{"label":"x"}"#).await,
            StatusCode::INTERNAL_SERVER_ERROR
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
