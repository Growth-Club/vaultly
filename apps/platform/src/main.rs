use axum::{
    body::to_bytes,
    extract::{Query, Request},
    http::{
        header::{AUTHORIZATION, CACHE_CONTROL, WWW_AUTHENTICATE, X_CONTENT_TYPE_OPTIONS},
        HeaderValue, StatusCode,
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::OpenOptions,
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};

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
}

#[derive(Deserialize)]
struct RecordRequest {
    label: Option<String>,
}

#[derive(Deserialize)]
struct EventQuery {
    limit: Option<usize>,
    offset: Option<usize>,
}

const MAX_LABEL_BYTES: usize = 256;
const MAX_BODY_BYTES: usize = 64 * 1024;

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
static VIEWER_TOKEN: OnceLock<String> = OnceLock::new();
static ADMIN_TOKEN: OnceLock<Option<String>> = OnceLock::new();

fn viewer_token() -> &'static str {
    VIEWER_TOKEN
        .get_or_init(|| {
            std::env::var("PLATFORM_TOKEN").expect("PLATFORM_TOKEN must be set (see .env.example)")
        })
        .as_str()
}

fn admin_token() -> Option<&'static str> {
    ADMIN_TOKEN
        .get_or_init(|| std::env::var("PLATFORM_ADMIN_TOKEN").ok())
        .as_deref()
}

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

fn addr_from(bind: &str, port: &str) -> SocketAddr {
    let port: u16 = port.parse().expect("PLATFORM_PORT must be 0-65535");
    format!("{}:{}", bind, port)
        .parse()
        .expect("PLATFORM_BIND must be an IP address")
}

fn server_addr() -> SocketAddr {
    addr_from(
        &env_or("PLATFORM_BIND", "127.0.0.1"),
        &env_or("PLATFORM_PORT", "8080"),
    )
}

fn tokens_are_valid(viewer: &str, admin: Option<&str>) -> bool {
    if viewer.is_empty() {
        return false;
    }
    match admin {
        Some("") => false,
        // The admin token is checked first, so equal tokens would make every
        // viewer an administrator. Fail closed instead of silently collapsing
        // the two roles.
        Some(admin) => !constant_time_eq::constant_time_eq(admin.as_bytes(), viewer.as_bytes()),
        None => true,
    }
}

fn validate_tokens() {
    let viewer = viewer_token();
    let admin = admin_token();
    if !tokens_are_valid(viewer, admin) {
        panic!("PLATFORM_TOKEN and PLATFORM_ADMIN_TOKEN must both be non-empty and different");
    }
}

/// HTTP auth schemes are case-insensitive; only the token itself is opaque.
fn bearer_token(header: Option<&str>) -> Option<&str> {
    let value = header?;
    let prefix = "Bearer ";
    if value.len() < prefix.len() || !value[..prefix.len()].eq_ignore_ascii_case(prefix) {
        return None;
    }
    Some(&value[prefix.len()..])
}

fn label_is_valid(label: &str) -> bool {
    !label.is_empty() && label.len() <= MAX_LABEL_BYTES && !label.chars().any(|c| c.is_control())
}

fn authenticate(header: Option<&str>) -> Option<Role> {
    let provided = bearer_token(header)?;
    if admin_token().is_some_and(|expected| {
        constant_time_eq::constant_time_eq(provided.as_bytes(), expected.as_bytes())
    }) {
        Some(Role::Admin)
    } else if constant_time_eq::constant_time_eq(provided.as_bytes(), viewer_token().as_bytes()) {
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

    fn append(&self, label: &str) -> Result<(), std::io::Error> {
        let _guard = self.lock.lock().unwrap();
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let event = Event {
            ts,
            label: label.to_string(),
        };
        let line = serde_json::to_string(&event)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&self.path)?;
        writeln!(file, "{}", line)?;
        file.sync_data()
    }

    /// Bounded read: large audit logs never become an unbounded response body.
    fn list_range(&self, offset: usize, limit: usize) -> Result<Vec<Event>, std::io::Error> {
        let _guard = self.lock.lock().unwrap();
        let raw = match std::fs::read_to_string(&self.path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut events = Vec::new();
        let mut seen = 0usize;
        for (index, line) in raw.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let event = serde_json::from_str::<Event>(line).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("malformed audit event at line {}", index + 1),
                )
            })?;
            if seen >= offset && events.len() < limit {
                events.push(event);
            }
            seen += 1;
        }
        Ok(events)
    }
}

static EVENT_STORE: OnceLock<EventStore> = OnceLock::new();

fn event_store() -> &'static EventStore {
    EVENT_STORE
        .get_or_init(|| EventStore::new(&PathBuf::from(env_or("PLATFORM_DATA_DIR", "/data"))))
}

/// API security headers. This service is a JSON-only control plane; browsers
/// should neither cache responses nor render them as a document.
async fn security_headers(request: Request, next: Next) -> Response {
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
    response
}

fn auth_header(request: &Request) -> Option<&str> {
    request
        .headers()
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

async fn health() -> Json<Health> {
    Json(Health {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
    })
}

async fn me(request: Request) -> Response {
    let role = match authenticate(auth_header(&request)) {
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

async fn admin_events(Query(query): Query<EventQuery>, request: Request) -> Response {
    if let Some(response) = require_admin(authenticate(auth_header(&request))) {
        return response;
    }
    let offset = query.offset.unwrap_or(0).min(1_000_000);
    let limit = query.limit.unwrap_or(100).clamp(1, 1000);
    let store = event_store().clone();
    let result = tokio::task::spawn_blocking(move || store.list_range(offset, limit)).await;
    match result {
        Ok(Ok(events)) => Json(events).into_response(),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("event store: {e}"),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("event store task: {e}"),
        )
            .into_response(),
    }
}

async fn admin_record(request: Request) -> Response {
    if let Some(response) = require_admin(authenticate(auth_header(&request))) {
        return response;
    }
    let (_, body) = request.into_parts();
    let bytes = match to_bytes(body, MAX_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, "request body too large").into_response(),
    };
    let payload: RecordRequest = match serde_json::from_slice(&bytes) {
        Ok(payload) => payload,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid JSON body").into_response(),
    };
    let label = payload.label.unwrap_or_default();
    if !label_is_valid(&label) {
        return (StatusCode::BAD_REQUEST, "invalid label").into_response();
    }
    match event_store().append(&label) {
        Ok(()) => (StatusCode::CREATED, "recorded").into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("event store: {e}"),
        )
            .into_response(),
    }
}

async fn status(request: Request) -> Response {
    if let Some(response) = require(authenticate(auth_header(&request))) {
        return response;
    }
    Json(serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "persistence": PathBuf::from(env_or("PLATFORM_DATA_DIR", "/data")).join("events.jsonl").exists(),
    }))
    .into_response()
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    // Fail fast with clear messages before binding a port.
    validate_tokens();
    if admin_token().is_none() {
        println!("PLATFORM_ADMIN_TOKEN is not set — /v1/admin/* is disabled");
    }

    let app = Router::new()
        .route("/health", get(health))
        .route("/v1/me", get(me))
        .route("/v1/status", get(status))
        .route("/v1/admin/events", get(admin_events))
        .route("/v1/admin/record", post(admin_record))
        .layer(middleware::from_fn(security_headers));

    let addr = server_addr();
    println!("Vaultly Platform listening on {}", addr);
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind PLATFORM_BIND:PLATFORM_PORT");
    axum::serve(listener, app).await.expect("server failed");
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(tokens_are_valid("viewer", Some("admin")));
        assert!(tokens_are_valid("viewer", None));
        assert!(!tokens_are_valid("", Some("admin")));
        assert!(!tokens_are_valid("viewer", Some("")));
        assert!(!tokens_are_valid("same", Some("same")));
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
        let addr = addr_from("127.0.0.1", "8080");
        assert_eq!(addr.port(), 8080);
        assert!(addr.ip().is_loopback());
    }

    #[test]
    fn event_store_appends_and_reads() {
        let dir =
            std::env::temp_dir().join(format!("vaultly-platform-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = EventStore::new(&dir);
        assert!(store.list_range(0, usize::MAX).unwrap().is_empty());
        store.append("first").unwrap();
        store.append("second").unwrap();
        let events = store.list_range(0, usize::MAX).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].label, "first");
        assert_eq!(events[1].label, "second");
        assert!(events[0].ts > 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn event_store_list_range_is_bounded() {
        let dir = std::env::temp_dir().join(format!(
            "vaultly-platform-range-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let store = EventStore::new(&dir);
        for i in 0..5 {
            store.append(&format!("event-{i}")).unwrap();
        }
        let page = store.list_range(1, 2).unwrap();
        assert_eq!(page.len(), 2);
        assert_eq!(page[0].label, "event-1");
        assert_eq!(page[1].label, "event-2");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn event_store_rejects_malformed_lines() {
        let dir = std::env::temp_dir().join(format!(
            "vaultly-platform-malformed-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("events.jsonl"), "{not json}\n").unwrap();
        let store = EventStore::new(&dir);
        let error = match store.list_range(0, usize::MAX) {
            Ok(_) => panic!("malformed event was silently accepted"),
            Err(error) => error.to_string(),
        };
        assert!(error.contains("line 1"), "unexpected error: {error}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
