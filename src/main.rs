use axum::{
    extract::Request,
    http::{header::AUTHORIZATION, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::OpenOptions,
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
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

/// Compare two byte strings without short-circuiting on the first difference,
/// so a wrong token does not reveal how many leading bytes were correct.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn bearer_token(header: Option<&str>) -> Option<&str> {
    header.and_then(|value| value.strip_prefix("Bearer "))
}

fn authenticate(header: Option<&str>) -> Option<Role> {
    let provided = bearer_token(header)?;
    if admin_token()
        .is_some_and(|expected| constant_time_eq(provided.as_bytes(), expected.as_bytes()))
    {
        Some(Role::Admin)
    } else if constant_time_eq(provided.as_bytes(), viewer_token().as_bytes()) {
        Some(Role::Viewer)
    } else {
        None
    }
}

/// Minimal persistent audit log: newline-delimited JSON, append-only.
struct EventStore {
    path: PathBuf,
    lock: Mutex<()>,
}

impl EventStore {
    fn new(dir: &Path) -> Self {
        Self {
            path: dir.join("events.jsonl"),
            lock: Mutex::new(()),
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
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(file, "{}", line)
    }

    fn list(&self) -> Result<Vec<Event>, std::io::Error> {
        let _guard = self.lock.lock().unwrap();
        let raw = match std::fs::read_to_string(&self.path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        Ok(raw
            .lines()
            .filter_map(|line| serde_json::from_str::<Event>(line).ok())
            .collect())
    }
}

static EVENT_STORE: OnceLock<EventStore> = OnceLock::new();

fn event_store() -> &'static EventStore {
    EVENT_STORE
        .get_or_init(|| EventStore::new(&PathBuf::from(env_or("PLATFORM_DATA_DIR", "/data"))))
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

async fn admin_events(request: Request) -> Response {
    if let Some(response) = require_admin(authenticate(auth_header(&request))) {
        return response;
    }
    match event_store().list() {
        Ok(events) => Json(events).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("event store: {e}"),
        )
            .into_response(),
    }
}

async fn admin_record(request: Request) -> Response {
    if let Some(response) = require_admin(authenticate(auth_header(&request))) {
        return response;
    }
    let label = request
        .uri()
        .query()
        .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("label=")))
        .unwrap_or("event")
        .to_string();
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
    let _viewer = viewer_token();
    if admin_token().is_none() {
        println!("PLATFORM_ADMIN_TOKEN is not set — /v1/admin/* is disabled");
    }

    let app = Router::new()
        .route("/health", get(health))
        .route("/v1/me", get(me))
        .route("/v1/status", get(status))
        .route("/v1/admin/events", get(admin_events))
        .route("/v1/admin/record", get(admin_record));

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
    fn bearer_token_requires_exact_prefix() {
        assert_eq!(bearer_token(Some("Bearer secret")), Some("secret"));
        assert_eq!(bearer_token(Some("bearer secret")), None);
        assert_eq!(bearer_token(Some("Token secret")), None);
        assert_eq!(bearer_token(None), None);
    }

    #[test]
    fn constant_time_comparison_is_exact() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secreT"));
        assert!(!constant_time_eq(b"secret", b"secre"));
        assert!(!constant_time_eq(b"secret", b"secret "));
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
        assert!(store.list().unwrap().is_empty());
        store.append("first").unwrap();
        store.append("second").unwrap();
        let events = store.list().unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].label, "first");
        assert_eq!(events[1].label, "second");
        assert!(events[0].ts > 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
