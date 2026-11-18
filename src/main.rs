use axum::{
    extract::Request,
    http::{header::AUTHORIZATION, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use serde::Serialize;
use std::{net::SocketAddr, sync::OnceLock};

#[derive(Serialize)]
struct Health {
    status: &'static str,
    version: &'static str,
}

#[derive(Serialize)]
struct Me {
    user: &'static str,
    plan: &'static str,
}

/// The token is loaded once at startup from PLATFORM_TOKEN. It is required:
/// a control-plane endpoint must not be anonymous.
static PLATFORM_TOKEN: OnceLock<String> = OnceLock::new();

fn platform_token() -> &'static str {
    PLATFORM_TOKEN
        .get_or_init(|| {
            std::env::var("PLATFORM_TOKEN").expect("PLATFORM_TOKEN must be set (see .env.example)")
        })
        .as_str()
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

fn is_authorized(header: Option<&str>, expected: &str) -> bool {
    match bearer_token(header) {
        Some(provided) => constant_time_eq(provided.as_bytes(), expected.as_bytes()),
        None => false,
    }
}

async fn health() -> Json<Health> {
    Json(Health {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
    })
}

async fn me(request: Request) -> Response {
    let authorization = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok());

    if !is_authorized(authorization, platform_token()) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }

    Json(Me {
        user: "self-hosted",
        plan: "community",
    })
    .into_response()
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    // Fail fast with a clear message before binding a port.
    let _token = platform_token();

    let app = Router::new()
        .route("/health", get(health))
        .route("/v1/me", get(me));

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
    fn me_payload_has_identity_and_plan() {
        let me = serde_json::to_value(Me {
            user: "self-hosted",
            plan: "community",
        })
        .unwrap();
        assert_eq!(me["user"], "self-hosted");
        assert_eq!(me["plan"], "community");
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
    fn authorization_requires_matching_bearer_token() {
        assert!(is_authorized(Some("Bearer secret"), "secret"));
        assert!(!is_authorized(Some("Bearer wrong"), "secret"));
        assert!(!is_authorized(Some("secret"), "secret"));
        assert!(!is_authorized(None, "secret"));
    }

    #[test]
    fn server_address_defaults_to_loopback() {
        let addr = addr_from("127.0.0.1", "8080");
        assert_eq!(addr.port(), 8080);
        assert!(addr.ip().is_loopback());
    }
}
