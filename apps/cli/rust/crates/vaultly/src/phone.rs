//! `vaultly phone`: approve requests on a phone, on a small web page that this
//! computer serves.
//!
//! The server listens on this computer only. The owner puts HTTPS in front of
//! it, for example with `tailscale serve`; phones refuse passkeys without it.
//! It holds no vault key while it waits for requests (see
//! [`vaultly_core::phone`] for what an approval consists of), and nothing is
//! shown before a paired phone has unlocked the page.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use clap::Subcommand;
use colored::Colorize;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::{header, Method, Request, Response, StatusCode};
use serde::Deserialize;
use serde_json::{json, Value};
use vaultly_core::approval::{
    ApprovalMode, ApprovalStatus, UnsignedApproval, DEFAULT_ONCE_MINUTES,
};
use vaultly_core::phone::{
    encode, new_phone, page_origin, random_bytes, Assertion, NewPasskey, Phone,
};
use vaultly_core::platform::listen_alone;
use vaultly_core::{CallerContext, VaultEngine, VaultError};

use crate::{engine, fail, print_json, quiet, run_as_owner, run_as_owner_unlocked};

const DEFAULT_PORT: u16 = 8787;
/// A pairing link works this long, and once.
const PAIRING_TIME: Duration = Duration::from_secs(10 * 60);
/// How long an unlocked page stays unlocked.
const SESSION_TIME: Duration = Duration::from_secs(15 * 60);
/// How long a phone has to sign what it was asked to sign.
const SIGNING_TIME: Duration = Duration::from_secs(3 * 60);
/// Anyone who reaches the page can ask for a challenge, so there is a limit.
const MAX_CHALLENGES: usize = 64;
const MAX_CONNECTIONS: usize = 32;
const MAX_BODY: usize = 32 * 1024;

#[derive(Subcommand)]
pub enum PhoneCommand {
    /// Pair a phone: shows a one-time link for it
    Pair {
        #[arg(
            long,
            help = "Address of the page as the phone opens it, e.g. https://computer.example.ts.net"
        )]
        url: String,
        #[arg(long, default_value_t = DEFAULT_PORT, help = "Port on this computer")]
        port: u16,
    },
    /// Serve the approval page until you stop it
    Serve {
        #[arg(long, default_value_t = DEFAULT_PORT, help = "Port on this computer")]
        port: u16,
    },
    /// List the paired phones
    List {
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// Remove a phone; approvals it gave end at once
    Remove { id: String },
}

pub async fn phone(command: PhoneCommand) {
    match command {
        PhoneCommand::Pair { url, port } => pair(&url, port).await,
        PhoneCommand::Serve { port } => serve(port).await,
        PhoneCommand::List { json } => list(json),
        PhoneCommand::Remove { id } => {
            let mut engine = run_as_owner_unlocked("phone remove");
            match engine.remove_phone(CallerContext::owner(), &id) {
                Ok(phone) => println!("{} Removed '{}' ({})", "✓".green(), phone.name, phone.id),
                Err(e) => fail(&e, false),
            }
        }
    }
}

fn list(json: bool) {
    let mut engine = run_as_owner_unlocked("phone list");
    let owner = CallerContext::owner();
    let phones = engine
        .phones(owner)
        .and_then(|listed| Ok((listed, engine.trusted_phones(owner)?)));
    let (listed, trusted) = match phones {
        Ok(phones) => phones,
        Err(e) => fail(&e, json),
    };
    if json {
        let phones: Vec<Value> = listed
            .iter()
            .map(|p| {
                json!({
                    "id": p.id, "name": p.name, "page": p.origin, "addedAt": p.added_at,
                    "trusted": trusted.contains(p),
                })
            })
            .collect();
        return print_json(&json!({ "phones": phones }));
    }
    if listed.is_empty() {
        println!("No phone is paired.");
    }
    for p in &listed {
        println!("  {}  {}  {}", p.id, p.name, p.origin.dimmed());
        if !trusted.contains(p) {
            println!(
                "    {}",
                "Its approvals do not count: this entry was not made by `vaultly phone pair`."
                    .yellow()
            );
        }
    }
}

async fn pair(url: &str, port: u16) {
    let origin = match page_origin(url) {
        Ok(origin) => origin,
        Err(e) => fail(&e, false),
    };
    let engine = run_as_owner_unlocked("phone pair");
    let listener = listen(port).await;
    let port = listener.local_addr().map_or(port, |a| a.port());
    let pairing = Pairing {
        link: encode(&random_bytes::<32>()),
        origin: origin.clone(),
        challenge: random_bytes(),
        until: Instant::now() + PAIRING_TIME,
    };
    let link = format!("{origin}/#pair={}", pairing.link);
    println!("Open this on the phone within 10 minutes. The link works once:\n");
    if !quiet() {
        print_qr(&link);
    }
    println!("  {link}\n");
    if !quiet() {
        println!(
            "{}",
            format!(
                "The phone must reach this page over HTTPS, for example with: tailscale serve --bg {port}"
            )
            .dimmed()
        );
    }
    let (done, mut paired) = tokio::sync::mpsc::channel(1);
    let page = Page::new(engine, Some(pairing), Some(done));
    tokio::select! {
        () = accept(listener, page) => {}
        () = tokio::time::sleep(PAIRING_TIME) => {
            eprintln!("{} No phone answered in time. Nothing was paired.", "✗".red());
            crate::exit(1);
        }
        Some(phone) = paired.recv() => {
            println!("{} Paired '{}' ({})", "✓".green(), phone.name, phone.id);
            println!("  Was that not you? VAULTLY_HUMAN_MODE=1 vaultly phone remove {}", phone.id);
            println!("  Next: VAULTLY_HUMAN_MODE=1 vaultly phone serve");
            // Let the phone receive its answer.
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
}

async fn serve(port: u16) {
    run_as_owner("phone serve");
    let mut engine = engine();
    let phones = match engine.phones(CallerContext::owner()) {
        Ok(phones) => phones,
        Err(e) => fail(&e, false),
    };
    if phones.is_empty() {
        eprintln!(
            "{} No phone is paired. First: VAULTLY_HUMAN_MODE=1 vaultly phone pair --url https://…",
            "✗".red()
        );
        crate::exit(1);
    }
    let listener = listen(port).await;
    let port = listener.local_addr().map_or(port, |a| a.port());
    let mut pages: Vec<&str> = phones.iter().map(|p| p.origin.as_str()).collect();
    pages.sort_unstable();
    pages.dedup();
    println!("Approvals are at {} (Ctrl-C stops it)", pages.join(", "));
    if !quiet() {
        println!(
            "{}",
            format!("Served from http://127.0.0.1:{port}, on this computer only.").dimmed()
        );
    }
    accept(listener, Page::new(engine, None, None)).await;
}

async fn listen(port: u16) -> tokio::net::TcpListener {
    match listen_alone(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).await {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!(
                "{} Port {port} is not available ({e}). Another program answers there; find out which one before a phone opens the page, or choose another with --port.",
                "✗".red()
            );
            crate::exit(1);
        }
    }
}

/// Two rows of the code in one line of text, dark on light in any terminal.
fn print_qr(text: &str) {
    let Ok(code) = qrcodegen::QrCode::encode_text(text, qrcodegen::QrCodeEcc::Low) else {
        return;
    };
    let edge = code.size() + 2;
    for y in (-2..edge).step_by(2) {
        let row: String = (-2..edge)
            .map(
                |x| match (code.get_module(x, y), code.get_module(x, y + 1)) {
                    (true, true) => '█',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (false, false) => ' ',
                },
            )
            .collect();
        println!("  {}", row.black().on_white());
    }
    println!();
}

// ─── The page ─────────────────────────────────────────────

struct Pairing {
    link: String,
    origin: String,
    challenge: [u8; 32],
    until: Instant,
}

struct Session {
    phone: String,
    until: Instant,
    /// What the phone was asked to sign.
    waiting: Option<(UnsignedApproval, Instant)>,
}

struct State {
    engine: VaultEngine,
    pairing: Option<Pairing>,
    paired: Option<tokio::sync::mpsc::Sender<Phone>>,
    challenges: Vec<([u8; 32], Instant)>,
    sessions: HashMap<String, Session>,
}

#[derive(Clone)]
struct Page(Arc<Mutex<State>>);

/// What went wrong, for the person at the phone.
struct Refusal(StatusCode, String);

impl From<VaultError> for Refusal {
    fn from(e: VaultError) -> Self {
        Refusal(StatusCode::CONFLICT, e.to_string())
    }
}

fn unauthorized() -> Refusal {
    Refusal(StatusCode::UNAUTHORIZED, "Unlock the page again.".into())
}

fn refuse(text: &str) -> Refusal {
    Refusal(StatusCode::BAD_REQUEST, text.into())
}

type Answer = Result<Value, Refusal>;

fn input<'a, T: Deserialize<'a>>(body: &'a [u8]) -> Result<T, Refusal> {
    serde_json::from_slice(body)
        .map_err(|_| refuse("The page sent something unexpected. Reload it."))
}

#[derive(Deserialize)]
struct ById {
    id: String,
}

impl Page {
    fn new(
        engine: VaultEngine,
        pairing: Option<Pairing>,
        paired: Option<tokio::sync::mpsc::Sender<Phone>>,
    ) -> Self {
        Page(Arc::new(Mutex::new(State {
            engine,
            pairing,
            paired,
            challenges: Vec::new(),
            sessions: HashMap::new(),
        })))
    }

    fn call(&self, path: &str, token: Option<&str>, body: &[u8]) -> Answer {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        state.challenges.retain(|(_, until)| *until > now);
        state.sessions.retain(|_, session| session.until > now);
        match path {
            "pair" => return state.pair(body, now),
            "paired" => return state.paired(body, now),
            // While a phone is paired, the vault is unlocked in this process.
            _ if state.pairing.is_some() || state.paired.is_some() => {
                return Err(refuse(
                    "Your computer is pairing a phone. Run `vaultly phone serve` afterwards.",
                ))
            }
            "start" => return state.start(now),
            "open" => return state.open(body, now),
            _ => {}
        }
        let token = token.ok_or_else(unauthorized)?.to_string();
        let phone = state
            .sessions
            .get(&token)
            .ok_or_else(unauthorized)?
            .phone
            .clone();
        // It may have been removed since.
        if !state.phones()?.iter().any(|p| p.id == phone) {
            state.sessions.remove(&token);
            return Err(unauthorized());
        }
        let owner = CallerContext::owner();
        match path {
            "requests" => state.requests(),
            "prepare" => state.prepare(&token, body, now),
            "approve" => state.approve(&token, body, now),
            "deny" => {
                let ById { id } = input(body)?;
                state.engine.deny_request(owner, &id, None)?;
                Ok(json!({}))
            }
            "revoke" => {
                let ById { id } = input(body)?;
                state.engine.revoke_approval(owner, &id)?;
                Ok(json!({}))
            }
            _ => Err(Refusal(StatusCode::NOT_FOUND, "Unknown request.".into())),
        }
    }
}

impl State {
    fn phones(&mut self) -> Result<Vec<Phone>, VaultError> {
        self.engine.phones(CallerContext::owner())
    }

    fn pairing(&self, link: &str, now: Instant) -> Result<&Pairing, Refusal> {
        self.pairing
            .as_ref()
            .filter(|p| p.until > now && p.link == link)
            .ok_or_else(|| {
                refuse("This pairing link is no longer valid. Run `vaultly phone pair` again.")
            })
    }

    fn pair(&self, body: &[u8], now: Instant) -> Answer {
        #[derive(Deserialize)]
        struct Input {
            link: String,
        }
        let pairing = self.pairing(&input::<Input>(body)?.link, now)?;
        Ok(json!({
            "challenge": encode(&pairing.challenge),
            "user": encode(&random_bytes::<16>()),
        }))
    }

    fn paired(&mut self, body: &[u8], now: Instant) -> Answer {
        #[derive(Deserialize)]
        struct Input {
            link: String,
            name: String,
            passkey: NewPasskey,
        }
        let given: Input = input(body)?;
        let pairing = self.pairing(&given.link, now)?;
        let phone = new_phone(
            &given.name,
            &pairing.origin,
            &pairing.challenge,
            &given.passkey,
            self.engine.now(),
        )?;
        self.engine.pair_phone(CallerContext::owner(), &phone)?;
        self.pairing = None;
        let name = phone.name.clone();
        if let Some(paired) = &self.paired {
            let _ = paired.try_send(phone);
        }
        Ok(json!({ "name": name }))
    }

    fn start(&mut self, now: Instant) -> Answer {
        if self.challenges.len() >= MAX_CHALLENGES {
            self.challenges.remove(0);
        }
        let challenge = random_bytes();
        self.challenges.push((challenge, now + SIGNING_TIME));
        Ok(json!({ "challenge": encode(&challenge) }))
    }

    fn open(&mut self, body: &[u8], now: Instant) -> Answer {
        #[derive(Deserialize)]
        struct Input {
            assertion: Assertion,
        }
        let Input { assertion } = input(body)?;
        let phones = self.phones()?;
        let phone = phones
            .iter()
            .find(|p| p.credential_id == assertion.credential_id)
            .ok_or_else(|| refuse("This phone is not paired, or was removed."))?;
        // A challenge serves once.
        let used = self
            .challenges
            .iter()
            .position(|(challenge, _)| phone.verify(challenge, &assertion).is_ok())
            .ok_or_else(|| refuse("The passkey was not accepted. Try again."))?;
        self.challenges.remove(used);
        let token = encode(&random_bytes::<32>());
        self.sessions.insert(
            token.clone(),
            Session {
                phone: phone.id.clone(),
                until: now + SESSION_TIME,
                waiting: None,
            },
        );
        Ok(json!({ "token": token }))
    }

    fn requests(&mut self) -> Answer {
        let records = self.engine.list_approvals(CallerContext::owner())?;
        let now = self.engine.now();
        let mut open: Vec<_> = records
            .iter()
            .filter(|r| {
                matches!(
                    r.status_at(now),
                    ApprovalStatus::Pending | ApprovalStatus::Approved
                )
            })
            .collect();
        open.sort_by_key(|r| r.status_at(now) != ApprovalStatus::Pending);
        let requests: Vec<Value> = open
            .iter()
            .map(|r| json!({ "request": r.view(now), "seen": r.fingerprint() }))
            .collect();
        Ok(json!({ "requests": requests }))
    }

    fn prepare(&mut self, token: &str, body: &[u8], now: Instant) -> Answer {
        #[derive(Deserialize)]
        struct Input {
            id: String,
            seen: String,
            minutes: Option<i64>,
        }
        let given: Input = input(body)?;
        let owner = CallerContext::owner();
        let shown = self.engine.approval(owner, &given.id)?;
        if shown.fingerprint() != given.seen {
            return Err(refuse(
                "The request changed after it was shown. Reload the page.",
            ));
        }
        let (mode, minutes) = match given.minutes {
            Some(minutes) => (ApprovalMode::Until, minutes),
            None => (ApprovalMode::Once, DEFAULT_ONCE_MINUTES),
        };
        let approval = self
            .engine
            .unsigned_approval(owner, &shown, mode, minutes)?;
        let challenge = encode(&approval.challenge()?);
        let session = self.sessions.get_mut(token).ok_or_else(unauthorized)?;
        session.waiting = Some((approval, now + SIGNING_TIME));
        Ok(json!({ "challenge": challenge }))
    }

    fn approve(&mut self, token: &str, body: &[u8], now: Instant) -> Answer {
        #[derive(Deserialize)]
        struct Input {
            id: String,
            assertion: Assertion,
        }
        let given: Input = input(body)?;
        let session = self.sessions.get_mut(token).ok_or_else(unauthorized)?;
        let (approval, _) = session
            .waiting
            .take()
            .filter(|(approval, until)| *until > now && approval.record().id == given.id)
            .ok_or_else(|| refuse("That took too long. Approve it again."))?;
        let record =
            self.engine
                .approve_on_phone(CallerContext::owner(), &approval, &given.assertion)?;
        println!(
            "{} Approved '{}' for {}, until {}",
            "✓".green(),
            record.id,
            record.agent,
            record.expires_at
        );
        Ok(json!({}))
    }
}

// ─── HTTP ─────────────────────────────────────────────────

async fn accept(listener: tokio::net::TcpListener, page: Page) {
    let connections = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok(permit) = connections.clone().acquire_owned().await else {
            return;
        };
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let page = page.clone();
        tokio::spawn(async move {
            let service = hyper::service::service_fn(move |request| {
                let page = page.clone();
                async move { Ok::<_, Infallible>(respond(&page, request).await) }
            });
            let connection = hyper::server::conn::http1::Builder::new()
                .keep_alive(false)
                .serve_connection(hyper_util::rt::TokioIo::new(stream), service);
            // A slow or silent client gives its place back.
            let _ = tokio::time::timeout(Duration::from_secs(20), connection).await;
            drop(permit);
        });
    }
}

async fn respond(page: &Page, request: Request<Incoming>) -> Response<Full<Bytes>> {
    let (parts, body) = request.into_parts();
    let path = parts.uri.path();
    if parts.method == Method::GET {
        let (kind, content) = match path {
            "/" => (
                "text/html; charset=utf-8",
                include_str!("phone_page/index.html"),
            ),
            "/app.js" => (
                "text/javascript; charset=utf-8",
                include_str!("phone_page/app.js"),
            ),
            "/app.css" => (
                "text/css; charset=utf-8",
                include_str!("phone_page/app.css"),
            ),
            "/icon.svg" => ("image/svg+xml", include_str!("phone_page/icon.svg")),
            _ => return response(StatusCode::NOT_FOUND, "text/plain", "Not found".into()),
        };
        return response(StatusCode::OK, kind, content.into());
    }
    let json_body = parts
        .headers
        .get(header::CONTENT_TYPE)
        .is_some_and(|kind| kind == "application/json");
    let answer = match path.strip_prefix("/api/") {
        Some(call) if parts.method == Method::POST && json_body => {
            let token = parts
                .headers
                .get(header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok()?.strip_prefix("Bearer "));
            match Limited::new(body, MAX_BODY).collect().await {
                Ok(body) => page.call(call, token, &body.to_bytes()),
                Err(_) => Err(refuse("The page sent too much.")),
            }
        }
        _ => Err(Refusal(StatusCode::NOT_FOUND, "Unknown request.".into())),
    };
    let (status, value) = match answer {
        Ok(value) => (StatusCode::OK, value),
        Err(Refusal(status, error)) => (status, json!({ "error": error })),
    };
    response(status, "application/json", value.to_string().into())
}

fn response(status: StatusCode, kind: &'static str, content: Bytes) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(content));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    for (name, value) in [
        (header::CONTENT_TYPE, kind),
        (header::CACHE_CONTROL, "no-store"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        ),
    ] {
        headers.insert(name, header::HeaderValue::from_static(value));
    }
    response
}
