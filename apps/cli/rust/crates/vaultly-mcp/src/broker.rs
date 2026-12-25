//! Experimental: one Vaultly server for agents that run as other OS users.
//!
//! The stdio server runs as the agent's own user, so the agent's processes
//! can read the store files, and on Linux the saved master password. A broker
//! runs as the user that owns the store. An agent's MCP client reaches it
//! through a Unix socket ([`connect`]), and the kernel, not the client, says
//! which user connects. That user decides the policy identity.
//!
//! Tools that work on the caller's files or run repository code are not
//! offered ([`NOT_OFFERED_BY_BROKER`](crate::NOT_OFFERED_BY_BROKER)). For a
//! deployment, [`connect`] builds as the agent's user and sends the finished
//! files (`crate::handover`).

use std::collections::BTreeMap;
use std::io::{BufReader, Error, Result, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use vaultly_core::engine::handover::HandedFiles;
use vaultly_core::{CallerContext, VaultEngine};

use crate::handover::{self, Receiving, Sending};
use crate::{read_capped_line, Inbound, Session, MAX_MESSAGE_BYTES, SHUTDOWN_GRACE};

/// Held while a broker serves a store. It names the agents served.
pub const LOCK_FILE: &str = "broker.lock";
/// Connections one agent may have open, so that it cannot shut out the others.
const MAX_CLIENTS: usize = 8;
/// A client that does not read its answers is dropped after this long.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// How often the broker checks that the store is still unlocked.
const SESSION_CHECK: Duration = Duration::from_secs(1);

/// `NAME=UID` as the owner types it.
pub fn parse_agent(raw: &str) -> std::result::Result<(u32, String), String> {
    let (name, uid) = raw
        .split_once('=')
        .ok_or("use NAME=UID, for example claude-code=1001 (`id -u USER` prints the number)")?;
    vaultly_core::policy::validate_agent_identity(name)?;
    let uid = uid
        .parse()
        .map_err(|_| format!("'{uid}' is not a user id; `id -u USER` prints it"))?;
    Ok((uid, name.to_string()))
}

/// The agents a running broker serves from `store`, or `None` without one.
pub fn running(store: &Path) -> Option<String> {
    let file = std::fs::File::open(store.join(LOCK_FILE)).ok()?;
    // SAFETY: flock on a descriptor this function owns. Closing it releases
    // the lock.
    let free = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0;
    (!free).then(|| std::fs::read_to_string(store.join(LOCK_FILE)).unwrap_or_default())
}

/// Serve `agents` (user id to policy identity) from an unlocked engine until
/// the process is told to stop or the session ends. Agents cannot unlock
/// through a broker, so one with a locked store would only return errors.
pub async fn serve(
    engine: VaultEngine,
    socket: PathBuf,
    agents: BTreeMap<u32, String>,
) -> Result<()> {
    let served: Vec<String> = agents
        .iter()
        .map(|(uid, name)| format!("{name} (user {uid})"))
        .collect();
    // SAFETY: geteuid has no preconditions.
    if let Some(name) = agents.get(&unsafe { libc::geteuid() }) {
        eprintln!(
            "⚠ '{name}' runs as the same user as this broker, so it can read the store without it."
        );
    }
    let _lock = hold_lock(engine.store().dir(), &served.join(", "))?;
    HandedFiles::clear(engine.store().dir())?;
    let listener = bind(&socket)?;
    let engine = Arc::new(Mutex::new(engine));
    // Each open connection holds a copy of its agent's lock, which also
    // counts them. Whoever sends a build takes the lock.
    let agents: BTreeMap<u32, (String, Arc<Mutex<()>>)> = agents
        .into_iter()
        .map(|(uid, name)| (uid, (name, Arc::default())))
        .collect();
    let runtime = tokio::runtime::Handle::current();
    let shutdown = crate::shutdown_signal_handler();
    tokio::pin!(shutdown);
    eprintln!(
        "✓ Vaultly broker (experimental) serves {} on {}",
        served.join(", "),
        socket.display()
    );
    let mut check = tokio::time::interval(SESSION_CHECK);
    let mut session_ended = false;
    loop {
        let stream = tokio::select! {
            _ = &mut shutdown => break,
            _ = check.tick() => {
                // A running call holds the engine; look again after it.
                if engine.try_lock().is_ok_and(|mut engine| !engine.is_unlocked()) {
                    session_ended = true;
                    break;
                }
                continue;
            }
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => stream,
                Err(e) => {
                    eprintln!("⚠ Could not accept a connection: {e}");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
            },
        };
        let uid = match stream.peer_cred() {
            Ok(peer) => peer.uid(),
            Err(e) => {
                eprintln!("⚠ Refused a connection from an unknown user: {e}");
                continue;
            }
        };
        let Some((agent, open)) = agents.get(&uid) else {
            eprintln!("⚠ Refused a connection from user {uid}");
            lock(&engine).audit(
                "BROKER_REFUSED",
                &format!("user={uid}"),
                &CallerContext::agent("unknown"),
            );
            continue;
        };
        if Arc::strong_count(open) > MAX_CLIENTS {
            eprintln!("⚠ Refused a connection from user {uid}: {MAX_CLIENTS} are open");
            continue;
        }
        let prepared = Session::new(agent)
            .map_err(Error::other)
            .and_then(|session| {
                let stream = stream.into_std()?;
                stream.set_nonblocking(false)?;
                stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
                Ok((stream, session.behind_broker()))
            });
        let (stream, session) = match prepared {
            Ok(prepared) => prepared,
            Err(e) => {
                eprintln!("⚠ Could not serve user {uid}: {e}");
                continue;
            }
        };
        let (engine, open, runtime) = (engine.clone(), open.clone(), runtime.clone());
        // A thread for each client: one that is slow only delays itself. The
        // calls themselves run one at a time.
        std::thread::spawn(move || {
            let _ = serve_client(stream, session, &engine, &open, &runtime);
        });
    }
    let _ = std::fs::remove_file(&socket);
    if session_ended {
        return Err(Error::other(
            "the session ended and the key was wiped, so the broker stopped; start it again to continue",
        ));
    }
    // Let a running call finish, as the stdio server does.
    let deadline = Instant::now() + SHUTDOWN_GRACE;
    while Instant::now() < deadline {
        if let Ok(mut engine) = engine.try_lock() {
            engine.lock(CallerContext::owner());
            eprintln!("✓ Vaultly broker stopped; key wiped.");
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(Error::other(
        "a call was still running when the broker stopped",
    ))
}

fn serve_client(
    stream: std::os::unix::net::UnixStream,
    mut session: Session,
    engine: &Mutex<VaultEngine>,
    place: &Mutex<()>,
    runtime: &tokio::runtime::Handle,
) -> Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let ctx = session.ctx.clone();
    let mut out = stream;
    loop {
        let answer = match read_capped_line(&mut reader, MAX_MESSAGE_BYTES) {
            Inbound::Line(raw) => match handover::opened(&raw) {
                None => runtime.block_on(session.answer(&mut lock(engine), &raw)),
                Some(message) => {
                    let mut receiving = Receiving {
                        reader: &mut reader,
                        stream: &out,
                        engine,
                        ctx: &ctx,
                        place,
                    };
                    let Some(received) = receiving.receive(&message)? else {
                        continue;
                    };
                    let handover = received.handover;
                    runtime.block_on(session.answer_with(&mut lock(engine), &message, handover))
                }
            },
            Inbound::TooLong => Some(session.refuse_oversized(&mut lock(engine))),
            Inbound::Eof => return Ok(()),
            Inbound::Failed(e) => return Err(e),
        };
        if let Some(answer) = answer {
            out.write_all(format!("{answer}\n").as_bytes())?;
        }
    }
}

/// A call that panicked must not stop the broker for the other agents.
pub(crate) fn lock(engine: &Mutex<VaultEngine>) -> std::sync::MutexGuard<'_, VaultEngine> {
    engine.lock().unwrap_or_else(PoisonError::into_inner)
}

fn hold_lock(store: &Path, served: &str) -> Result<std::fs::File> {
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(store.join(LOCK_FILE))?;
    // SAFETY: flock on a descriptor we own; it is released when it closes.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(Error::other("another broker already serves this store"));
    }
    file.set_len(0)?;
    file.write_all(served.as_bytes())?;
    Ok(file)
}

/// Whether another user could put a different socket in this directory.
fn check_directory(socket: &Path) -> Result<std::fs::Metadata> {
    let dir = match socket.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let info = std::fs::metadata(dir)?;
    if info.mode() & 0o022 != 0 {
        return Err(Error::other(format!(
            "other users can write to {}; use a directory only the broker's user can write to",
            dir.display()
        )));
    }
    Ok(info)
}

fn bind(socket: &Path) -> Result<UnixListener> {
    check_directory(socket)?;
    if let Ok(info) = std::fs::symlink_metadata(socket) {
        // Left by a broker that was killed. The lock says none runs now.
        if !info.file_type().is_socket() {
            return Err(Error::other(format!(
                "{} exists and is not a socket",
                socket.display()
            )));
        }
        std::fs::remove_file(socket)?;
    }
    let listener = UnixListener::bind(socket)?;
    // Connecting takes write permission. Who is served is decided for each
    // connection, by its user id.
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o666))?;
    Ok(listener)
}

/// The agent's side: join its MCP client's stdio to the broker, and build here
/// what a call deploys.
pub async fn connect(socket: &Path) -> Result<()> {
    let owner = check_directory(socket)?.uid();
    let stream = UnixStream::connect(socket).await?;
    if stream.peer_cred()?.uid() != owner {
        return Err(Error::other(
            "the broker does not run as the user that owns the socket's directory",
        ));
    }
    let (from_broker, to_broker) = stream.into_split();
    let (replies_in, replies) = tokio::sync::mpsc::channel(1);
    let stdout = tokio::sync::Mutex::new(tokio::io::stdout());
    let print = async |line: &[u8]| {
        let mut stdout = stdout.lock().await;
        stdout.write_all(line).await?;
        stdout.flush().await
    };
    let answers = async {
        let mut from_broker = tokio::io::BufReader::new(from_broker);
        let mut line = Vec::new();
        while from_broker.read_until(b'\n', &mut line).await? > 0 {
            match handover::from_broker(&line) {
                Some(reply) => _ = replies_in.send(reply).await,
                None => print(&line).await?,
            }
            line.clear();
        }
        Ok(())
    };
    let requests = async {
        let mut sending = Sending {
            to_broker,
            replies,
            engine: VaultEngine::new(None),
        };
        let mut stdin = tokio::io::BufReader::new(tokio::io::stdin());
        let mut line = Vec::new();
        while stdin.read_until(b'\n', &mut line).await? > 0 {
            if let Some(answer) = sending.forward(&line).await? {
                print(format!("{answer}\n").as_bytes()).await?;
            }
            line.clear();
        }
        sending.to_broker.shutdown().await
    };
    tokio::pin!(answers);
    tokio::select! {
        ended = &mut answers => return ended,
        // An error means that the broker is gone, which `answers` sees too.
        _ = requests => {}
    }
    // The broker closes the connection after its last answer.
    answers.await
}
