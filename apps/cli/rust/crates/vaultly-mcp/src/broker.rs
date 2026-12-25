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

use std::path::Path;

use vaultly_core::platform::try_lock_shared;

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub(crate) use unix::lock;
#[cfg(unix)]
pub use unix::{connect, serve};

/// Held while a broker serves a store. It names the agents served.
pub const LOCK_FILE: &str = "broker.lock";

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
    // Closing the file releases the lock.
    let free = try_lock_shared(&file).is_ok();
    (!free).then(|| std::fs::read_to_string(store.join(LOCK_FILE)).unwrap_or_default())
}
