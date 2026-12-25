//! Final output boundary for front ends without MCP's response scrub.
//!
//! The agent-mode CLI prints engine results, provider responses and error
//! text from many places. Once it has unlocked, [`install`] redirects the
//! process's stdout and stderr through pipes; relay threads
//! scrub every line against a fixed redaction set (all vault values, history
//! and trash values, and any master-password copy) before writing it to the
//! original destinations. [`finish`] flushes, restores the streams and
//! waits for the relays; call it before the process exits.
//!
//! Lines are scrubbed one at a time, so a value split across lines is only
//! caught by the scrubber's partial-match rules.

use crate::platform::{Destination, Diverted};
use crate::scrubber::Scrubber;
use std::io::{Read, Write};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;
use zeroize::Zeroizing;

static ACTIVE: Mutex<Vec<(Diverted, mpsc::Receiver<()>)>> = Mutex::new(Vec::new());

fn relay(
    mut input: std::fs::File,
    mut output: Destination,
    scrubber: Arc<Scrubber>,
    done: mpsc::Sender<()>,
) {
    std::thread::spawn(move || {
        let mut pending: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
        let mut buf = Zeroizing::new([0u8; 8192]);
        let emit = |bytes: &[u8], output: &mut Destination| {
            let text = String::from_utf8_lossy(bytes);
            let _ = output.write(&scrubber.scrub(&text));
        };
        loop {
            match input.read(&mut buf[..]) {
                Ok(0) => break,
                Ok(n) => {
                    pending.extend_from_slice(&buf[..n]);
                    if let Some(last_newline) = pending.iter().rposition(|b| *b == b'\n') {
                        let rest = pending.split_off(last_newline + 1);
                        emit(&pending, &mut output);
                        pending.clear();
                        pending.extend_from_slice(&rest);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        if !pending.is_empty() {
            emit(&pending, &mut output);
        }
        let _ = done.send(());
    });
}

fn flush() {
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
}

/// Route stdout/stderr through a scrubber for the rest of the process.
pub fn install(values: &[String]) -> std::io::Result<()> {
    let mut active = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
    if !active.is_empty() {
        return Ok(());
    }
    flush();
    let refs: Vec<&str> = values.iter().map(String::as_str).collect();
    let scrubber = Arc::new(Scrubber::new(&refs));
    for fd in [1, 2] {
        let (diverted, input, output) = Diverted::start(fd)?;
        let (tx, rx) = mpsc::channel();
        relay(input, output, Arc::clone(&scrubber), tx);
        active.push((diverted, rx));
    }
    Ok(())
}

/// Flush and restore stdout/stderr; idempotent.
pub fn finish() {
    let mut active = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
    if active.is_empty() {
        return;
    }
    flush();
    let (streams, relays): (Vec<_>, Vec<_>) = active.drain(..).unzip();
    for stream in streams {
        stream.stop();
    }
    // A child that inherited a pipe end could keep it open; never hang.
    for done in &relays {
        let _ = done.recv_timeout(Duration::from_secs(3));
    }
}
