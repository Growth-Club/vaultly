//! Final output boundary for front ends without MCP's response scrub.
//!
//! The agent-mode CLI prints engine results, provider responses and error
//! text from many places. Once it has unlocked, [`install`] redirects the
//! process's stdout and stderr file descriptors through pipes; relay threads
//! scrub every line against a fixed redaction set (all vault values, history
//! and trash values, and any master-password copy) before writing it to the
//! original descriptors. [`finish`] flushes, restores the descriptors and
//! waits for the relays; call it before the process exits.
//!
//! Lines are scrubbed one at a time, so a value split across lines is only
//! caught by the scrubber's partial-match rules.

#[cfg(unix)]
mod imp {
    use crate::scrubber::Scrubber;
    use std::io::{Read, Write};
    use std::os::unix::io::FromRawFd;
    use std::sync::{mpsc, Arc, Mutex};
    use std::time::Duration;
    use zeroize::Zeroizing;

    struct Active {
        saved: [i32; 2],
        done: Vec<mpsc::Receiver<()>>,
    }

    static ACTIVE: Mutex<Option<Active>> = Mutex::new(None);

    fn relay(read_fd: i32, write_fd: i32, scrubber: Arc<Scrubber>, done: mpsc::Sender<()>) {
        std::thread::spawn(move || {
            // SAFETY: we own read_fd (pipe read end); write_fd is a dup we keep
            // open until this thread has finished (see `finish`).
            let mut input = unsafe { std::fs::File::from_raw_fd(read_fd) };
            // SAFETY: write_fd stays open as said above, and ManuallyDrop leaves
            // closing it to its owner.
            let mut output =
                std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(write_fd) });
            let mut pending: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
            let mut buf = Zeroizing::new([0u8; 8192]);
            let emit = |bytes: &[u8], output: &mut std::fs::File| {
                let text = String::from_utf8_lossy(bytes);
                let clean = scrubber.scrub(&text);
                let _ = output.write_all(clean.as_bytes());
                let _ = output.flush();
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

    pub fn install(values: &[String]) -> std::io::Result<()> {
        let mut active = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
        if active.is_some() {
            return Ok(());
        }
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        let refs: Vec<&str> = values.iter().map(String::as_str).collect();
        let scrubber = Arc::new(Scrubber::new(&refs));
        let mut saved = [-1i32; 2];
        let mut done = Vec::new();
        for (i, fd) in [1i32, 2i32].into_iter().enumerate() {
            let mut pipe = [0i32; 2];
            // SAFETY: plain descriptor syscalls on valid arguments; every
            // failure path closes what it opened.
            unsafe {
                if libc::pipe(pipe.as_mut_ptr()) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                libc::fcntl(pipe[0], libc::F_SETFD, libc::FD_CLOEXEC);
                libc::fcntl(pipe[1], libc::F_SETFD, libc::FD_CLOEXEC);
                let copy = libc::dup(fd);
                if copy < 0 || libc::dup2(pipe[1], fd) < 0 {
                    let err = std::io::Error::last_os_error();
                    libc::close(pipe[0]);
                    libc::close(pipe[1]);
                    if copy >= 0 {
                        libc::close(copy);
                    }
                    return Err(err);
                }
                libc::fcntl(copy, libc::F_SETFD, libc::FD_CLOEXEC);
                libc::close(pipe[1]);
                saved[i] = copy;
            }
            let (tx, rx) = mpsc::channel();
            relay(pipe[0], saved[i], Arc::clone(&scrubber), tx);
            done.push(rx);
        }
        *active = Some(Active { saved, done });
        Ok(())
    }

    pub fn finish() {
        let Some(active) = ACTIVE.lock().unwrap_or_else(|e| e.into_inner()).take() else {
            return;
        };
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        // Point 1/2 back at the original descriptors; this closes our last
        // reference to each pipe's write end, so the relays see EOF.
        for (i, fd) in [1i32, 2i32].into_iter().enumerate() {
            // SAFETY: `saved[i]` is a descriptor we dup'ed in `install`.
            unsafe {
                libc::dup2(active.saved[i], fd);
            }
        }
        // A child that inherited a pipe end could keep it open; never hang.
        // The saved descriptors stay open (the process is about to exit), so
        // a late relay write can never land on a reused descriptor number.
        for rx in &active.done {
            let _ = rx.recv_timeout(Duration::from_secs(3));
        }
    }
}

/// Route stdout/stderr through a scrubber for the rest of the process.
#[cfg(unix)]
pub fn install(values: &[String]) -> std::io::Result<()> {
    imp::install(values)
}

/// Flush and restore stdout/stderr; idempotent.
#[cfg(unix)]
pub fn finish() {
    imp::finish()
}

#[cfg(not(unix))]
pub fn install(_values: &[String]) -> std::io::Result<()> {
    Ok(())
}

#[cfg(not(unix))]
pub fn finish() {}
