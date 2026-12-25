//! How a finished build gets from the agent's side of a broker to the store's.
//!
//! `vaultly broker connect` passes messages on unread, except calls that are
//! about the agent's repository. For those it opens this dialogue, on the same
//! connection:
//!
//! | From | Message |
//! |---|---|
//! | agent | request `vaultly/handover` with the client's message |
//! | broker | `{"target": ...}`: the registered target, or null when there is nothing to hand over |
//! | agent | `{"revision": ...}`: the commit that is checked out |
//! | broker | `{"send": true}`, or false when the call is refused anyway |
//! | agent | one line for each file, followed by its contents; then `"done"` or `"abort"` |
//!
//! After that the broker answers the client's message, unless the agent's side
//! aborted. The broker trusts nothing here: an agent can write to the socket
//! itself. It takes contents, never paths to open.

use std::io::{BufRead, Error, ErrorKind, Read, Result, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use tokio::net::unix::OwnedWriteHalf;
use tokio::sync::mpsc::Receiver;
use vaultly_core::deploy::repository_revision;
use vaultly_core::engine::handover::{read_entry, HandedFiles, Handover, BUILD_TIMEOUT};
use vaultly_core::{CallerContext, DeploymentTarget, VaultEngine, VaultError};

use crate::{broker, read_capped_line, Inbound, MAX_MESSAGE_BYTES};

const METHOD: &str = "vaultly/handover";
/// Id of the broker's messages in this dialogue.
const ID: &str = "vaultly-handover";
/// A line that announces a file: its path and size.
const MAX_LINE_BYTES: usize = 16 * 1024;
/// A side that says nothing for this long is gone.
const IDLE: Duration = Duration::from_secs(30);
/// Longest transfer of one build.
const TRANSFER: Duration = Duration::from_secs(600);

#[derive(Serialize, Deserialize)]
struct Begin {
    revision: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Frame {
    File { path: String, size: u64 },
    Done,
    Abort,
}

/// What a client's message needs of the repository.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Needs {
    Commit,
    Settings,
    Build,
}

/// The target a message is about, if its call needs something of the
/// repository.
fn subject(message: &Value) -> Option<(&str, Needs)> {
    if message["method"] != "tools/call" || !crate::valid_id(&message["id"]) {
        return None;
    }
    let arguments = &message["params"]["arguments"];
    let (arguments, needs) = match message["params"]["name"].as_str()? {
        "deploy_target" => (arguments, Needs::Build),
        "deploy_target_preflight" => (arguments, Needs::Settings),
        "approval_request" if arguments["tool"] == "deploy_target" => {
            (&arguments["arguments"], Needs::Commit)
        }
        _ => return None,
    };
    Some((arguments["targetId"].as_str()?, needs))
}

// ─── The broker's side ────────────────────────────────────

/// The client's message in `raw`, if the agent's side opens the dialogue.
pub(crate) fn opened(raw: &[u8]) -> Option<Value> {
    let marker = METHOD.as_bytes();
    if !raw.windows(marker.len()).any(|part| part == marker) {
        return None;
    }
    let mut request: Value = serde_json::from_slice(raw).ok()?;
    (request["method"] == METHOD).then(|| request["params"]["message"].take())
}

/// Reads until a moment, whatever the other side does.
struct Until<'a, R> {
    from: &'a mut R,
    end: Instant,
}

impl<R> Until<'_, R> {
    fn check(&self) -> Result<()> {
        if Instant::now() < self.end {
            Ok(())
        } else {
            Err(Error::from(ErrorKind::TimedOut))
        }
    }
}

impl<R: Read> Read for Until<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        self.check()?;
        self.from.read(buf)
    }
}

impl<R: BufRead> BufRead for Until<'_, R> {
    fn fill_buf(&mut self) -> Result<&[u8]> {
        self.check()?;
        self.from.fill_buf()
    }

    fn consume(&mut self, amount: usize) {
        self.from.consume(amount);
    }
}

fn next_line<T: for<'de> Deserialize<'de>>(reader: &mut impl BufRead) -> Result<T> {
    match read_capped_line(reader, MAX_LINE_BYTES) {
        Inbound::Line(line) => serde_json::from_slice(&line).map_err(Error::other),
        Inbound::TooLong => Err(Error::other("the line is too long")),
        Inbound::Eof => Err(Error::from(ErrorKind::UnexpectedEof)),
        Inbound::Failed(e) => Err(e),
    }
}

/// The broker's end of one connection.
pub(crate) struct Receiving<'a, R> {
    pub reader: &'a mut R,
    pub stream: &'a UnixStream,
    pub engine: &'a Mutex<VaultEngine>,
    pub ctx: &'a CallerContext,
    /// Held by the one build an agent may have under way.
    pub place: &'a Mutex<()>,
}

/// What the agent's side sent, until the call is answered.
pub(crate) struct Received<'a> {
    pub handover: Handover,
    _place: Option<MutexGuard<'a, ()>>,
}

impl<'a, R: BufRead> Receiving<'a, R> {
    /// Hold the dialogue about `message`. `None` when the agent's side aborted
    /// it and answers its client itself. An error ends the connection.
    pub fn receive(&mut self, message: &Value) -> Result<Option<Received<'a>>> {
        self.stream.set_read_timeout(Some(IDLE))?;
        let received = self.dialogue(message)?;
        self.stream.set_read_timeout(None)?;
        Ok(received)
    }

    fn say(&self, result: Value) -> Result<()> {
        let line = json!({ "jsonrpc": "2.0", "id": ID, "result": result });
        (&mut &*self.stream).write_all(format!("{line}\n").as_bytes())
    }

    fn dialogue(&mut self, message: &Value) -> Result<Option<Received<'a>>> {
        let mut received = Received {
            handover: Handover::default(),
            _place: None,
        };
        let subject = subject(message).and_then(|(id, needs)| {
            let target = broker::lock(self.engine).deployment_target(self.ctx, id);
            Some((target.ok()?, needs))
        });
        self.say(json!({ "target": subject.as_ref().map(|(target, _)| target) }))?;
        let Some((target, needs)) = subject else {
            return Ok(Some(received));
        };
        let begin: Begin = next_line(self.reader)?;
        received.handover.revision = begin
            .revision
            .filter(|id| matches!(id.len(), 40 | 64) && id.bytes().all(|b| b.is_ascii_hexdigit()));
        let revision = received.handover.revision.as_deref();
        let expected = needs != Needs::Commit
            && broker::lock(self.engine).expects_handover(&target, revision, self.ctx);
        if expected {
            received._place = self.place.try_lock().ok();
            if received._place.is_none() {
                received.handover.files = Err(
                    "another build of this agent is on its way to the broker; try again after it"
                        .into(),
                );
            }
        }
        let send = received._place.is_some();
        self.say(json!({ "send": send }))?;
        if !send {
            return Ok(Some(received));
        }
        match self.files()? {
            Some(files) => received.handover.files = files,
            None => return Ok(None),
        }
        Ok(Some(received))
    }

    /// The files, or why they cannot be used. What follows a refused file is
    /// read and dropped, so that the connection can go on.
    fn files(&mut self) -> Result<Option<std::result::Result<HandedFiles, String>>> {
        let store = broker::lock(self.engine).store().dir().clone();
        let mut files = HandedFiles::new(&store)
            .map_err(|e| format!("the broker cannot store the build ({})", e.code()));
        // The first line comes after the build.
        self.stream.set_read_timeout(Some(BUILD_TIMEOUT + IDLE))?;
        let mut frame = next_line(self.reader)?;
        self.stream.set_read_timeout(Some(IDLE))?;
        let reader = &mut Until {
            from: self.reader,
            end: Instant::now() + TRANSFER,
        };
        loop {
            match frame {
                Frame::File { path, size } => {
                    let mut contents = reader.by_ref().take(size);
                    let added = match &mut files {
                        Ok(files) => files.add(&path, size, &mut contents),
                        Err(_) => Ok(()),
                    };
                    if let Err(why) = added {
                        files = Err(why);
                    }
                    std::io::copy(&mut contents, &mut std::io::sink())?;
                    if contents.limit() > 0 {
                        return Err(Error::from(ErrorKind::UnexpectedEof));
                    }
                }
                Frame::Done => return Ok(Some(files)),
                Frame::Abort => return Ok(None),
            }
            frame = next_line(reader)?;
        }
    }
}

// ─── The agent's side ─────────────────────────────────────

/// Whether `line` is the broker's part of the dialogue, not an answer for the
/// client.
pub(crate) fn from_broker(line: &[u8]) -> Option<Value> {
    if !line.windows(ID.len()).any(|part| part == ID.as_bytes()) {
        return None;
    }
    let message: Value = serde_json::from_slice(line).ok()?;
    (message["id"] == ID).then_some(message)
}

/// The agent's end of the connection. Runs as the agent's user, in the
/// agent's repository.
pub(crate) struct Sending {
    pub to_broker: OwnedWriteHalf,
    /// The broker's part of the dialogue ([`from_broker`]).
    pub replies: Receiver<Value>,
    /// For running a build. It opens no store.
    pub engine: VaultEngine,
}

impl Sending {
    /// Pass one line of the client on. Returns the answer when the broker will
    /// not give one.
    pub async fn forward(&mut self, line: &[u8]) -> Result<Option<Value>> {
        let message = serde_json::from_slice::<Value>(line).ok();
        if let Some((message, (_, needs))) = message.as_ref().and_then(|m| Some((m, subject(m)?))) {
            let request = json!({ "jsonrpc": "2.0", "id": ID, "method": METHOD, "params": { "message": message } });
            // A longer line is refused, and the broker says so.
            if request.to_string().len() < MAX_MESSAGE_BYTES {
                return self.hand_over(message, needs, request).await;
            }
        }
        self.to_broker.write_all(line).await?;
        Ok(None)
    }

    async fn say(&mut self, line: &impl Serialize) -> Result<()> {
        let line = format!("{}\n", serde_json::to_string(line)?);
        self.to_broker.write_all(line.as_bytes()).await
    }

    async fn reply(&mut self) -> Result<Value> {
        let reply = self.replies.recv().await;
        let mut reply = reply.ok_or(ErrorKind::UnexpectedEof)?;
        Ok(reply["result"].take())
    }

    async fn hand_over(
        &mut self,
        message: &Value,
        needs: Needs,
        request: Value,
    ) -> Result<Option<Value>> {
        self.say(&request).await?;
        let mut reply = self.reply().await?;
        if reply.get("target").is_none() {
            // An older broker. Its answer to the call itself says enough.
            self.say(message).await?;
            return Ok(None);
        }
        let target = match serde_json::from_value(reply["target"].take())? {
            Some::<DeploymentTarget>(target) => target,
            None => return Ok(None),
        };
        let project = Path::new(&target.project_dir);
        let revision = repository_revision(project);
        self.say(&json!({ "revision": revision })).await?;
        if self.reply().await?["send"] != true {
            return Ok(None);
        }
        match self.send_files(&target, needs, revision).await {
            Ok(()) => {
                self.say(&Frame::Done).await?;
                Ok(None)
            }
            Err(e) => {
                self.say(&Frame::Abort).await?;
                Ok(Some(crate::tool_failure(message, &e)))
            }
        }
    }

    async fn send_files(
        &mut self,
        target: &DeploymentTarget,
        needs: Needs,
        revision: Option<String>,
    ) -> std::result::Result<(), VaultError> {
        let entries = if needs == Needs::Build {
            self.engine.build_for_handover(target).await?
        } else {
            self.engine.settings_for_handover(target)?
        };
        if repository_revision(Path::new(&target.project_dir)) != revision {
            return Err(VaultError::InvalidRequest(
                "another commit was checked out during the build; deploy again".into(),
            ));
        }
        for (path, file) in entries {
            let contents = read_entry(file.as_deref())?;
            let size = contents.len() as u64;
            self.say(&Frame::File { path, size }).await?;
            self.to_broker.write_all(&contents).await?;
        }
        Ok(())
    }
}
