//! An agent that is refused again and again is paused for a while.
//!
//! A refusal is an answer too: it says what exists and what the policy looks
//! like. A hijacked or confused agent that keeps trying therefore stops after
//! [`REFUSALS`] of them, and the owner is told. The count belongs to the
//! agent's name and is shared by every process that uses the store.

use crate::error::{Result, VaultError};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Seek, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// Refused calls within [`WINDOW_MINUTES`] that pause an agent.
pub const REFUSALS: usize = 20;
pub const WINDOW_MINUTES: i64 = 10;
pub const PAUSE_MINUTES: i64 = 30;
/// How long an ended pause is still shown to the owner.
const REMEMBER_DAYS: i64 = 7;

const FILE: &str = "refusals.json";

/// A pause that is active, or that ended within the last days.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Pause {
    pub agent: String,
    pub until: DateTime<Utc>,
    pub active: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Entry {
    /// When calls were refused, in milliseconds.
    refused: Vec<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    paused_until: Option<i64>,
}

impl Entry {
    fn until(&self, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        let until = DateTime::from_timestamp_millis(self.paused_until?)?;
        // A clock that was set back must not turn minutes into years.
        let plausible = until - now <= Duration::minutes(PAUSE_MINUTES);
        (plausible && now - until < Duration::days(REMEMBER_DAYS)).then_some(until)
    }
}

type State = BTreeMap<String, Entry>;

/// Every pause to enforce or to show.
pub fn pauses(dir: &Path, now: DateTime<Utc>) -> Result<Vec<Pause>> {
    if !dir.join(FILE).exists() {
        return Ok(Vec::new());
    }
    with_state(dir, |state| {
        let pause = |(agent, entry): (&String, &Entry)| {
            let until = entry.until(now)?;
            Some(Pause {
                agent: agent.clone(),
                until,
                active: until > now,
            })
        };
        (state.iter().filter_map(pause).collect(), false)
    })
}

/// Count one refused call. Returns the end of the pause that it started.
pub fn count_refusal(dir: &Path, agent: &str, now: DateTime<Utc>) -> Result<Option<DateTime<Utc>>> {
    with_state(dir, |state| {
        let entry = state.entry(agent.to_string()).or_default();
        if entry.until(now).is_some_and(|until| until > now) {
            return (None, false);
        }
        let now_ms = now.timestamp_millis();
        let start = (now - Duration::minutes(WINDOW_MINUTES)).timestamp_millis();
        entry.refused.retain(|at| *at > start && *at <= now_ms);
        entry.refused.push(now_ms);
        let started = (entry.refused.len() >= REFUSALS).then(|| {
            entry.refused.clear();
            now + Duration::minutes(PAUSE_MINUTES)
        });
        if let Some(until) = started {
            entry.paused_until = Some(until.timestamp_millis());
        }
        (started, true)
    })
}

/// Forget the refusals and the pause of `agent`, or of every agent for `*`.
/// Returns whether there was a pause to enforce or to show.
pub fn resume(dir: &Path, agent: &str, now: DateTime<Utc>) -> Result<bool> {
    if !dir.join(FILE).exists() {
        return Ok(false);
    }
    with_state(dir, |state| {
        let mut paused = false;
        state.retain(|name, entry| {
            let named = agent == "*" || name == agent;
            paused |= named && entry.until(now).is_some();
            !named
        });
        (paused, true)
    })
}

/// Run `f` on the counts under an exclusive lock, and write them back when it
/// says that they changed. A file that cannot be parsed starts again empty,
/// like the rate limit's.
fn with_state<T>(dir: &Path, f: impl FnOnce(&mut State) -> (T, bool)) -> Result<T> {
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join(FILE))?;
    file.lock()?;
    let mut raw = String::new();
    file.read_to_string(&mut raw)?;
    let mut state: State = serde_json::from_str(&raw).unwrap_or_default();
    let (out, changed) = f(&mut state);
    if changed {
        let json = serde_json::to_vec(&state).map_err(VaultError::from)?;
        file.set_len(0)?;
        file.rewind()?;
        file.write_all(&json)?;
        file.sync_data()?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(minute: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000, 0).unwrap() + Duration::minutes(minute)
    }

    fn refuse(dir: &Path, agent: &str, times: usize, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        (0..times).fold(None, |last, _| {
            count_refusal(dir, agent, now).unwrap().or(last)
        })
    }

    #[test]
    fn only_many_refusals_in_a_short_time_pause_an_agent() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        assert_eq!(refuse(dir, "a", REFUSALS - 1, at(0)), None);
        // The earlier ones no longer count.
        assert_eq!(refuse(dir, "a", REFUSALS - 1, at(WINDOW_MINUTES)), None);
        assert!(pauses(dir, at(WINDOW_MINUTES)).unwrap().is_empty());
        let end = at(WINDOW_MINUTES + PAUSE_MINUTES);
        assert_eq!(refuse(dir, "a", 1, at(WINDOW_MINUTES)), Some(end));
        // Refusals during the pause do not make it longer.
        assert_eq!(refuse(dir, "a", REFUSALS, at(WINDOW_MINUTES + 1)), None);
        assert_eq!(refuse(dir, "b", REFUSALS - 1, at(WINDOW_MINUTES)), None);

        let shown = pauses(dir, at(WINDOW_MINUTES + 1)).unwrap();
        assert_eq!(shown.len(), 1);
        assert!(shown[0].active && shown[0].agent == "a" && shown[0].until == end);
        // It ends by itself, and stays visible for some days.
        assert!(!pauses(dir, end).unwrap()[0].active);
        assert!(pauses(dir, end + Duration::days(REMEMBER_DAYS))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn the_owner_can_end_a_pause_and_a_clock_set_back_does_not_extend_it() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        assert!(!resume(dir, "a", at(0)).unwrap());
        for agent in ["a", "b", "c"] {
            assert!(refuse(dir, agent, REFUSALS, at(0)).is_some());
        }
        assert!(resume(dir, "a", at(1)).unwrap());
        assert!(!resume(dir, "a", at(1)).unwrap());
        assert_eq!(pauses(dir, at(1)).unwrap().len(), 2);
        assert!(pauses(dir, at(-60)).unwrap().is_empty());
        assert!(resume(dir, "*", at(1)).unwrap());
        assert!(pauses(dir, at(1)).unwrap().is_empty());
    }
}
