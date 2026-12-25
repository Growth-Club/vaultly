//! `vaultly platform send` and `activity`: tell a self-hosted Platform about
//! finished operations, and read what is there. For the owner only, and only
//! when asked. What an event may hold is decided in
//! [`vaultly_core::engine::activity`].

use std::collections::VecDeque;

use colored::Colorize;
use reqwest::{RequestBuilder, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use vaultly_core::engine::activity::ActivityEvent;

use crate::{
    block_in_agent_mode, exit, fail, platform_client, platform_config_path, platform_token,
    print_json, quiet, read_platform_config, require_unlock, target_context, write_platform_config,
    PlatformConfig,
};

const PATH: &str = "/v1/admin/receipts";
/// Events that the Platform takes in one request.
const BATCH: usize = 100;
/// Events that the Platform returns in one answer.
const PAGE: usize = 1000;

fn stop(message: &str) -> ! {
    eprintln!("{} {message}", "✗".red());
    exit(1);
}

fn body(events: &[ActivityEvent]) -> String {
    json!({ "events": events }).to_string()
}

pub async fn send(preview: bool) {
    block_in_agent_mode("platform send");
    // A preview does not need a Platform.
    let mut config = if preview && !platform_config_path().exists() {
        None
    } else {
        Some(read_platform_config().unwrap_or_else(|e| stop(&e)))
    };
    let ctx = target_context();
    let mut engine = require_unlock();
    let last_sent = config.as_ref().and_then(|c| c.last_sent.as_deref());
    let activity = match engine.unsent_activity(last_sent, &ctx) {
        Ok(activity) => activity,
        Err(e) => fail(&e, false),
    };
    if !activity.chain_intact {
        eprintln!(
            "{} The audit log does not verify, so this may be incomplete or altered. Run: vaultly audit --verify",
            "⚠".yellow()
        );
    }
    let events = activity.events;
    if events.is_empty() {
        println!("Nothing new to send.");
        return;
    }
    let config = match &mut config {
        Some(config) if !preview => config,
        config => return show(&events, config.as_ref()),
    };

    let token = platform_token(config).unwrap_or_else(|e| stop(&e));
    let client = platform_client().unwrap_or_else(|e| stop(&e));
    let (mut sent, mut known) = (0, 0);
    for batch in events.chunks(BATCH) {
        let last = batch.last().map(|event| event.id.clone());
        // Nothing leaves without a record of it.
        let detail = format!(
            "url={} events={} last={}",
            engine.scrub_audit_field(&config.url),
            batch.len(),
            last.as_deref().unwrap_or("-")
        );
        if let Err(e) = engine.audit_required("PLATFORM_SEND", &detail, &ctx) {
            fail(&e, false);
        }
        let request = client
            .post(format!("{}{PATH}", config.url))
            .header("Content-Type", "application/json")
            .body(body(batch));
        let answer = ask::<Answer>(request, &token, &config.url).await;
        let answer = answer.and_then(|answer| match answer.recorded + answer.known {
            total if total == batch.len() => Ok(answer),
            _ => Err("The Platform did not confirm every event.".into()),
        });
        let answer = answer.unwrap_or_else(|e| {
            stop(&format!(
                "{e}\n  Confirmed: {sent} of {}. The next `platform send` continues there; an event that did arrive is not recorded twice.",
                events.len()
            ))
        });
        sent += batch.len();
        known += answer.known;
        config.last_sent = last;
        if let Err(e) = write_platform_config(config) {
            stop(&e);
        }
    }
    println!("{} Sent {sent} event(s) to {}", "✓".green(), config.url);
    if known > 0 {
        println!("  {known} of them were there already.");
    }
}

/// The body of each request, as it would be sent.
fn show(events: &[ActivityEvent], config: Option<&PlatformConfig>) {
    if !quiet() {
        let place = config.map_or("a Platform", |config| &config.url);
        println!(
            "`vaultly platform send` would send {} event(s) to {place}, with your token and nothing else:\n",
            events.len()
        );
    }
    for batch in events.chunks(BATCH) {
        println!("POST {PATH}\n{}", body(batch).replace("},{", "},\n{"));
    }
}

#[derive(Deserialize)]
struct Answer {
    recorded: usize,
    known: usize,
}

#[derive(Serialize, Deserialize)]
struct Listed {
    id: u64,
    ts: i64,
    label: String,
}

pub async fn list(limit: usize, json: bool) {
    block_in_agent_mode("platform activity");
    let mut config = read_platform_config().unwrap_or_else(|e| stop(&e));
    let token = platform_token(&mut config).unwrap_or_else(|e| stop(&e));
    let client = platform_client().unwrap_or_else(|e| stop(&e));
    // The Platform lists the oldest first.
    let mut newest: VecDeque<Listed> = VecDeque::new();
    let mut after = 0;
    loop {
        let url = format!("{}/v1/admin/events?limit={PAGE}&after={after}", config.url);
        let page: Vec<Listed> = ask(client.get(url), &token, &config.url)
            .await
            .unwrap_or_else(|e| stop(&e));
        let full = page.len() >= PAGE;
        for event in page {
            if event.id <= after {
                stop("The Platform returned events in the wrong order.");
            }
            after = event.id;
            newest.push_front(event);
            newest.truncate(limit);
        }
        if !full {
            break;
        }
    }
    if json {
        return print_json(&json!({ "events": newest }));
    }
    if newest.is_empty() {
        println!("No events.");
    }
    for event in newest {
        let at = chrono::DateTime::from_timestamp(event.ts, 0)
            .map(|at| at.format("%Y-%m-%d %H:%M").to_string())
            .unwrap_or_default();
        // Text from another machine must not control this terminal.
        let label: String = event.label.chars().filter(|c| !c.is_control()).collect();
        println!("  {at:<16}  {label}");
    }
}

/// Send `request` and read the answer, or say what the owner can do.
async fn ask<T: DeserializeOwned>(
    request: RequestBuilder,
    token: &str,
    url: &str,
) -> Result<T, String> {
    let response = request
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| format!("Platform unreachable: {e}"))?;
    let login = format!("VAULTLY_HUMAN_MODE=1 vaultly platform login --url {url}");
    match response.status() {
        status if status.is_success() => response
            .json()
            .await
            .map_err(|_| "The Platform's answer could not be read.".into()),
        StatusCode::UNAUTHORIZED => Err(format!(
            "The Platform does not accept the saved token. Sign in again: {login}"
        )),
        StatusCode::FORBIDDEN => Err(format!(
            "The saved token is a viewer token. This needs the admin token (PLATFORM_ADMIN_TOKEN): {login}"
        )),
        StatusCode::NOT_FOUND => Err(
            "This Platform is older than this version of Vaultly and does not take activity. Update it first."
                .into(),
        ),
        status => Err(format!("The Platform answered HTTP {status}.")),
    }
}
