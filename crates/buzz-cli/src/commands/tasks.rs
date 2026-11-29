//! Buzz task graph (NIP-TK) — `buzz task` subcommands.
//!
//! Tasks are kind:39110 parameterized-replaceable events processed
//! transactionally by the relay (state machine, atomic claims, leases).
//! Writes submit events; reads query stored events and reduce to the latest
//! state per task id.

use nostr::{EventBuilder, Kind, Tag};

use crate::client::{normalize_write_response, BuzzClient};
use crate::error::CliError;
use crate::validate::{parse_uuid, validate_hex64, validate_uuid};

/// Kind for Buzz tasks (NIP-TK).
const KIND_TASK: u16 = 39110;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Status {
    Waiting,
    Ready,
    Claimed,
    Blocked,
    Completed,
    Failed,
    Canceled,
}

impl Status {
    fn as_str(&self) -> &'static str {
        match self {
            Status::Waiting => "waiting",
            Status::Ready => "ready",
            Status::Claimed => "claimed",
            Status::Blocked => "blocked",
            Status::Completed => "completed",
            Status::Failed => "failed",
            Status::Canceled => "canceled",
        }
    }

    fn parse(s: &str) -> Result<Self, CliError> {
        match s {
            "waiting" => Ok(Status::Waiting),
            "ready" => Ok(Status::Ready),
            "claimed" => Ok(Status::Claimed),
            "blocked" => Ok(Status::Blocked),
            "completed" => Ok(Status::Completed),
            "failed" => Ok(Status::Failed),
            "canceled" => Ok(Status::Canceled),
            _ => Err(CliError::Usage(format!(
                "unknown status '{s}' (waiting|ready|claimed|blocked|completed|failed|canceled)"
            ))),
        }
    }
}

fn tag(name: &str, value: &str) -> Result<Tag, CliError> {
    Tag::parse([name, value]).map_err(|e| CliError::Other(format!("tag error: {e}")))
}

/// Parse content JSON; returns (title, description, result).
fn parse_content(raw: &str) -> (String, String, Option<String>) {
    let v: serde_json::Value = serde_json::from_str(raw).unwrap_or(serde_json::Value::Null);
    (
        v.get("title")
            .and_then(|t| t.as_str())
            .unwrap_or("")
            .to_string(),
        v.get("description")
            .and_then(|d| d.as_str())
            .unwrap_or("")
            .to_string(),
        v.get("result")
            .and_then(|r| r.as_str())
            .map(|s| s.to_string()),
    )
}

/// Extract the first value of a named tag from a raw event JSON.
fn tag_value(e: &serde_json::Value, name: &str) -> Option<String> {
    e.get("tags").and_then(|t| t.as_array()).and_then(|tags| {
        tags.iter().find_map(|t| {
            let arr = t.as_array()?;
            if arr.first().and_then(|v| v.as_str()) == Some(name) {
                arr.get(1).and_then(|v| v.as_str()).map(|s| s.to_string())
            } else {
                None
            }
        })
    })
}

/// All values of a named tag from a raw event JSON.
fn tag_values(e: &serde_json::Value, name: &str) -> Vec<String> {
    e.get("tags")
        .and_then(|t| t.as_array())
        .map(|tags| {
            tags.iter()
                .filter_map(|t| {
                    let arr = t.as_array()?;
                    if arr.first().and_then(|v| v.as_str()) == Some(name) {
                        arr.get(1).and_then(|v| v.as_str()).map(|s| s.to_string())
                    } else {
                        None
                    }
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Pick the latest raw event per d tag (created_at, then event id as a
/// deterministic tie-break).
fn latest_raw_event<'a>(events: &'a [serde_json::Value], d: &str) -> Option<&'a serde_json::Value> {
    events
        .iter()
        .filter(|e| tag_value(e, "d").as_deref() == Some(d))
        .max_by_key(|e| {
            (
                e.get("created_at").and_then(|c| c.as_u64()).unwrap_or(0),
                e.get("id")
                    .and_then(|i| i.as_str())
                    .unwrap_or("")
                    .to_string(),
            )
        })
}

/// Reduced view of a task: latest event per d tag.
fn reduce_latest(events: &[serde_json::Value]) -> Vec<serde_json::Value> {
    let mut latest: std::collections::HashMap<String, &serde_json::Value> =
        std::collections::HashMap::new();
    for e in events {
        let d = e
            .get("tags")
            .and_then(|t| t.as_array())
            .and_then(|tags| {
                tags.iter().find_map(|t| {
                    let arr = t.as_array()?;
                    if arr.first().and_then(|v| v.as_str()) == Some("d") {
                        arr.get(1).and_then(|v| v.as_str()).map(|s| s.to_string())
                    } else {
                        None
                    }
                })
            })
            .unwrap_or_default();
        let created = e.get("created_at").and_then(|c| c.as_u64()).unwrap_or(0);
        // Same-second ties resolve by event id for deterministic output.
        let tie = e.get("id").and_then(|i| i.as_str()).unwrap_or("");
        let newer = latest.get(&d).map(|c| {
            let c_created = c.get("created_at").and_then(|c| c.as_u64()).unwrap_or(0);
            let c_tie = c.get("id").and_then(|i| i.as_str()).unwrap_or("");
            (created, tie) > (c_created, c_tie)
        });
        if newer.unwrap_or(true) {
            latest.insert(d, e);
        }
    }
    latest
        .into_values()
        .map(|e| {
            let (title, description, result) = parse_content(
                e.get("content").and_then(|c| c.as_str()).unwrap_or(""),
            );
            let status = e
                .get("tags")
                .and_then(|t| t.as_array())
                .and_then(|tags| {
                    tags.iter().find_map(|t| {
                        let arr = t.as_array()?;
                        if arr.first().and_then(|v| v.as_str()) == Some("status") {
                            arr.get(1).and_then(|v| v.as_str()).map(|s| s.to_string())
                        } else {
                            None
                        }
                    })
                })
                .unwrap_or_default();
            serde_json::json!({
                "task_id": e.get("tags").and_then(|t| t.as_array()).and_then(|tags| tags.iter().find_map(|t| {
                    let arr = t.as_array()?;
                    if arr.first().and_then(|v| v.as_str()) == Some("d") {
                        arr.get(1).and_then(|v| v.as_str())
                    } else { None }
                })).unwrap_or(""),
                "status": status,
                "title": title,
                "description": description,
                "result": result,
                "pubkey": e.get("pubkey").and_then(|v| v.as_str()).unwrap_or(""),
                "created_at": e.get("created_at").and_then(|c| c.as_u64()).unwrap_or(0),
            })
        })
        .collect()
}

/// Create a task (status waiting, or ready when no prerequisites).
#[allow(clippy::too_many_arguments)]
pub async fn cmd_create(
    client: &BuzzClient,
    channel: &str,
    title: &str,
    description: Option<&str>,
    assignee: Option<&str>,
    parent: Option<&str>,
    needs: &[String],
    ready: bool,
) -> Result<(), CliError> {
    validate_uuid(channel)?;
    let channel = channel.to_string();
    let task_id = uuid::Uuid::new_v4();
    let mut assignee = assignee.map(|s| s.to_string());
    if let Some(a) = &assignee {
        validate_hex64(a)?;
        assignee = Some(a.to_lowercase());
    }
    let parent = parent.map(parse_uuid).transpose()?;
    let mut needs_ids = Vec::new();
    for n in needs {
        needs_ids.push(parse_uuid(n)?);
    }

    // A task with unmet prerequisites must be created as waiting; the relay
    // rejects ready-with-open-prereqs anyway, but we default sensibly.
    let status = if ready && needs_ids.is_empty() {
        Status::Ready
    } else {
        Status::Waiting
    };

    let content = serde_json::json!({
        "title": title,
        "description": description.unwrap_or(""),
    })
    .to_string();

    let mut tags = vec![
        tag("d", &task_id.to_string())?,
        tag("h", &channel)?,
        tag("status", status.as_str())?,
    ];
    if let Some(a) = &assignee {
        tags.push(tag("assignee", a)?);
    }
    if let Some(p) = parent {
        tags.push(tag("parent", &p.to_string())?);
    }
    for n in &needs_ids {
        tags.push(tag("needs", &n.to_string())?);
    }

    let builder = EventBuilder::new(Kind::Custom(KIND_TASK), &content).tags(tags);
    let event = client.sign_event(builder)?;
    let resp = client.submit_event(event).await?;
    let normalized = normalize_write_response(&resp);
    // Echo the task id so callers (agents) can chain claim/complete without
    // parsing the relay message.
    let out = match serde_json::from_str::<serde_json::Value>(&normalized) {
        Ok(mut v) => {
            v["task_id"] = serde_json::Value::String(task_id.to_string());
            v.to_string()
        }
        Err(_) => normalized,
    };
    println!("{out}");
    Ok(())
}

/// Transition a task to a new status (claim, release, block, cancel, fail).
pub async fn cmd_update(
    client: &BuzzClient,
    channel: &str,
    task: &str,
    status: &str,
    result: Option<&str>,
    lease_minutes: Option<u64>,
    evidence: Option<&str>,
) -> Result<(), CliError> {
    validate_uuid(channel)?;
    let task_id = parse_uuid(task)?;
    let status = Status::parse(status)?;

    let mut tags = vec![
        tag("d", &task_id.to_string())?,
        tag("h", channel)?,
        tag("status", status.as_str())?,
    ];
    if status == Status::Claimed {
        let mins = lease_minutes.unwrap_or(30).min(24 * 60);
        let lease_until = chrono::Utc::now() + chrono::Duration::minutes(mins as i64);
        tags.push(tag("lease", &lease_until.timestamp().to_string())?);
    }
    if let Some(ev) = evidence {
        tags.push(tag("evidence", ev)?);
    }

    let mut content = serde_json::Map::new();
    // Updates must carry a title; fetch the current one so callers can just
    // transition without re-stating metadata.
    let filter = serde_json::json!({
        "kinds": [KIND_TASK],
        "#h": [channel],
        "#d": [task_id.to_string()],
    });
    let resp = client.query(&filter).await?;
    let events: Vec<serde_json::Value> = serde_json::from_str(&resp).unwrap_or_default();
    // The raw latest event: source for the tags this transition must carry
    // forward (needs/assignee/parent) so the update doesn't wipe graph
    // metadata under replaceable semantics.
    let raw_latest = latest_raw_event(&events, &task_id.to_string());
    // NIP-33 LWW tie-break keeps the lowest event id at equal created_at, so
    // a transition submitted in the same second as the latest event can be
    // silently dropped. Bump created_at past the latest event's.
    let now_ts = chrono::Utc::now().timestamp().max(0) as u64;
    let created_at = raw_latest
        .and_then(|e| e.get("created_at").and_then(|c| c.as_u64()))
        .map_or(now_ts, |t| now_ts.max(t + 1));
    let latest = raw_latest.map(|e| {
        let (title, description, result) =
            parse_content(e.get("content").and_then(|c| c.as_str()).unwrap_or(""));
        serde_json::json!({
            "task_id": task_id.to_string(),
            "title": title,
            "description": description,
            "result": result,
        })
    });
    match &latest {
        Some(t) => {
            content.insert(
                "title".into(),
                t.get("title").cloned().unwrap_or(serde_json::json!("")),
            );
            content.insert(
                "description".into(),
                t.get("description")
                    .cloned()
                    .unwrap_or(serde_json::json!("")),
            );
        }
        None => {
            return Err(CliError::Usage(format!(
                "task {task_id} not found in channel {channel}"
            )));
        }
    }
    if let Some(r) = result {
        content.insert("result".into(), serde_json::Value::String(r.to_string()));
    }
    // Completion requires evidence — accept --evidence or reuse the latest
    // event's evidence (not any older revision's).
    if status == Status::Completed && evidence.is_none() {
        if let Some(prior) = raw_latest.and_then(|e| tag_value(e, "evidence")) {
            tags.push(tag("evidence", &prior)?);
        }
    }
    // Carry forward graph metadata the update doesn't otherwise assert, so a
    // transition preserves needs/assignee/parent instead of clearing them.
    if let Some(e) = raw_latest {
        for n in tag_values(e, "needs") {
            tags.push(tag("needs", &n)?);
        }
        if let Some(a) = tag_value(e, "assignee") {
            tags.push(tag("assignee", &a)?);
        }
        if let Some(p) = tag_value(e, "parent") {
            tags.push(tag("parent", &p)?);
        }
    }

    let builder = EventBuilder::new(
        Kind::Custom(KIND_TASK),
        serde_json::to_string(&content).unwrap_or_default().as_str(),
    )
    .custom_created_at(nostr::Timestamp::from(created_at))
    .tags(tags);
    let event = client.sign_event(builder)?;
    let resp = client.submit_event(event).await?;
    println!("{}", normalize_write_response(&resp));
    Ok(())
}

/// List tasks in a channel, optionally filtered by status.
pub async fn cmd_list(
    client: &BuzzClient,
    channel: &str,
    status: Option<&str>,
    limit: Option<u32>,
) -> Result<(), CliError> {
    validate_uuid(channel)?;
    if let Some(s) = status {
        Status::parse(s)?;
    }
    // Status filtering happens client-side below: NIP-12 tag filters only
    // support single-character tag names, so `#status` would not filter
    // server-side and would make --limit misleading.
    let filter = serde_json::json!({
        "kinds": [KIND_TASK],
        "#h": [channel],
        "limit": limit.unwrap_or(200).min(500),
    });
    let resp = client.query(&filter).await?;
    let events: Vec<serde_json::Value> = serde_json::from_str(&resp).unwrap_or_default();
    let reduced = reduce_latest(&events);
    let reduced: Vec<_> = match status {
        Some(s) => reduced
            .into_iter()
            .filter(|t| t.get("status").and_then(|v| v.as_str()) == Some(s))
            .collect(),
        None => reduced,
    };
    println!("{}", serde_json::to_string(&reduced).unwrap_or_default());
    Ok(())
}

/// Get one task's current state.
pub async fn cmd_get(client: &BuzzClient, channel: &str, task: &str) -> Result<(), CliError> {
    validate_uuid(channel)?;
    let task_id = parse_uuid(task)?;
    let filter = serde_json::json!({
        "kinds": [KIND_TASK],
        "#h": [channel],
        "#d": [task_id.to_string()],
    });
    let resp = client.query(&filter).await?;
    let events: Vec<serde_json::Value> = serde_json::from_str(&resp).unwrap_or_default();
    let reduced = reduce_latest(&events)
        .into_iter()
        .find(|t| t.get("task_id").and_then(|v| v.as_str()) == Some(&task_id.to_string()));
    println!(
        "{}",
        serde_json::to_string(&reduced).unwrap_or("null".into())
    );
    Ok(())
}

pub async fn dispatch(cmd: crate::TasksCmd, client: &BuzzClient) -> Result<(), CliError> {
    use crate::TasksCmd as T;
    match cmd {
        T::Create {
            channel,
            title,
            description,
            assignee,
            parent,
            needs,
            ready,
        } => {
            cmd_create(
                client,
                &channel,
                &title,
                description.as_deref(),
                assignee.as_deref(),
                parent.as_deref(),
                &needs,
                ready,
            )
            .await
        }
        T::Update {
            channel,
            task,
            status,
            result,
            lease_minutes,
            evidence,
        } => {
            cmd_update(
                client,
                &channel,
                &task,
                &status,
                result.as_deref(),
                lease_minutes,
                evidence.as_deref(),
            )
            .await
        }
        T::Complete {
            channel,
            task,
            evidence,
            result,
        } => {
            cmd_update(
                client,
                &channel,
                &task,
                "completed",
                result.as_deref(),
                None,
                Some(evidence.as_str()),
            )
            .await
        }
        T::Claim {
            channel,
            task,
            lease_minutes,
        } => {
            cmd_update(
                client,
                &channel,
                &task,
                "claimed",
                None,
                lease_minutes,
                None,
            )
            .await
        }
        T::List {
            channel,
            status,
            limit,
        } => cmd_list(client, &channel, status.as_deref(), limit).await,
        T::Get { channel, task } => cmd_get(client, &channel, &task).await,
    }
}
