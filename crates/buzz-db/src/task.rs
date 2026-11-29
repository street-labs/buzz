//! Buzz task graph (NIP-TK) — durable task state and transactional transitions.
//!
//! The `tasks` table is the authoritative projection of task state; stored
//! kind:39110 events are the audit log. The relay's command executor calls
//! `apply_transition` inside the event-insertion transaction, so claim
//! exclusivity (row lock) and state-machine validity are atomic with event
//! persistence.
//!
//! The transition table itself is a pure function (`validate_transition`) so
//! it is unit-testable without Postgres.

use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Duration, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use buzz_core::CommunityId;

use crate::error::{DbError, Result};

/// Raw column tuple for `query_as` task-row reads (doc fields mapped in
/// `record_from_row`).
type TaskRow = (
    Uuid,
    Uuid,
    String,
    String,
    String,
    Vec<u8>,
    Option<Vec<u8>>,
    Option<Uuid>,
    Option<Vec<u8>>,
    Option<DateTime<Utc>>,
    Option<String>,
    Option<String>,
    DateTime<Utc>,
    DateTime<Utc>,
);

/// Maximum lease duration for a claim (NIP-TK: at most 24 hours ahead).
pub const MAX_LEASE: Duration = Duration::hours(24);

/// Managed task status. See NIP-TK for the transition table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TaskStatus {
    /// Created but not yet claimable.
    Waiting,
    /// Claimable by a worker.
    Ready,
    /// Held under an exclusive lease.
    Claimed,
    /// Human-blocked.
    Blocked,
    /// Done, with evidence.
    Completed,
    /// Worker reported failure.
    Failed,
    /// Terminal, without execution.
    Canceled,
}

impl TaskStatus {
    /// Canonical lowercase name (SQL and tag representation).
    pub fn as_str(&self) -> &'static str {
        match self {
            TaskStatus::Waiting => "waiting",
            TaskStatus::Ready => "ready",
            TaskStatus::Claimed => "claimed",
            TaskStatus::Blocked => "blocked",
            TaskStatus::Completed => "completed",
            TaskStatus::Failed => "failed",
            TaskStatus::Canceled => "canceled",
        }
    }

    /// True for completed/failed/canceled.
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            TaskStatus::Completed | TaskStatus::Failed | TaskStatus::Canceled
        )
    }
}

impl fmt::Display for TaskStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TaskStatus {
    type Err = DbError;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "waiting" => Ok(TaskStatus::Waiting),
            "ready" => Ok(TaskStatus::Ready),
            "claimed" => Ok(TaskStatus::Claimed),
            "blocked" => Ok(TaskStatus::Blocked),
            "completed" => Ok(TaskStatus::Completed),
            "failed" => Ok(TaskStatus::Failed),
            "canceled" => Ok(TaskStatus::Canceled),
            _ => Err(DbError::NotFound(format!("unknown task status: {s}"))),
        }
    }
}

/// Authoritative current task row (read path).
#[derive(Debug, Clone)]
pub struct TaskRecord {
    /// Task UUID (the event `d` tag).
    pub task_id: Uuid,
    /// Channel the task lives in.
    pub channel_id: Uuid,
    /// Short title.
    pub title: String,
    /// Longer free-text body.
    pub description: String,
    /// Current managed state.
    pub status: TaskStatus,
    /// Creator pubkey.
    pub created_by: Vec<u8>,
    /// Intended worker (advisory; claim priority applies).
    pub assignee: Option<Vec<u8>>,
    /// Decomposition parent, same channel.
    pub parent_task_id: Option<Uuid>,
    /// Current claim holder, if any.
    pub claimed_by: Option<Vec<u8>>,
    /// Claim lease expiry.
    pub lease_until: Option<DateTime<Utc>>,
    /// Completion evidence (sha256 hex or URL).
    pub evidence: Option<String>,
    /// Completion summary / failure reason.
    pub result: Option<String>,
    /// Row creation time.
    pub created_at: DateTime<Utc>,
    /// Last transition time.
    pub updated_at: DateTime<Utc>,
}

/// What the acting event asserts. Parsed from the kind:39110 event by the
/// relay's command executor.
#[derive(Debug, Clone)]
pub struct TransitionRequest {
    /// Task UUID (the `d` tag).
    pub task_id: Uuid,
    /// Channel the task lives in.
    pub channel_id: Uuid,
    /// Acting pubkey.
    pub actor: Vec<u8>,
    /// Short title.
    pub title: String,
    /// Longer free-text body.
    pub description: String,
    /// Requested state.
    pub target_status: TaskStatus,
    /// Intended worker (advisory).
    pub assignee: Option<Vec<u8>>,
    /// Decomposition parent, same channel.
    pub parent_task_id: Option<Uuid>,
    /// Claim lease expiry (status = claimed). Must be in the future, at most
    /// `MAX_LEASE` ahead.
    pub lease_until: Option<DateTime<Utc>>,
    /// Completion evidence (sha256 hex or URL). Required on completed.
    pub evidence: Option<String>,
    /// Completion summary / failure reason.
    pub result: Option<String>,
    /// Prerequisite task ids (same channel). Replaces existing edges on create.
    pub prerequisites: Vec<Uuid>,
}

/// Why a transition was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransitionError {
    /// Another holder owns an unexpired lease (atomic-claim loss).
    AlreadyClaimed,
    /// State machine violation, or a non-actor attempted a privileged move.
    InvalidTransition(&'static str),
    /// A `needs` prerequisite is not completed (or is unknown).
    PrerequisitesIncomplete,
    /// Claim lease missing, stale, or beyond the maximum horizon.
    InvalidLease(&'static str),
}

impl fmt::Display for TransitionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransitionError::AlreadyClaimed => write!(f, "task already claimed"),
            TransitionError::InvalidTransition(m) => write!(f, "invalid transition: {m}"),
            TransitionError::PrerequisitesIncomplete => {
                write!(f, "prerequisites incomplete")
            }
            TransitionError::InvalidLease(m) => write!(f, "invalid lease: {m}"),
        }
    }
}

/// Outcome of validating a transition against the current row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidatedTransition {
    /// Insert a new task row with the requested initial state.
    Create,
    /// Update the existing row; `lease_taken_over` is true when a stale lease
    /// (expired) was claimed by a new holder.
    Update {
        /// True when a previous (expired) lease was taken over by a new holder.
        lease_taken_over: bool,
    },
}

/// Pure state-machine validation. `now` is injected for testability.
///
/// Returns either a create or an update, or a typed rejection. This is the
/// single authority on who may move a task where; the SQL layer enforces the
/// row lock and prereq lookup, this enforces everything else.
pub fn validate_transition(
    req: &TransitionRequest,
    current: Option<&TaskRecord>,
    prereqs_complete: bool,
    now: DateTime<Utc>,
) -> std::result::Result<ValidatedTransition, TransitionError> {
    let is_creator = current.map(|c| c.created_by == req.actor).unwrap_or(true);

    if req.title.trim().is_empty() {
        return Err(TransitionError::InvalidTransition(
            "title must not be empty",
        ));
    }
    if req.title.len() > 512 {
        return Err(TransitionError::InvalidTransition(
            "title exceeds 512 bytes",
        ));
    }

    let Some(cur) = current else {
        // Creation: only waiting (prereqs incomplete) or ready is allowed.
        match req.target_status {
            TaskStatus::Waiting | TaskStatus::Ready => Ok(ValidatedTransition::Create),
            _ => Err(TransitionError::InvalidTransition(
                "tasks must be created as waiting or ready",
            )),
        }?;
        if req.target_status == TaskStatus::Ready && !prereqs_complete {
            return Err(TransitionError::PrerequisitesIncomplete);
        }
        return Ok(ValidatedTransition::Create);
    };

    let from = cur.status;

    // Re-open from a terminal state: creator only, back to waiting.
    if from.is_terminal() {
        if req.target_status == TaskStatus::Waiting && is_creator {
            return Ok(ValidatedTransition::Update {
                lease_taken_over: false,
            });
        }
        return Err(TransitionError::InvalidTransition(
            "task is in a terminal state; only the creator may re-open it",
        ));
    }

    // Claim and lease renewal.
    if req.target_status == TaskStatus::Claimed {
        let lease_until = req
            .lease_until
            .ok_or(TransitionError::InvalidLease("claim requires a lease tag"))?;
        if lease_until <= now {
            return Err(TransitionError::InvalidLease("lease must be in the future"));
        }
        if lease_until > now + MAX_LEASE {
            return Err(TransitionError::InvalidLease(
                "lease exceeds maximum of 24 hours",
            ));
        }
        match (&cur.claimed_by, cur.lease_until) {
            // Renewal by current holder: allowed from claimed or ready.
            (Some(holder), _) if holder == &req.actor => {
                if from != TaskStatus::Claimed && from != TaskStatus::Ready {
                    return Err(TransitionError::InvalidTransition(
                        "cannot claim from this state",
                    ));
                }
                return Ok(ValidatedTransition::Update {
                    lease_taken_over: false,
                });
            }
            // Live lease held by someone else — claim loses the race.
            (Some(_holder), Some(until)) if until > now => {
                return Err(TransitionError::AlreadyClaimed);
            }
            // Lease row present but expired, or claimer without a lease
            // (inconsistent row, e.g. written before lease enforcement):
            // takeover wins if the task is otherwise claimable.
            _ => {}
        }
        if from != TaskStatus::Ready {
            return Err(TransitionError::InvalidTransition(
                "only ready tasks can be claimed",
            ));
        }
        if !prereqs_complete {
            return Err(TransitionError::PrerequisitesIncomplete);
        }
        // Assignee priority: an assigned ready task claims only for its
        // assignee until the creator reassigns or clears it.
        if let Some(assignee) = &cur.assignee {
            if assignee != &req.actor && !is_creator {
                return Err(TransitionError::InvalidTransition(
                    "task is assigned to another worker",
                ));
            }
        }
        return Ok(ValidatedTransition::Update {
            lease_taken_over: true,
        });
    }

    // Everything below mutates a live task; enforce per-transition actors.
    let is_claimer = cur.claimed_by.as_deref() == Some(req.actor.as_slice());
    match (from, req.target_status) {
        (TaskStatus::Waiting, TaskStatus::Ready) | (TaskStatus::Blocked, TaskStatus::Ready) => {
            if !is_creator && !is_claimer {
                return Err(TransitionError::InvalidTransition(
                    "only the creator or claimer may mark ready",
                ));
            }
            if !prereqs_complete {
                return Err(TransitionError::PrerequisitesIncomplete);
            }
        }
        (TaskStatus::Claimed, TaskStatus::Ready) => {
            if !is_creator && !is_claimer {
                return Err(TransitionError::InvalidTransition(
                    "only the creator or claimer may release a claim",
                ));
            }
        }
        (TaskStatus::Claimed, TaskStatus::Completed) => {
            if !is_creator && !is_claimer {
                return Err(TransitionError::InvalidTransition(
                    "only the claimer or creator may complete",
                ));
            }
            if req.evidence.is_none() {
                return Err(TransitionError::InvalidTransition(
                    "completion requires evidence",
                ));
            }
            if !prereqs_complete {
                return Err(TransitionError::PrerequisitesIncomplete);
            }
        }
        (TaskStatus::Claimed, TaskStatus::Failed) => {
            if !is_creator && !is_claimer {
                return Err(TransitionError::InvalidTransition(
                    "only the claimer or creator may mark failed",
                ));
            }
        }
        (_, TaskStatus::Blocked) | (_, TaskStatus::Canceled) => {
            if !is_creator {
                return Err(TransitionError::InvalidTransition(
                    "only the creator may block or cancel",
                ));
            }
        }
        _ => {
            return Err(TransitionError::InvalidTransition("unsupported transition"));
        }
    }
    Ok(ValidatedTransition::Update {
        lease_taken_over: false,
    })
}

/// Fetch the current task row with `FOR UPDATE` (call inside a transaction).
pub async fn get_task_for_update(
    conn: &mut sqlx::PgConnection,
    community: &CommunityId,
    task_id: Uuid,
) -> Result<Option<TaskRecord>> {
    let row = sqlx::query_as(
        r#"
        SELECT task_id, channel_id, title, description, status, created_by, assignee,
               parent_task_id, claimed_by, lease_until, evidence, result, created_at, updated_at
        FROM tasks WHERE community_id = $1 AND task_id = $2 FOR UPDATE
        "#,
    )
    .bind(community.as_uuid())
    .bind(task_id)
    .fetch_optional(&mut *conn)
    .await?;
    match row {
        Some(r) => Ok(Some(record_from_row(r)?)),
        None => Ok(None),
    }
}

/// Lock a set of task rows in a single statement, ordered by task_id, to
/// avoid deadlocks between concurrent submissions referencing overlapping
/// tasks in different orders. Call before per-row reads in a transaction.
pub async fn lock_tasks(
    conn: &mut sqlx::PgConnection,
    community: &CommunityId,
    mut task_ids: Vec<Uuid>,
) -> Result<()> {
    task_ids.sort_unstable();
    task_ids.dedup();
    sqlx::query(
        "SELECT task_id FROM tasks WHERE community_id = $1 AND task_id = ANY($2) FOR UPDATE",
    )
    .bind(community.as_uuid())
    .bind(&task_ids)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Count open (not completed) prerequisites of a task, same channel.
pub async fn count_open_prerequisites(
    conn: &mut sqlx::PgConnection,
    community: &CommunityId,
    task_id: Uuid,
) -> Result<i64> {
    Ok(sqlx::query_scalar(
        r#"
        SELECT count(*) FROM task_prerequisites p
        JOIN tasks t ON t.community_id = p.community_id AND t.task_id = p.prerequisite_id
        WHERE p.community_id = $1 AND p.task_id = $2 AND t.status <> 'completed'
        "#,
    )
    .bind(community.as_uuid())
    .bind(task_id)
    .fetch_one(&mut *conn)
    .await?)
}

/// True if every listed task exists and is completed. Used on create/claim
/// where edges may not be persisted yet.
pub async fn all_completed(
    conn: &mut sqlx::PgConnection,
    community: &CommunityId,
    task_ids: &[Uuid],
) -> Result<bool> {
    if task_ids.is_empty() {
        return Ok(true);
    }
    let open: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tasks WHERE community_id = $1 AND task_id = ANY($2) AND status <> 'completed'",
    )
    .bind(community.as_uuid())
    .bind(task_ids)
    .fetch_one(&mut *conn)
    .await?;
    // Also fail if a prereq is missing entirely (count of open < requested).
    let found: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tasks WHERE community_id = $1 AND task_id = ANY($2)",
    )
    .bind(community.as_uuid())
    .bind(task_ids)
    .fetch_one(&mut *conn)
    .await?;
    Ok(open == 0 && found as usize == task_ids.len())
}

/// Detect a prerequisite cycle: would adding `new_prereq` under `task_id`
/// reach `task_id` again by walking prerequisite edges downward?
pub async fn prerequisite_cycle_exists(
    conn: &mut sqlx::PgConnection,
    community: &CommunityId,
    task_id: Uuid,
    new_prereq: Uuid,
) -> Result<bool> {
    // Reachability: is task_id an ancestor of new_prereq (i.e. new_prereq
    // already depends, directly or transitively, on task_id)?
    let reachable = sqlx::query_scalar(
        r#"
        WITH RECURSIVE upstream AS (
            SELECT prerequisite_id FROM task_prerequisites
            WHERE community_id = $1 AND task_id = $3
            UNION
            SELECT p.prerequisite_id FROM task_prerequisites p
            JOIN upstream u ON p.community_id = $1 AND p.task_id = u.prerequisite_id
        )
        SELECT EXISTS (SELECT 1 FROM upstream WHERE prerequisite_id = $2)
        "#,
    )
    .bind(community.as_uuid())
    .bind(task_id)
    .bind(new_prereq)
    .fetch_one(&mut *conn)
    .await?;
    Ok(reachable)
}

/// Insert or update the task row per a validated transition, and replace the
/// prerequisite edges on create. Must run inside the event transaction.
pub async fn write_task(
    conn: &mut sqlx::PgConnection,
    community: &CommunityId,
    req: &TransitionRequest,
    validated: &ValidatedTransition,
    latest_event_id: &[u8],
) -> Result<()> {
    let (claimed_by, lease_until, evidence) = match validated {
        ValidatedTransition::Create => {
            (None::<Vec<u8>>, None::<DateTime<Utc>>, req.evidence.clone())
        }
        // A non-claim transition always clears any prior lease unless the new
        // state is claimed itself.
        ValidatedTransition::Update { .. } => {
            if req.target_status == TaskStatus::Claimed {
                (
                    Some(req.actor.clone()),
                    req.lease_until,
                    req.evidence.clone(),
                )
            } else {
                (None, None, req.evidence.clone())
            }
        }
    };

    match validated {
        ValidatedTransition::Create => {
            sqlx::query(
                r#"
                INSERT INTO tasks (community_id, task_id, channel_id, latest_event_id, title,
                                   description, status, created_by, assignee, parent_task_id,
                                   claimed_by, lease_until, evidence, result)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
                ON CONFLICT (community_id, task_id) DO NOTHING
                "#,
            )
            .bind(community.as_uuid())
            .bind(req.task_id)
            .bind(req.channel_id)
            .bind(latest_event_id)
            .bind(&req.title)
            .bind(&req.description)
            .bind(req.target_status.as_str())
            .bind(&req.actor)
            .bind(req.assignee.as_deref())
            .bind(req.parent_task_id)
            .bind(claimed_by.as_deref())
            .bind(lease_until)
            .bind(evidence.as_deref())
            .bind(req.result.as_deref())
            .execute(&mut *conn)
            .await?;
        }
        // Partial update: columns not asserted by the event keep their row
        // value (COALESCE), so a bare CLI transition cannot wipe the task's
        // graph metadata. Assignee is intentionally immutable post-create
        // (NIP-TK: assignee changes are creator-only and transitions never
        // reassign). Prerequisite edges below: only rebuilt when the event
        // carries `needs` tags; otherwise preserved.
        ValidatedTransition::Update { .. } => {
            let updated = sqlx::query(
                r#"
                UPDATE tasks SET latest_event_id = $3, title = $4, description = $5,
                                 status = $6, assignee = assignee,
                                 parent_task_id = COALESCE($8, parent_task_id),
                                 claimed_by = $9, lease_until = $10,
                                 evidence = COALESCE($11, evidence),
                                 result = COALESCE($12, result), updated_at = now()
                WHERE community_id = $1 AND task_id = $2
                "#,
            )
            .bind(community.as_uuid())
            .bind(req.task_id)
            .bind(latest_event_id)
            .bind(&req.title)
            .bind(&req.description)
            .bind(req.target_status.as_str())
            // Assignee is immutable post-create: never written on update, so
            // a non-creator transition cannot reassign the task (NIP-TK:
            // assignee changes are creator-only).
            .bind(None::<&[u8]>)
            .bind(req.parent_task_id)
            .bind(claimed_by.as_deref())
            .bind(lease_until)
            .bind(evidence.as_deref())
            .bind(req.result.as_deref())
            .execute(&mut *conn)
            .await?;
            if updated.rows_affected() == 0 {
                return Err(DbError::NotFound("task row vanished during update".into()));
            }
        }
    }

    // Replace prerequisite edges: on create (event is the full desired
    // state), or on an update that explicitly carries needs tags. Updates
    // without needs tags (CLI transitions) preserve existing edges.
    if matches!(validated, ValidatedTransition::Create) || !req.prerequisites.is_empty() {
        sqlx::query("DELETE FROM task_prerequisites WHERE community_id = $1 AND task_id = $2")
            .bind(community.as_uuid())
            .bind(req.task_id)
            .execute(&mut *conn)
            .await?;
        for prereq in &req.prerequisites {
            sqlx::query(
            "INSERT INTO task_prerequisites (community_id, task_id, prerequisite_id) VALUES ($1, $2, $3)",
        )
        .bind(community.as_uuid())
        .bind(req.task_id)
        .bind(prereq)
        .execute(&mut *conn)
        .await?;
        }
    }
    Ok(())
}

/// Read a task row (no lock) — pool read path for `buzz task get`.
pub async fn get_task(pool: &PgPool, community: &CommunityId, task_id: Uuid) -> Result<TaskRecord> {
    let row = sqlx::query_as(
        r#"
        SELECT task_id, channel_id, title, description, status, created_by, assignee,
               parent_task_id, claimed_by, lease_until, evidence, result, created_at, updated_at
        FROM tasks WHERE community_id = $1 AND task_id = $2
        "#,
    )
    .bind(community.as_uuid())
    .bind(task_id)
    .fetch_optional(pool)
    .await?;
    match row {
        Some(r) => Ok(record_from_row(r)?),
        None => Err(DbError::NotFound(format!("task {task_id} not found"))),
    }
}

/// List tasks in a channel, newest first, bounded.
pub async fn list_tasks(
    pool: &PgPool,
    community: &CommunityId,
    channel_id: Uuid,
    status: Option<TaskStatus>,
    limit: i64,
) -> Result<Vec<TaskRecord>> {
    let rows = sqlx::query_as(
        r#"
        SELECT task_id, channel_id, title, description, status, created_by, assignee,
               parent_task_id, claimed_by, lease_until, evidence, result, created_at, updated_at
        FROM tasks
        WHERE community_id = $1 AND channel_id = $2 AND ($3::text IS NULL OR status = $3)
        ORDER BY updated_at DESC LIMIT $4
        "#,
    )
    .bind(community.as_uuid())
    .bind(channel_id)
    .bind(status.map(|s| s.as_str()))
    .bind(limit.clamp(1, 1000))
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(record_from_row)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(crate::error::DbError::from)
}

fn record_from_row(row: TaskRow) -> std::result::Result<TaskRecord, sqlx::error::Error> {
    Ok(TaskRecord {
        task_id: row.0,
        channel_id: row.1,
        title: row.2,
        description: row.3,
        status: TaskStatus::from_str(&row.4)
            .map_err(|e| sqlx::error::Error::Configuration(e.to_string().into()))?,
        created_by: row.5,
        assignee: row.6,
        parent_task_id: row.7,
        claimed_by: row.8,
        lease_until: row.9,
        evidence: row.10,
        result: row.11,
        created_at: row.12,
        updated_at: row.13,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor() -> Vec<u8> {
        vec![1u8; 32]
    }
    fn other() -> Vec<u8> {
        vec![2u8; 32]
    }
    fn req(status: TaskStatus) -> TransitionRequest {
        TransitionRequest {
            task_id: Uuid::new_v4(),
            channel_id: Uuid::new_v4(),
            actor: actor(),
            title: "Do the thing".into(),
            description: String::new(),
            target_status: status,
            assignee: None,
            parent_task_id: None,
            lease_until: None,
            evidence: None,
            result: None,
            prerequisites: Vec::new(),
        }
    }
    fn record(status: TaskStatus, creator: Vec<u8>) -> TaskRecord {
        TaskRecord {
            task_id: Uuid::new_v4(),
            channel_id: Uuid::new_v4(),
            title: "Do the thing".into(),
            description: String::new(),
            status,
            created_by: creator,
            assignee: None,
            parent_task_id: None,
            claimed_by: None,
            lease_until: None,
            evidence: None,
            result: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }
    fn now() -> DateTime<Utc> {
        Utc::now()
    }

    #[test]
    fn create_requires_waiting_or_ready() {
        let r = req(TaskStatus::Claimed);
        assert!(matches!(
            validate_transition(&r, None, true, now()),
            Err(TransitionError::InvalidTransition(_))
        ));
        let r = req(TaskStatus::Ready);
        assert!(matches!(
            validate_transition(&r, None, true, now()),
            Ok(ValidatedTransition::Create)
        ));
    }

    #[test]
    fn ready_with_open_prereqs_rejected() {
        let r = req(TaskStatus::Ready);
        assert_eq!(
            validate_transition(&r, None, false, now()),
            Err(TransitionError::PrerequisitesIncomplete)
        );
    }

    #[test]
    fn atomic_claim_race() {
        let now = now();
        let mut rec = record(TaskStatus::Ready, other());
        rec.claimed_by = Some(other());
        rec.lease_until = Some(now + Duration::minutes(10));

        // A live lease held by someone else: the claim loses.
        let mut r = req(TaskStatus::Claimed);
        r.lease_until = Some(now + Duration::minutes(5));
        assert_eq!(
            validate_transition(&r, Some(&rec), true, now),
            Err(TransitionError::AlreadyClaimed)
        );

        // Expired lease: takeover wins.
        rec.lease_until = Some(now - Duration::minutes(1));
        assert!(matches!(
            validate_transition(&r, Some(&rec), true, now),
            Ok(ValidatedTransition::Update {
                lease_taken_over: true
            })
        ));
    }

    #[test]
    fn lease_boundaries() {
        let now = now();
        let rec = record(TaskStatus::Ready, other());
        let mut r = req(TaskStatus::Claimed);
        r.lease_until = Some(now);
        assert!(matches!(
            validate_transition(&r, Some(&rec), true, now),
            Err(TransitionError::InvalidLease(_))
        ));
        r.lease_until = Some(now + MAX_LEASE + Duration::seconds(1));
        assert!(matches!(
            validate_transition(&r, Some(&rec), true, now),
            Err(TransitionError::InvalidLease(_))
        ));
        r.lease_until = Some(now + Duration::hours(1));
        assert!(matches!(
            validate_transition(&r, Some(&rec), true, now),
            Ok(ValidatedTransition::Update {
                lease_taken_over: true
            })
        ));
    }

    #[test]
    fn completion_requires_claimer_or_creator_and_evidence() {
        let now = now();
        let mut rec = record(TaskStatus::Claimed, other());
        rec.claimed_by = Some(other());
        rec.lease_until = Some(now + Duration::minutes(10));

        let mut r = req(TaskStatus::Completed);
        r.actor = actor();
        assert!(matches!(
            validate_transition(&r, Some(&rec), true, now),
            Err(TransitionError::InvalidTransition(_))
        ));

        r.actor = other();
        assert_eq!(
            validate_transition(&r, Some(&rec), true, now),
            Err(TransitionError::InvalidTransition(
                "completion requires evidence"
            ))
        );

        r.evidence = Some("sha256:deadbeef".into());
        assert!(matches!(
            validate_transition(&r, Some(&rec), true, now),
            Ok(ValidatedTransition::Update {
                lease_taken_over: false
            })
        ));

        // Prereqs incomplete: even the claimer cannot complete.
        assert_eq!(
            validate_transition(&r, Some(&rec), false, now),
            Err(TransitionError::PrerequisitesIncomplete)
        );
    }

    #[test]
    fn only_creator_blocks_cancels_reopens() {
        let now = now();
        let rec = record(TaskStatus::Ready, other());
        let mut r = req(TaskStatus::Canceled);
        r.actor = actor();
        assert!(matches!(
            validate_transition(&r, Some(&rec), true, now),
            Err(TransitionError::InvalidTransition(_))
        ));
        r.actor = other();
        assert!(matches!(
            validate_transition(&r, Some(&rec), true, now),
            Ok(ValidatedTransition::Update {
                lease_taken_over: false
            })
        ));

        // Re-open from terminal: creator only.
        let mut done = record(TaskStatus::Completed, other());
        done.evidence = Some("x".into());
        let mut w = req(TaskStatus::Waiting);
        w.actor = actor();
        assert!(matches!(
            validate_transition(&w, Some(&done), true, now),
            Err(TransitionError::InvalidTransition(_))
        ));
        w.actor = other();
        assert!(validate_transition(&w, Some(&done), true, now).is_ok());
    }

    #[test]
    fn assignee_priority_on_claim() {
        let now = now();
        let mut rec = record(TaskStatus::Ready, other());
        rec.assignee = Some(other());

        // A third party cannot claim an assigned task.
        let mut r = req(TaskStatus::Claimed);
        r.actor = actor();
        r.lease_until = Some(now + Duration::minutes(5));
        assert!(matches!(
            validate_transition(&r, Some(&rec), true, now),
            Err(TransitionError::InvalidTransition(_))
        ));

        // The creator can (reassignment path).
        r.actor = other();
        assert!(validate_transition(&r, Some(&rec), true, now).is_ok());
    }
}
