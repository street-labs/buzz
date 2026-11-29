-- Buzz task graph (NIP-TK, docs/nips/NIP-TK.md).
--
-- Durable execution ledger for agent/human task coordination. The `tasks`
-- table is the authoritative projection of task state; kind:39110 events are
-- the append-only audit log. The relay's command executor mutates rows
-- transactionally, enforcing the state machine, atomic claims (SELECT FOR
-- UPDATE), and lease expiry — guarantees plain Nostr replacement cannot give.
--
-- Tenant scoping: community_id NOT NULL, per the tenant-isolation lints in
-- crates/buzz-db/src/migration.rs.

CREATE TABLE tasks (
    community_id    UUID NOT NULL REFERENCES communities(id),
    -- The task UUID (the event's `d` tag). Unique per community.
    task_id         UUID NOT NULL,
    -- Channel the task lives in (the event's `h` tag). Tasks and their
    -- prerequisite/parent links never cross channels.
    channel_id      UUID NOT NULL,
    -- Latest accepted kind:39110 event id (audit pointer).
    latest_event_id BYTEA NOT NULL CHECK (length(latest_event_id) = 32),
    title           TEXT NOT NULL CHECK (length(title) <= 512),
    description     TEXT NOT NULL DEFAULT '',
    -- Managed state machine. See NIP-TK for the transition table.
    status          TEXT NOT NULL
                    CHECK (status IN ('waiting','ready','claimed','blocked','completed','failed','canceled')),
    created_by      BYTEA NOT NULL CHECK (length(created_by) = 32),
    -- Intended worker (advisory; claim policy enforced by the relay).
    assignee        BYTEA CHECK (assignee IS NULL OR length(assignee) = 32),
    -- Decomposition parent, same channel.
    parent_task_id  UUID,
    FOREIGN KEY (community_id, parent_task_id) REFERENCES tasks(community_id, task_id) DEFERRABLE INITIALLY DEFERRED,
    -- Current claim holder and lease expiry. Exclusive while lease_until > now().
    claimed_by      BYTEA CHECK (claimed_by IS NULL OR length(claimed_by) = 32),
    lease_until     TIMESTAMPTZ,
    -- Completion evidence (sha256 hex or URL). Required on completed.
    evidence        TEXT,
    -- Free-text completion summary / failure reason.
    result          TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (community_id, task_id),
    -- Lease only meaningful while claimed.
    CHECK ((status = 'claimed') = (claimed_by IS NOT NULL)),
    CHECK ((status = 'claimed') = (lease_until IS NOT NULL)),
    -- Evidence only meaningful once completed.
    CHECK (status <> 'completed' OR evidence IS NOT NULL)
);

-- Prerequisite edges. Both endpoints must be tasks in the same community and
-- channel. Cycle prevention is enforced by the relay at ingest (cheapest
-- place to reject; the edge count per task is small).
CREATE TABLE task_prerequisites (
    community_id     UUID NOT NULL REFERENCES communities(id),
    task_id          UUID NOT NULL,
    prerequisite_id  UUID NOT NULL,
    PRIMARY KEY (community_id, task_id, prerequisite_id),
    FOREIGN KEY (community_id, task_id) REFERENCES tasks(community_id, task_id) ON DELETE CASCADE,
    FOREIGN KEY (community_id, prerequisite_id) REFERENCES tasks(community_id, task_id) ON DELETE CASCADE,
    CHECK (task_id <> prerequisite_id)
);

CREATE INDEX idx_tasks_channel_status ON tasks (community_id, channel_id, status);
CREATE INDEX idx_tasks_assignee ON tasks (community_id, assignee) WHERE assignee IS NOT NULL;
CREATE INDEX idx_tasks_parent ON tasks (community_id, parent_task_id) WHERE parent_task_id IS NOT NULL;
CREATE INDEX idx_task_prerequisites_prereq ON task_prerequisites (community_id, prerequisite_id);
