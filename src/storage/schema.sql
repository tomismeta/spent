CREATE TABLE IF NOT EXISTS authority (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    schema_version INTEGER NOT NULL,
    authority_uuid TEXT NOT NULL,
    root_path TEXT NOT NULL,
    target_origin TEXT NOT NULL,
    principal_id TEXT,
    credential_fp TEXT NOT NULL,
    binding_fp TEXT,
    lifecycle_state TEXT NOT NULL CHECK (lifecycle_state IN ('unbound', 'paused', 'running')),
    pause_reason TEXT,
    dispatch_seq INTEGER NOT NULL CHECK (dispatch_seq >= 0),
    server_not_before_unix INTEGER NOT NULL DEFAULT 0,
    restriction_reason TEXT,
    breaker_json TEXT NOT NULL,
    clock_discontinuity TEXT
);

CREATE TABLE IF NOT EXISTS works (
    work_id TEXT PRIMARY KEY,
    work_key TEXT NOT NULL UNIQUE,
    route_name TEXT NOT NULL,
    binding_fp TEXT NOT NULL,
    intent_digest TEXT NOT NULL,
    current_revision INTEGER NOT NULL CHECK (current_revision >= 0),
    revisions_used INTEGER NOT NULL CHECK (revisions_used >= 1),
    caller_uid INTEGER NOT NULL,
    created_at_unix INTEGER NOT NULL,
    updated_at_unix INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_works_updated ON works(updated_at_unix DESC, work_id ASC);
CREATE INDEX IF NOT EXISTS idx_works_uid_updated ON works(caller_uid, updated_at_unix DESC, work_id ASC);
CREATE INDEX IF NOT EXISTS idx_works_route_updated ON works(route_name, updated_at_unix DESC, work_id ASC);
CREATE INDEX IF NOT EXISTS idx_works_uid_route_updated ON works(caller_uid, route_name, updated_at_unix DESC, work_id ASC);

CREATE TABLE IF NOT EXISTS attempts (
    attempt_ref TEXT PRIMARY KEY,
    work_id TEXT NOT NULL REFERENCES works(work_id),
    intent_revision INTEGER NOT NULL CHECK (intent_revision >= 0),
    dispatch_seq INTEGER NOT NULL UNIQUE CHECK (dispatch_seq >= 0),
    state TEXT NOT NULL CHECK (
        state IN (
            'admitted',
            'aborted_local',
            'unknown',
            'dispatched_unverified',
            'accepted',
            'not_executed',
            'disputed'
        )
    ),
    route_snapshot_json TEXT NOT NULL,
    request_canonical_json TEXT NOT NULL,
    resolved_path TEXT NOT NULL,
    method TEXT NOT NULL,
    idempotency_key TEXT,
    receipt_fp INTEGER,
    receipt_json TEXT,
    acceptance_id TEXT,
    nonexec_id TEXT,
    lookup_count INTEGER NOT NULL DEFAULT 0 CHECK (lookup_count >= 0),
    created_at_unix INTEGER NOT NULL,
    updated_at_unix INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_attempts_work_id ON attempts(work_id);
CREATE INDEX IF NOT EXISTS idx_attempts_state ON attempts(state);

CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    attempt_ref TEXT NOT NULL REFERENCES attempts(attempt_ref),
    kind TEXT NOT NULL,
    value_id TEXT,
    source TEXT NOT NULL,
    provenance TEXT NOT NULL,
    operator_uid INTEGER,
    reason TEXT,
    observed_at_unix INTEGER NOT NULL,
    metadata_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_evidence_attempt_ref ON evidence(attempt_ref);
