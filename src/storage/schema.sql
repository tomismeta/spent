CREATE TABLE authority (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    authority_uuid TEXT NOT NULL,
    root_path TEXT NOT NULL,
    target_origin TEXT NOT NULL,
    principal_id TEXT,
    credential_fp TEXT NOT NULL,
    binding_fp TEXT,
    lifecycle_state TEXT NOT NULL CHECK (
        lifecycle_state IN ('unbound', 'paused', 'running')
    ),
    pause_reason TEXT,
    admission_seq INTEGER NOT NULL CHECK (admission_seq >= 0),
    continuity_seq INTEGER NOT NULL CHECK (continuity_seq >= 0),
    prev_witness_digest TEXT CHECK (
        (continuity_seq = 0 AND prev_witness_digest IS NULL)
        OR (continuity_seq > 0 AND length(prev_witness_digest) = 64)
    ),
    policy_digest TEXT NOT NULL CHECK (length(policy_digest) = 64),
    clock_high_water_unix INTEGER NOT NULL CHECK (
        clock_high_water_unix >= 0
    ),
    clock_discontinuity TEXT
) STRICT;

CREATE TABLE traffic_state (
    id INTEGER PRIMARY KEY CHECK (id = 1) REFERENCES authority(id),
    server_not_before_unix INTEGER NOT NULL DEFAULT 0,
    restriction_reason TEXT,
    breaker_json TEXT NOT NULL
) STRICT;

CREATE TABLE allowance (
    id INTEGER PRIMARY KEY CHECK (id = 1) REFERENCES authority(id),
    sum_field TEXT,
    sum_unit_field TEXT,
    sum_unit_value TEXT,
    sum_used INTEGER NOT NULL DEFAULT 0 CHECK (sum_used >= 0),
    CHECK (
        (
            sum_field IS NULL
            AND sum_unit_field IS NULL
            AND sum_unit_value IS NULL
            AND sum_used = 0
        )
        OR
        (
            sum_field IS NOT NULL AND length(sum_field) > 0
            AND sum_unit_field IS NOT NULL AND length(sum_unit_field) > 0
            AND sum_field <> sum_unit_field
            AND sum_unit_value IS NOT NULL AND length(sum_unit_value) > 0
        )
    )
) STRICT;

CREATE TABLE works (
    work_id TEXT PRIMARY KEY,
    work_key TEXT NOT NULL UNIQUE CHECK (
        length(CAST(work_key AS BLOB)) BETWEEN 1 AND 256
    ),
    route TEXT NOT NULL,
    binding_fp TEXT NOT NULL,
    intent_digest TEXT NOT NULL CHECK (length(intent_digest) = 64),
    params_digest TEXT NOT NULL CHECK (length(params_digest) = 64),
    current_revision INTEGER NOT NULL CHECK (current_revision >= 0),
    caller_uid INTEGER NOT NULL CHECK (caller_uid BETWEEN 0 AND 4294967295),
    created_at_unix INTEGER NOT NULL,
    updated_at_unix INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_works_updated ON works(updated_at_unix DESC, work_id ASC);
CREATE INDEX idx_works_uid_updated ON works(caller_uid, updated_at_unix DESC, work_id ASC);
CREATE INDEX idx_works_route_updated ON works(route, updated_at_unix DESC, work_id ASC);
CREATE INDEX idx_works_uid_route_updated ON works(caller_uid, route, updated_at_unix DESC, work_id ASC);

CREATE TABLE approvals (
    approval_ref TEXT PRIMARY KEY,
    work_key TEXT NOT NULL UNIQUE CHECK (
        length(CAST(work_key AS BLOB)) BETWEEN 1 AND 256
    ),
    route TEXT NOT NULL,
    caller_uid INTEGER NOT NULL CHECK (caller_uid BETWEEN 0 AND 4294967295),
    params_digest TEXT NOT NULL CHECK (length(params_digest) = 64),
    policy_digest TEXT NOT NULL CHECK (length(policy_digest) = 64),
    frozen_request_digest TEXT NOT NULL CHECK (length(frozen_request_digest) = 64),
    frozen_request_json TEXT NOT NULL CHECK (
        length(CAST(frozen_request_json AS BLOB)) BETWEEN 1 AND 262144
    ),
    state TEXT NOT NULL CHECK (state IN ('pending', 'denied', 'invalidated')),
    created_at_unix INTEGER NOT NULL CHECK (created_at_unix > 0),
    expires_at_unix INTEGER NOT NULL,
    decided_at_unix INTEGER,
    operator_uid INTEGER CHECK (operator_uid BETWEEN 0 AND 4294967295),
    reason TEXT,
    CHECK (expires_at_unix > created_at_unix),
    CHECK (
        (
            state = 'pending'
            AND decided_at_unix IS NULL
            AND operator_uid IS NULL
            AND reason IS NULL
        )
        OR
        (
            state = 'denied'
            AND decided_at_unix IS NOT NULL
            AND operator_uid IS NOT NULL
            AND operator_uid <> caller_uid
            AND reason IS NOT NULL
            AND length(CAST(reason AS BLOB)) BETWEEN 1 AND 512
        )
        OR
        (
            state = 'invalidated'
            AND decided_at_unix IS NOT NULL
            AND operator_uid IS NULL
        )
    )
) STRICT;

CREATE TABLE attempts (
    attempt_ref TEXT PRIMARY KEY,
    work_id TEXT NOT NULL REFERENCES works(work_id),
    revision INTEGER NOT NULL CHECK (revision >= 0),
    admission_seq INTEGER NOT NULL UNIQUE CHECK (admission_seq > 0),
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
    policy_digest TEXT NOT NULL CHECK (length(policy_digest) = 64),
    sum_debit INTEGER NOT NULL CHECK (sum_debit >= 0),
    approval_ref TEXT UNIQUE,
    approved_by_uid INTEGER CHECK (approved_by_uid BETWEEN 0 AND 4294967295),
    receipt_fp INTEGER,
    receipt_json TEXT,
    acceptance_id TEXT,
    nonexec_id TEXT,
    lookup_count INTEGER NOT NULL DEFAULT 0 CHECK (lookup_count >= 0),
    created_at_unix INTEGER NOT NULL,
    updated_at_unix INTEGER NOT NULL,
    CHECK (approval_ref IS NULL OR approved_by_uid IS NOT NULL)
) STRICT;

CREATE INDEX idx_attempts_work_id ON attempts(work_id);
CREATE INDEX idx_attempts_state ON attempts(state);

CREATE TABLE evidence (
    id INTEGER PRIMARY KEY,
    attempt_ref TEXT NOT NULL REFERENCES attempts(attempt_ref),
    kind TEXT NOT NULL,
    value_id TEXT,
    source TEXT NOT NULL,
    provenance TEXT NOT NULL,
    operator_uid INTEGER,
    reason TEXT,
    observed_at_unix INTEGER NOT NULL,
    metadata_json TEXT NOT NULL
) STRICT;

CREATE INDEX idx_evidence_attempt_ref ON evidence(attempt_ref);
