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
        OR (
            continuity_seq > 0
            AND prev_witness_digest IS NOT NULL
            AND length(prev_witness_digest) = 64
        )
    ),
    seal_seq INTEGER NOT NULL DEFAULT 0 CHECK (seal_seq >= 0),
    seal_commitment TEXT NOT NULL CHECK (length(seal_commitment) = 64),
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
    sum_unit_mode TEXT CHECK (
        sum_unit_mode IS NULL OR sum_unit_mode IN ('body_field', 'implicit')
    ),
    sum_unit_field TEXT,
    sum_unit_value TEXT,
    sum_used INTEGER NOT NULL DEFAULT 0 CHECK (sum_used >= 0),
    CHECK (
        (
            sum_field IS NULL
            AND sum_unit_mode IS NULL
            AND sum_unit_field IS NULL
            AND sum_unit_value IS NULL
            AND sum_used = 0
        )
        OR
        (
            sum_field IS NOT NULL AND length(sum_field) > 0
            AND sum_unit_mode IS NOT NULL AND sum_unit_mode = 'body_field'
            AND sum_unit_field IS NOT NULL AND length(sum_unit_field) > 0
            AND sum_field <> sum_unit_field
            AND sum_unit_value IS NOT NULL AND length(sum_unit_value) > 0
        )
        OR
        (
            sum_field IS NOT NULL AND length(sum_field) > 0
            AND sum_unit_mode IS NOT NULL AND sum_unit_mode = 'implicit'
            AND sum_unit_field IS NULL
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
    close_seal_seq INTEGER CHECK (close_seal_seq IS NULL OR close_seal_seq > 0),
    closed_at_unix INTEGER CHECK (closed_at_unix IS NULL OR closed_at_unix > 0),
    closed_by_uid INTEGER CHECK (
        closed_by_uid IS NULL OR closed_by_uid BETWEEN 0 AND 4294967295
    ),
    close_reason TEXT CHECK (
        close_reason IS NULL OR length(CAST(close_reason AS BLOB)) BETWEEN 1 AND 512
    ),
    close_attempt_ref TEXT,
    action_basis TEXT NOT NULL CHECK (
        action_basis IN (
            'settled',
            'unresolved',
            'admitted',
            'after_local_abort',
            'after_not_executed'
        )
    ),
    attempt_count INTEGER NOT NULL CHECK (attempt_count >= 0),
    local_abort_count INTEGER NOT NULL CHECK (local_abort_count >= 0),
    created_at_unix INTEGER NOT NULL,
    updated_at_unix INTEGER NOT NULL,
    CHECK (
        (
            close_seal_seq IS NULL
            AND closed_at_unix IS NULL
            AND closed_by_uid IS NULL
            AND close_reason IS NULL
            AND close_attempt_ref IS NULL
        )
        OR
        (
            close_seal_seq IS NOT NULL
            AND closed_at_unix IS NOT NULL
            AND closed_by_uid IS NOT NULL
            AND close_reason IS NOT NULL
            AND close_attempt_ref IS NOT NULL
        )
    )
) STRICT;

CREATE UNIQUE INDEX idx_works_close_seal_seq ON works(close_seal_seq) WHERE close_seal_seq IS NOT NULL;
CREATE INDEX idx_works_updated ON works(updated_at_unix DESC, work_id ASC);
CREATE INDEX idx_works_uid_updated ON works(caller_uid, updated_at_unix DESC, work_id ASC);
CREATE INDEX idx_works_route_updated ON works(route, updated_at_unix DESC, work_id ASC);
CREATE INDEX idx_works_uid_route_updated ON works(caller_uid, route, updated_at_unix DESC, work_id ASC);
CREATE INDEX idx_works_basis_page ON works(action_basis, updated_at_unix DESC, work_id ASC);
CREATE INDEX idx_works_route_basis_page ON works(route, action_basis, updated_at_unix DESC, work_id ASC);
CREATE INDEX idx_works_uid_basis_page ON works(caller_uid, action_basis, updated_at_unix DESC, work_id ASC);
CREATE INDEX idx_works_uid_route_basis_page ON works(caller_uid, route, action_basis, updated_at_unix DESC, work_id ASC);

CREATE TABLE approvals (
    approval_ref TEXT PRIMARY KEY,
    work_key TEXT NOT NULL UNIQUE CHECK (
        length(CAST(work_key AS BLOB)) BETWEEN 1 AND 256
    ),
    route TEXT NOT NULL,
    caller_uid INTEGER NOT NULL CHECK (caller_uid BETWEEN 0 AND 4294967295),
    params_digest TEXT NOT NULL CHECK (length(params_digest) = 64),
    policy_digest TEXT NOT NULL CHECK (length(policy_digest) = 64),
    frozen_request_digest TEXT CHECK (
        frozen_request_digest IS NULL OR length(frozen_request_digest) = 64
    ),
    frozen_request_json TEXT CHECK (
        frozen_request_json IS NULL
        OR length(CAST(frozen_request_json AS BLOB)) BETWEEN 1 AND 262144
    ),
    state TEXT NOT NULL CHECK (state IN ('pending', 'expired', 'invalidated')),
    created_at_unix INTEGER NOT NULL CHECK (created_at_unix > 0),
    expires_at_unix INTEGER NOT NULL,
    decided_at_unix INTEGER CHECK (decided_at_unix IS NULL OR decided_at_unix > 0),
    invalidation_reason TEXT CHECK (
        invalidation_reason IS NULL
        OR length(CAST(invalidation_reason AS BLOB)) BETWEEN 1 AND 128
    ),
    CHECK (expires_at_unix > created_at_unix),
    CHECK (
        (
            state = 'pending'
            AND frozen_request_digest IS NOT NULL
            AND frozen_request_json IS NOT NULL
            AND decided_at_unix IS NULL
            AND invalidation_reason IS NULL
        )
        OR
        (
            state = 'expired'
            AND frozen_request_digest IS NULL
            AND frozen_request_json IS NULL
            AND decided_at_unix IS NOT NULL
            AND invalidation_reason IS NULL
        )
        OR
        (
            state = 'invalidated'
            AND frozen_request_digest IS NULL
            AND frozen_request_json IS NULL
            AND decided_at_unix IS NOT NULL
            AND invalidation_reason IS NOT NULL
        )
    )
) STRICT;

CREATE TABLE work_tombstones (
    work_key TEXT PRIMARY KEY CHECK (
        length(CAST(work_key AS BLOB)) BETWEEN 1 AND 256
    ),
    seal_seq INTEGER NOT NULL UNIQUE CHECK (seal_seq > 0),
    route TEXT NOT NULL,
    caller_uid INTEGER NOT NULL CHECK (caller_uid BETWEEN 0 AND 4294967295),
    approval_ref TEXT NOT NULL UNIQUE,
    params_digest TEXT NOT NULL CHECK (length(params_digest) = 64),
    policy_digest TEXT NOT NULL CHECK (length(policy_digest) = 64),
    state TEXT NOT NULL CHECK (state IN ('withdrawn', 'denied')),
    decided_at_unix INTEGER NOT NULL CHECK (decided_at_unix > 0),
    operator_uid INTEGER CHECK (
        operator_uid IS NULL OR operator_uid BETWEEN 1 AND 4294967295
    ),
    reason TEXT,
    CHECK (
        (
            state = 'withdrawn'
            AND operator_uid IS NULL
            AND reason IS NULL
        )
        OR
        (
            state = 'denied'
            AND operator_uid IS NOT NULL
            AND operator_uid <> caller_uid
            AND reason IS NOT NULL
            AND length(CAST(reason AS BLOB)) BETWEEN 1 AND 512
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
            'outcome_unknown',
            'http_success_validated',
            'http_refusal_validated',
            'execution_confirmed',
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
    approved_by_uid INTEGER CHECK (
        approved_by_uid IS NULL OR approved_by_uid BETWEEN 0 AND 4294967295
    ),
    receipt_fp INTEGER,
    receipt_json TEXT,
    execution_id TEXT CHECK (
        execution_id IS NULL
        OR length(CAST(execution_id AS BLOB)) BETWEEN 1 AND 512
    ),
    execution_source TEXT CHECK (
        execution_source IS NULL
        OR execution_source IN ('operator_attestation', 'route_lookup')
    ),
    nonexec_id TEXT,
    lookup_count INTEGER NOT NULL DEFAULT 0 CHECK (lookup_count >= 0),
    created_at_unix INTEGER NOT NULL,
    updated_at_unix INTEGER NOT NULL,
    CHECK (approval_ref IS NULL OR approved_by_uid IS NOT NULL),
    CHECK (
        (
            state = 'execution_confirmed'
            AND execution_source IS NOT NULL
            AND (execution_source <> 'route_lookup' OR execution_id IS NOT NULL)
        )
        OR state = 'disputed'
        OR (
            state NOT IN ('execution_confirmed', 'disputed')
            AND execution_id IS NULL
            AND execution_source IS NULL
        )
    )
) STRICT;

CREATE INDEX idx_attempts_work_id ON attempts(work_id);
CREATE INDEX idx_attempts_state ON attempts(state);

CREATE TABLE evidence (
    id INTEGER PRIMARY KEY,
    work_id TEXT NOT NULL REFERENCES works(work_id),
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
CREATE INDEX idx_evidence_work_id ON evidence(work_id, id ASC);
