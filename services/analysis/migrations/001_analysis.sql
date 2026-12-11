CREATE TABLE batches (
    id uuid PRIMARY KEY,
    org_id uuid NOT NULL,
    actor text NOT NULL,
    item_count int NOT NULL CHECK (item_count BETWEEN 1 AND 50),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX batches_org_created ON batches (org_id, created_at DESC);

CREATE TABLE submissions (
    id uuid PRIMARY KEY,
    org_id uuid NOT NULL,
    actor text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('text','url')),
    status text NOT NULL CHECK (status IN ('QUEUED','RUNNING','SUCCEEDED','PARTIAL','FAILED','CANCELLED')),
    input_hash bytea NOT NULL,
    input_sealed bytea,
    input_meta jsonb NOT NULL DEFAULT '{}'::jsonb,
    batch_id uuid REFERENCES batches(id) ON DELETE CASCADE,
    item_index int CHECK (item_index IS NULL OR item_index BETWEEN 0 AND 49),
    client_ref text CHECK (client_ref IS NULL OR char_length(client_ref) <= 64),
    retention_until timestamptz NOT NULL,
    result_retention_until timestamptz NOT NULL,
    input_deleted_at timestamptz,
    deleted_at timestamptz,
    error_code text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (batch_id, item_index)
);
CREATE INDEX submissions_org_created ON submissions (org_id, created_at DESC, id DESC);
CREATE INDEX submissions_retention ON submissions (retention_until) WHERE input_sealed IS NOT NULL;
CREATE INDEX submissions_result_retention ON submissions (result_retention_until) WHERE deleted_at IS NULL;

CREATE TABLE text_results (
    submission_id uuid PRIMARY KEY REFERENCES submissions(id) ON DELETE CASCADE,
    org_id uuid NOT NULL,
    label text CHECK (label IN ('legitimate','suspicious','phishing','scam')),
    labels jsonb,
    risk_score numeric(5,4) NOT NULL CHECK (risk_score BETWEEN 0 AND 1),
    risk_level text NOT NULL CHECK (risk_level IN ('low','medium','high','critical')),
    confidence numeric(5,4) CHECK (confidence IS NULL OR confidence BETWEEN 0 AND 1),
    model_version text,
    rules_version text NOT NULL,
    scoring_version text NOT NULL,
    pattern_scores jsonb NOT NULL,
    other_scores jsonb NOT NULL,
    signals jsonb NOT NULL,
    explanations jsonb NOT NULL,
    partial_reasons jsonb NOT NULL DEFAULT '[]'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE url_results (
    submission_id uuid PRIMARY KEY REFERENCES submissions(id) ON DELETE CASCADE,
    org_id uuid NOT NULL,
    normalized_domain text,
    display_url text,
    signals jsonb NOT NULL,
    source_status jsonb NOT NULL,
    score numeric(5,4) CHECK (score IS NULL OR score BETWEEN 0 AND 1),
    risk_level text CHECK (risk_level IS NULL OR risk_level IN ('low','medium','high','critical','unknown')),
    version text NOT NULL,
    partial_reasons jsonb NOT NULL DEFAULT '[]'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE jobs (
    id uuid PRIMARY KEY,
    submission_id uuid NOT NULL UNIQUE REFERENCES submissions(id) ON DELETE CASCADE,
    org_id uuid NOT NULL,
    status text NOT NULL CHECK (status IN ('queued','running','done','failed','cancelled')),
    attempts int NOT NULL DEFAULT 0,
    max_attempts int NOT NULL DEFAULT 3 CHECK (max_attempts BETWEEN 1 AND 10),
    next_run timestamptz NOT NULL DEFAULT now(),
    lease_until timestamptz,
    last_error text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX jobs_pick ON jobs (next_run) WHERE status IN ('queued','running');

CREATE TABLE idempotency_keys (
    org_id uuid NOT NULL,
    key_hash bytea NOT NULL,
    request_hash bytea NOT NULL,
    response jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, key_hash)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON batches, submissions, text_results, url_results, jobs, idempotency_keys TO :app_role;
