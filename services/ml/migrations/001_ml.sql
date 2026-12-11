CREATE TABLE model_registry (
    version text PRIMARY KEY CHECK (version ~ '^[a-z0-9][a-z0-9.-]{2,63}$'),
    artifact_hash text NOT NULL CHECK (artifact_hash ~ '^[0-9a-f]{64}$'),
    dataset_version text NOT NULL,
    licensed_real_world boolean NOT NULL,
    metrics jsonb NOT NULL,
    gate jsonb NOT NULL,
    status text NOT NULL CHECK (status IN ('experimental','accepted','retired')),
    model_card text,
    registered_at timestamptz NOT NULL DEFAULT now(),
    promoted_at timestamptz,
    promoted_by text
);

CREATE TABLE feedback (
    id uuid PRIMARY KEY,
    org_id uuid NOT NULL,
    analysis_id uuid NOT NULL,
    submitted_by text NOT NULL,
    label text NOT NULL CHECK (label IN ('legitimate','suspicious','phishing','scam')),
    predicted_label text,
    model_version text,
    consent boolean NOT NULL,
    text_sealed bytea,
    comment text CHECK (comment IS NULL OR char_length(comment) <= 500),
    status text NOT NULL DEFAULT 'pending_review' CHECK (status IN ('pending_review','approved','rejected')),
    reviewed_by text,
    review_reason text,
    reviewed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    -- Text is kept only when the submitter consented to its use for training.
    CONSTRAINT text_only_with_consent CHECK (consent OR text_sealed IS NULL),
    UNIQUE (org_id, analysis_id, submitted_by)
);
CREATE INDEX feedback_org_created ON feedback (org_id, created_at DESC, id DESC);
CREATE INDEX feedback_status ON feedback (status, created_at);

GRANT SELECT, INSERT, UPDATE ON model_registry, feedback TO :app_role;
