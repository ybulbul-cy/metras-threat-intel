-- Webhooks: per-organisation endpoints; the signing secret is stored sealed (AES-GCM) and shown once.
CREATE TABLE webhook_endpoints (
    id uuid PRIMARY KEY,
    org_id uuid NOT NULL,
    url text NOT NULL CHECK (char_length(url) <= 2048),
    description text CHECK (description IS NULL OR char_length(description) <= 200),
    topics text[] NOT NULL CHECK (cardinality(topics) BETWEEN 1 AND 20),
    secret_sealed bytea NOT NULL,
    secret_hint text NOT NULL,
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
    created_by text NOT NULL,
    version int NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX webhook_endpoints_org ON webhook_endpoints (org_id, created_at);

-- One row per (endpoint, event). Retries reuse the row; after max attempts it moves to the DLQ.
CREATE TABLE webhook_deliveries (
    id uuid PRIMARY KEY,
    endpoint_id uuid NOT NULL REFERENCES webhook_endpoints(id) ON DELETE CASCADE,
    org_id uuid NOT NULL,
    event_id uuid NOT NULL,
    topic text NOT NULL,
    body jsonb NOT NULL,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','delivered','dlq')),
    attempts int NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    last_status_code int,
    last_error text CHECK (last_error IS NULL OR char_length(last_error) <= 200),
    delivered_at timestamptz,
    dead_at timestamptz,
    redeliveries int NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (endpoint_id, event_id)
);
CREATE INDEX webhook_deliveries_due ON webhook_deliveries (next_attempt_at) WHERE status = 'pending';
CREATE INDEX webhook_deliveries_endpoint ON webhook_deliveries (endpoint_id, created_at DESC);

-- In-platform notifications, per organisation; read state per user.
CREATE TABLE notifications (
    id uuid PRIMARY KEY,
    org_id uuid NOT NULL,
    event_id uuid NOT NULL,
    topic text NOT NULL,
    severity text NOT NULL CHECK (severity IN ('info','warning','critical')),
    title_en text NOT NULL,
    title_ar text NOT NULL,
    data jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, event_id)
);
CREATE INDEX notifications_org ON notifications (org_id, created_at DESC, id DESC);

CREATE TABLE notification_reads (
    notification_id uuid NOT NULL REFERENCES notifications(id) ON DELETE CASCADE,
    actor text NOT NULL,
    read_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (notification_id, actor)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON webhook_endpoints, webhook_deliveries, notifications, notification_reads
    TO :app_role;
GRANT DELETE ON org_plans, usage_counters, usage_events, event_log TO :app_role;
