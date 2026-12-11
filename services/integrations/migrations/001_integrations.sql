CREATE TABLE plans (
    code text PRIMARY KEY CHECK (code ~ '^[a-z][a-z0-9-]{2,31}$'),
    name text NOT NULL,
    daily_quota int NOT NULL CHECK (daily_quota BETWEEN 1 AND 10000000),
    monthly_price_cents int NOT NULL DEFAULT 0 CHECK (monthly_price_cents >= 0),
    created_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO plans (code, name, daily_quota) VALUES ('community', 'Community', 200), ('team', 'Team', 5000);

CREATE TABLE org_plans (
    org_id uuid PRIMARY KEY,
    plan_code text NOT NULL REFERENCES plans(code),
    assigned_by text NOT NULL,
    assigned_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE usage_counters (
    scope text NOT NULL CHECK (scope IN ('org','key')),
    scope_id uuid NOT NULL,
    day date NOT NULL,
    used int NOT NULL DEFAULT 0 CHECK (used >= 0),
    PRIMARY KEY (scope, scope_id, day)
);

CREATE TABLE usage_events (
    id uuid PRIMARY KEY,
    org_id uuid NOT NULL,
    key_id uuid,
    kind text NOT NULL,
    units int NOT NULL CHECK (units BETWEEN 1 AND 50),
    idempotency_hash bytea NOT NULL UNIQUE,
    day date NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX usage_events_org ON usage_events (org_id, created_at DESC);

CREATE TABLE event_log (
    event_id uuid PRIMARY KEY,
    topic text NOT NULL,
    source text NOT NULL,
    org_id uuid,
    payload jsonb NOT NULL,
    occurred_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX event_log_org ON event_log (org_id, occurred_at DESC);

GRANT SELECT, INSERT, UPDATE ON plans, org_plans, usage_counters, usage_events, event_log TO :app_role;
