-- Shared IoC collection. Trust state (status), risk (level) and confidence are independent fields.
CREATE TABLE iocs (
    id uuid PRIMARY KEY,
    type text NOT NULL CHECK (type IN ('ip','domain','url','hash','email')),
    normalized_value text NOT NULL CHECK (char_length(normalized_value) BETWEEN 3 AND 2100),
    attributes jsonb NOT NULL DEFAULT '{}'::jsonb,
    region text NOT NULL CHECK (region ~ '^([A-Z]{2}|MENA|GLOBAL)$'),
    level text NOT NULL CHECK (level IN ('low','medium','high','critical')),
    score numeric(4,3) NOT NULL CHECK (score BETWEEN 0 AND 1),
    confidence numeric(4,3) NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    status text NOT NULL CHECK (status IN ('PENDING','VERIFIED','REJECTED','ARCHIVED')),
    tags text[] NOT NULL DEFAULT '{}',
    first_seen timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    version int NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (type, normalized_value)
);
CREATE INDEX iocs_status_seen ON iocs (status, last_seen DESC, id DESC);
CREATE INDEX iocs_filter ON iocs (status, type, region, level, last_seen DESC, id DESC);
CREATE INDEX iocs_value_prefix ON iocs (normalized_value text_pattern_ops);
CREATE INDEX iocs_tags ON iocs USING gin (tags);

-- Licensed feeds. Ingestion is refused unless the licence was verified by a platform admin.
CREATE TABLE feeds (
    id uuid PRIMARY KEY,
    code text NOT NULL UNIQUE CHECK (code ~ '^[a-z0-9][a-z0-9-]{2,40}$'),
    name text NOT NULL CHECK (char_length(name) BETWEEN 3 AND 120),
    licence text,
    licence_url text,
    licence_status text NOT NULL CHECK (licence_status IN ('unverified','verified','revoked')),
    licence_checked_by text,
    licence_checked_at timestamptz,
    default_region text NOT NULL DEFAULT 'GLOBAL',
    default_confidence numeric(4,3) NOT NULL DEFAULT 0.5 CHECK (default_confidence BETWEEN 0 AND 1),
    review_required boolean NOT NULL DEFAULT true,
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
    checkpoint text,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- Provenance: every sighting of an IoC from a feed or a report, with its licence.
CREATE TABLE ioc_sources (
    id uuid PRIMARY KEY,
    ioc_id uuid NOT NULL REFERENCES iocs(id),
    source_kind text NOT NULL CHECK (source_kind IN ('feed','report','reviewer')),
    source_id text NOT NULL,
    external_id text NOT NULL,
    observed_at timestamptz NOT NULL,
    licence text NOT NULL,
    confidence numeric(4,3) NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (ioc_id, source_kind, source_id, external_id)
);
CREATE INDEX ioc_sources_ioc ON ioc_sources (ioc_id, observed_at DESC);

CREATE TABLE observations (
    id uuid PRIMARY KEY,
    ioc_id uuid NOT NULL REFERENCES iocs(id),
    source_kind text NOT NULL,
    source_id text NOT NULL,
    observed_at timestamptz NOT NULL,
    region text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX observations_ioc ON observations (ioc_id, observed_at DESC);
CREATE INDEX observations_region_time ON observations (region, observed_at DESC);

-- Organisation reports: private to the reporting organisation and to reviewers; the note is never shared.
CREATE TABLE ioc_reports (
    id uuid PRIMARY KEY,
    org_id uuid NOT NULL,
    reporter text NOT NULL,
    ioc_id uuid NOT NULL REFERENCES iocs(id),
    note text CHECK (note IS NULL OR char_length(note) <= 500),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, ioc_id)
);
CREATE INDEX ioc_reports_org ON ioc_reports (org_id, created_at DESC, id DESC);

CREATE TABLE review_events (
    id uuid PRIMARY KEY,
    ioc_id uuid NOT NULL REFERENCES iocs(id),
    reviewer text NOT NULL,
    decision text NOT NULL CHECK (decision IN ('verify','reject','archive','auto_verify','reopen','purge_archive')),
    reason text NOT NULL CHECK (char_length(reason) BETWEEN 3 AND 500),
    from_status text NOT NULL,
    to_status text NOT NULL,
    version int NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX review_events_ioc ON review_events (ioc_id, created_at);

-- Campaigns are created only by reviewers with evidence; the service never infers them from name similarity.
CREATE TABLE campaigns (
    id uuid PRIMARY KEY,
    name text NOT NULL CHECK (char_length(name) BETWEEN 3 AND 120),
    evidence text NOT NULL CHECK (char_length(evidence) BETWEEN 10 AND 1000),
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE campaign_iocs (
    campaign_id uuid NOT NULL REFERENCES campaigns(id),
    ioc_id uuid NOT NULL REFERENCES iocs(id),
    PRIMARY KEY (campaign_id, ioc_id)
);

CREATE TABLE feed_runs (
    id uuid PRIMARY KEY,
    feed_id uuid NOT NULL REFERENCES feeds(id),
    checkpoint_before text,
    checkpoint_after text,
    items_total int NOT NULL,
    inserted int NOT NULL,
    updated int NOT NULL,
    duplicates int NOT NULL,
    dead_lettered int NOT NULL,
    started_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE feed_dlq (
    id uuid PRIMARY KEY,
    feed_id uuid NOT NULL REFERENCES feeds(id),
    run_id uuid NOT NULL REFERENCES feed_runs(id),
    item jsonb NOT NULL,
    error_code text NOT NULL,
    status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','discarded')),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX feed_dlq_feed ON feed_dlq (feed_id, status, created_at DESC);

GRANT SELECT, INSERT, UPDATE ON iocs, feeds, ioc_sources, observations, ioc_reports, review_events, campaigns,
    campaign_iocs, feed_runs, feed_dlq TO :app_role;
GRANT DELETE ON ioc_reports, ioc_sources, observations TO :app_role;
