-- Reviewed list of official domains. Every change is a revision that a second reviewer must approve.
CREATE TABLE reference_domains (
    id uuid PRIMARY KEY,
    official_domain text NOT NULL CHECK (official_domain ~ '^[a-z0-9.-]{4,253}$'),
    label_unicode text,
    entity text NOT NULL CHECK (char_length(entity) BETWEEN 2 AND 120),
    region text NOT NULL CHECK (region ~ '^[A-Z]{2}$|^GLOBAL$'),
    source_url text,
    source_note text NOT NULL CHECK (char_length(source_note) BETWEEN 5 AND 500),
    verified_at date NOT NULL,
    status text NOT NULL CHECK (status IN ('pending','active','rejected','retired')),
    revision int NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX reference_domains_active ON reference_domains (official_domain) WHERE status = 'active';
CREATE INDEX reference_domains_status ON reference_domains (status, created_at DESC, id DESC);

CREATE TABLE reference_domain_revisions (
    id uuid PRIMARY KEY,
    domain_id uuid NOT NULL REFERENCES reference_domains(id),
    revision int NOT NULL,
    action text NOT NULL CHECK (action IN ('create','update','retire')),
    payload jsonb NOT NULL,
    status text NOT NULL CHECK (status IN ('pending','approved','rejected')),
    proposed_by text NOT NULL,
    proposed_at timestamptz NOT NULL DEFAULT now(),
    reviewed_by text,
    reviewed_at timestamptz,
    review_note text CHECK (review_note IS NULL OR char_length(review_note) <= 500),
    CONSTRAINT four_eyes CHECK (reviewed_by IS NULL OR reviewed_by <> proposed_by),
    UNIQUE (domain_id, revision)
);
CREATE UNIQUE INDEX reference_domain_one_pending ON reference_domain_revisions (domain_id) WHERE status = 'pending';

-- Per-organisation cache: a shared cache would reveal which domains other tenants looked up.
CREATE TABLE domain_reputation (
    org_id uuid NOT NULL,
    domain text NOT NULL,
    sources jsonb NOT NULL,
    score numeric(5,4),
    risk_level text,
    version text NOT NULL,
    checked_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, domain)
);
CREATE INDEX domain_reputation_expiry ON domain_reputation (expires_at);

GRANT SELECT, INSERT, UPDATE ON reference_domains, reference_domain_revisions TO :app_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON domain_reputation TO :app_role;
