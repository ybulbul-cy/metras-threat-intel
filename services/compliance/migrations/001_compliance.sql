-- Versioned control catalogues. A framework version and its controls never change after import:
-- a new text is a new version, and assessments stay pinned to the version (and hash) they started on.
CREATE TABLE frameworks (
    id uuid PRIMARY KEY,
    code text NOT NULL CHECK (code ~ '^[A-Z0-9][A-Z0-9-]{1,40}$'),
    version text NOT NULL CHECK (version ~ '^[0-9A-Za-z.-]{1,30}$'),
    title_ar text NOT NULL,
    title_en text NOT NULL,
    published_at date NOT NULL,
    source_url text CHECK (source_url IS NULL OR source_url LIKE 'https://%'),
    licence text NOT NULL CHECK (char_length(licence) BETWEEN 3 AND 300),
    licence_status text NOT NULL CHECK (licence_status IN ('unverified','verified','revoked')),
    licence_checked_by text,
    licence_checked_at timestamptz,
    content_hash text NOT NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
    is_demo boolean NOT NULL,
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','retired')),
    imported_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (code, version)
);

CREATE TABLE controls (
    id uuid PRIMARY KEY,
    framework_id uuid NOT NULL REFERENCES frameworks(id),
    control_code text NOT NULL CHECK (control_code ~ '^[A-Za-z0-9][A-Za-z0-9.-]{0,30}$'),
    domain text NOT NULL,
    question_ar text NOT NULL,
    question_en text NOT NULL,
    guidance_ar text NOT NULL,
    guidance_en text NOT NULL,
    weight numeric(5,2) NOT NULL CHECK (weight > 0 AND weight <= 100),
    position int NOT NULL,
    UNIQUE (framework_id, control_code)
);

CREATE OR REPLACE FUNCTION frameworks_freeze() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN RAISE EXCEPTION 'frameworks are never deleted'; END IF;
  IF NEW.code <> OLD.code OR NEW.version <> OLD.version OR NEW.content_hash <> OLD.content_hash
     OR NEW.published_at <> OLD.published_at OR NEW.is_demo <> OLD.is_demo THEN
    RAISE EXCEPTION 'framework content is immutable; import a new version';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER frameworks_frozen BEFORE UPDATE OR DELETE ON frameworks FOR EACH ROW EXECUTE FUNCTION frameworks_freeze();

CREATE OR REPLACE FUNCTION immutable_row() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION '% rows are immutable', TG_TABLE_NAME;
END $$;
CREATE TRIGGER controls_frozen BEFORE UPDATE OR DELETE ON controls FOR EACH ROW EXECUTE FUNCTION immutable_row();

CREATE TABLE assessments (
    id uuid PRIMARY KEY,
    org_id uuid NOT NULL,
    framework_id uuid NOT NULL REFERENCES frameworks(id),
    framework_hash text NOT NULL,
    title text NOT NULL CHECK (char_length(title) BETWEEN 3 AND 120),
    state text NOT NULL CHECK (state IN ('DRAFT','IN_PROGRESS','COMPLETED')),
    version int NOT NULL DEFAULT 1,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    completed_at timestamptz,
    completed_by text
);
CREATE INDEX assessments_org ON assessments (org_id, created_at DESC, id DESC);

CREATE TABLE evidence_objects (
    id uuid PRIMARY KEY,
    org_id uuid NOT NULL,
    assessment_id uuid NOT NULL REFERENCES assessments(id),
    filename text NOT NULL CHECK (char_length(filename) BETWEEN 1 AND 120),
    content_type text NOT NULL,
    size_bytes int NOT NULL CHECK (size_bytes > 0 AND size_bytes <= 10485760),
    sha256 text NOT NULL,
    storage_key text NOT NULL UNIQUE,
    uploaded_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    deleted_at timestamptz
);
CREATE INDEX evidence_assessment ON evidence_objects (assessment_id, created_at);

CREATE TABLE answers (
    assessment_id uuid NOT NULL REFERENCES assessments(id),
    control_id uuid NOT NULL REFERENCES controls(id),
    status text NOT NULL CHECK (status IN ('compliant','partial','non_compliant','not_applicable')),
    comment text CHECK (comment IS NULL OR char_length(comment) <= 2000),
    evidence_ids uuid[] NOT NULL DEFAULT '{}',
    answered_by text NOT NULL,
    answered_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (assessment_id, control_id)
);

-- Report versions are append-only; the stored hash lets a reader prove a report was not altered.
CREATE TABLE report_versions (
    id uuid PRIMARY KEY,
    assessment_id uuid NOT NULL REFERENCES assessments(id),
    org_id uuid NOT NULL,
    version int NOT NULL,
    final boolean NOT NULL,
    content jsonb NOT NULL,
    content_hash text NOT NULL,
    generated_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (assessment_id, version)
);
CREATE OR REPLACE FUNCTION report_versions_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  -- Deletion is allowed only inside a tenant purge transaction that names this organisation.
  IF TG_OP = 'DELETE' AND current_setting('metras.purge_org', true) = OLD.org_id::text THEN RETURN OLD; END IF;
  RAISE EXCEPTION 'report versions are immutable';
END $$;
CREATE TRIGGER report_versions_frozen BEFORE UPDATE OR DELETE ON report_versions
    FOR EACH ROW EXECUTE FUNCTION report_versions_guard();

GRANT SELECT, INSERT, UPDATE ON frameworks, assessments, evidence_objects, answers TO :app_role;
GRANT SELECT, INSERT ON controls, report_versions TO :app_role;
GRANT DELETE ON assessments, evidence_objects, answers, report_versions TO :app_role;
