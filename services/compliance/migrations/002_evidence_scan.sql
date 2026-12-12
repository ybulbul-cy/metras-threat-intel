-- NFR-06: record the malware scan that every stored evidence file passed. Files stored before this migration
-- carry 'unscanned' and are not served while scanning is on.
ALTER TABLE evidence_objects
    ADD COLUMN scan_status text NOT NULL DEFAULT 'unscanned' CHECK (scan_status IN ('unscanned', 'clean', 'off')),
    ADD COLUMN scan_engine text,
    ADD COLUMN scanned_at timestamptz;
