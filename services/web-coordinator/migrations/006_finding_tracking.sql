-- Migration 006: track findings across scans of the same target, and record
-- when a job's notification was sent.
--
-- fingerprint   stable identity of an issue (internal/findingid), "v1:<hex>"
-- first_seen_at when this fingerprint first appeared for the target
-- is_new        true when no earlier scan of the target had this fingerprint
--
-- A "target" is the job's stored target (target_id) or, for ad-hoc jobs,
-- its target_url: COALESCE(target_id::text, target_url).
--
-- Existing rows get fingerprints from the coordinator's startup backfill,
-- which needs Go (URL normalisation), so they stay NULL here.

-- +goose Up
ALTER TABLE web_findings
    ADD COLUMN fingerprint   TEXT,
    ADD COLUMN first_seen_at TIMESTAMPTZ,
    ADD COLUMN is_new        BOOLEAN NOT NULL DEFAULT false;

CREATE INDEX idx_web_findings_fingerprint ON web_findings (fingerprint);

CREATE INDEX idx_web_jobs_series
    ON web_jobs ((COALESCE(target_id::text, target_url)), submitted_at);

ALTER TABLE web_jobs ADD COLUMN notified_at TIMESTAMPTZ;

-- Jobs that already finished must never notify retroactively.
UPDATE web_jobs SET notified_at = COALESCE(completed_at, NOW())
WHERE status IN ('complete', 'failed');

-- +goose Down
ALTER TABLE web_jobs DROP COLUMN notified_at;
DROP INDEX IF EXISTS idx_web_jobs_series;
DROP INDEX IF EXISTS idx_web_findings_fingerprint;
ALTER TABLE web_findings
    DROP COLUMN is_new,
    DROP COLUMN first_seen_at,
    DROP COLUMN fingerprint;
