-- Migration 005: reconcile the tool/scan_profile CHECK constraints with what
-- the API already accepts, and make room for additional analysis tools.
--
-- Two live contract bugs motivate this. The API validates scan_profile against
-- {passive,active,full,manual} (internal/api/handlers.go:275) and tool against
-- {zap,nuclei,manual} (handlers.go:721), but the constraints created in
-- 001_initial.sql only permit {passive,active,full} and {zap,nuclei}. So
-- POST /jobs with scan_profile "manual" -- which coordinator_client.py's
-- create_manual_job() sends -- and POST /jobs/{id}/findings with tool "manual"
-- both pass handler validation and then fail at INSERT with a 500.
--
-- The extra tool values come from the homelab-sec-assessment framework, which
-- pushes its findings here so they surface in the existing UI alongside the
-- automated pipeline's.
--
-- The constraints in 001/004 were declared inline on the column, so their names
-- were assigned by Postgres rather than chosen. Rather than assume the
-- <table>_<column>_check convention held, each step below discovers whatever
-- CHECK constraint currently governs the column and drops it, then adds a
-- replacement under an explicit name so future migrations can rely on it.

-- +goose Up

-- +goose StatementBegin
DO $$
DECLARE
    target  RECORD;
    dropped TEXT;
BEGIN
    FOR target IN
        SELECT * FROM (VALUES
            ('web_findings', 'tool',         $chk$tool IN ('zap','nuclei','manual','oidc-probe','surfacemap','opengrep','trivy')$chk$),
            ('web_jobs',     'scan_profile', $chk$scan_profile IN ('passive','active','full','manual')$chk$),
            ('scan_targets', 'scan_profile', $chk$scan_profile IN ('passive','active','full','manual')$chk$)
        ) AS t(tbl, col, check_expr)
    LOOP
        -- Drop every CHECK constraint on this table that references the column.
        FOR dropped IN
            SELECT c.conname
            FROM pg_constraint c
            JOIN pg_attribute a
              ON a.attrelid = c.conrelid AND a.attnum = ANY (c.conkey)
            WHERE c.contype = 'c'
              AND c.conrelid = target.tbl::regclass
              AND a.attname = target.col
        LOOP
            EXECUTE format('ALTER TABLE %I DROP CONSTRAINT %I', target.tbl, dropped);
            RAISE NOTICE 'dropped % on %.%', dropped, target.tbl, target.col;
        END LOOP;

        EXECUTE format(
            'ALTER TABLE %I ADD CONSTRAINT %I CHECK (%s)',
            target.tbl, target.tbl || '_' || target.col || '_check', target.check_expr
        );
    END LOOP;
END
$$;
-- +goose StatementEnd

-- +goose Down

-- Rows using the newly-permitted values would violate the restored constraints,
-- so remove them first. Destructive by necessity: a down-migration that failed
-- partway would leave the schema in a worse state than either version.
DELETE FROM web_findings WHERE tool NOT IN ('zap','nuclei');
DELETE FROM web_jobs     WHERE scan_profile NOT IN ('passive','active','full');
DELETE FROM scan_targets WHERE scan_profile NOT IN ('passive','active','full');

ALTER TABLE web_findings DROP CONSTRAINT IF EXISTS web_findings_tool_check;
ALTER TABLE web_findings ADD  CONSTRAINT web_findings_tool_check
    CHECK (tool IN ('zap','nuclei'));

ALTER TABLE web_jobs DROP CONSTRAINT IF EXISTS web_jobs_scan_profile_check;
ALTER TABLE web_jobs ADD  CONSTRAINT web_jobs_scan_profile_check
    CHECK (scan_profile IN ('passive','active','full'));

ALTER TABLE scan_targets DROP CONSTRAINT IF EXISTS scan_targets_scan_profile_check;
ALTER TABLE scan_targets ADD  CONSTRAINT scan_targets_scan_profile_check
    CHECK (scan_profile IN ('passive','active','full'));
