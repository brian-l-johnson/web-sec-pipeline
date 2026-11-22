package store

// Cross-scan tracking of findings (migration 006).
//
// A job's "series" is every non-manual scan of the same target:
// COALESCE(target_id::text, target_url). Within a series a finding's
// fingerprint (internal/findingid) identifies the same issue across runs.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/brian-l-johnson/web-sec-pipeline/services/web-coordinator/internal/findingid"
)

// findingCols is the column order scanFindings expects.
var findingCols = []string{
	"id", "job_id", "tool", "severity", "title", "url",
	"description", "evidence", "cwe", "template_id", "created_at", "triage_status",
	"details", "fingerprint", "first_seen_at", "is_new",
}

// selectFindings renders findingCols, optionally qualified with a table alias.
func selectFindings(alias string) string {
	p := ""
	if alias != "" {
		p = alias + "."
	}
	out := make([]string, len(findingCols))
	for i, c := range findingCols {
		if c == "fingerprint" { // NULL for rows the backfill has not reached
			out[i] = "COALESCE(" + p + c + ", '')"
		} else {
			out[i] = p + c
		}
	}
	return strings.Join(out, ", ")
}

var findingColumns = selectFindings("")

func severityOrder(alias string) string {
	col := "severity"
	if alias != "" {
		col = alias + ".severity"
	}
	return "CASE " + col + ` WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3
		WHEN 'low' THEN 4 WHEN 'info' THEN 5 ELSE 6 END`
}

func scanFindings(rows pgx.Rows) ([]WebFinding, error) {
	var findings []WebFinding
	for rows.Next() {
		var f WebFinding
		var detailsBytes []byte
		if err := rows.Scan(
			&f.ID, &f.JobID, &f.Tool, &f.Severity, &f.Title, &f.URL,
			&f.Description, &f.Evidence, &f.CWE, &f.TemplateID, &f.CreatedAt,
			&f.TriageStatus, &detailsBytes, &f.Fingerprint, &f.FirstSeenAt, &f.IsNew,
		); err != nil {
			return nil, fmt.Errorf("scan finding: %w", err)
		}
		if detailsBytes != nil {
			f.Details = json.RawMessage(detailsBytes)
		}
		findings = append(findings, f)
	}
	return findings, rows.Err()
}

func fingerprintOf(f WebFinding) string {
	in := findingid.Input{Tool: f.Tool, Title: f.Title, URL: f.URL, Details: f.Details}
	if f.TemplateID != nil {
		in.TemplateID = *f.TemplateID
	}
	return findingid.Compute(in)
}

// AnnotateJobFindings compares a job's findings with earlier scans of the
// same target and sets, for each:
//
//   - is_new: no earlier scan had the fingerprint
//   - first_seen_at: earliest earlier sighting (or its own created_at)
//   - triage_status: if still 'new' (untriaged), the most recent triage
//     decision made on the same issue in an earlier scan, so a false
//     positive stays dismissed and a confirmed issue stays confirmed
//
// Idempotent; safe to call after each scanner's results land. Manual jobs are
// not part of any series and are left alone.
func (s *Store) AnnotateJobFindings(ctx context.Context, jobID uuid.UUID) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
		WITH cur AS (
			SELECT id, COALESCE(target_id::text, target_url) AS series, submitted_at
			FROM web_jobs WHERE id = $1 AND scan_profile <> 'manual'
		),
		prior AS (
			SELECT f.fingerprint,
			       MIN(COALESCE(f.first_seen_at, f.created_at)) AS first_seen,
			       (ARRAY_AGG(f.triage_status ORDER BY pj.submitted_at DESC, f.created_at DESC)
			            FILTER (WHERE f.triage_status <> 'new'))[1] AS last_triage
			FROM cur
			JOIN web_jobs pj
			  ON COALESCE(pj.target_id::text, pj.target_url) = cur.series
			 AND pj.submitted_at < cur.submitted_at
			 AND pj.id <> cur.id
			 AND pj.scan_profile <> 'manual'
			JOIN web_findings f ON f.job_id = pj.id AND f.fingerprint IS NOT NULL
			GROUP BY f.fingerprint
		)
		UPDATE web_findings f SET
			is_new        = (x.prior_fp IS NULL),
			first_seen_at = COALESCE(x.first_seen, f.created_at),
			triage_status = CASE
				WHEN f.triage_status = 'new' AND x.last_triage IS NOT NULL THEN x.last_triage
				ELSE f.triage_status END
		FROM (
			SELECT cf.id, p.fingerprint AS prior_fp, p.first_seen, p.last_triage
			FROM web_findings cf
			JOIN cur ON cf.job_id = cur.id
			LEFT JOIN prior p ON p.fingerprint = cf.fingerprint
		) x
		WHERE f.id = x.id`, jobID)
	if err != nil {
		return 0, fmt.Errorf("annotate findings: %w", err)
	}
	return tag.RowsAffected(), nil
}

// ListNewFindings returns the job's first-seen findings that are not
// (carried-over) false positives, most severe first.
func (s *Store) ListNewFindings(ctx context.Context, jobID uuid.UUID) ([]WebFinding, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+findingColumns+` FROM web_findings
		WHERE job_id = $1 AND is_new AND triage_status <> 'false_positive'
		ORDER BY `+severityOrder("")+`, title`, jobID)
	if err != nil {
		return nil, fmt.Errorf("list new findings: %w", err)
	}
	defer rows.Close()
	return scanFindings(rows)
}

// ListResolvedFindings returns findings from the previous completed scan of
// the same target whose fingerprint is absent from this job: issues that
// appear to have been fixed. A tool only counts if it completed in both jobs,
// otherwise a scanner that failed this time would make everything it found
// last time look "resolved". Returns the previous job's ID (nil if there is
// none) and the findings.
func (s *Store) ListResolvedFindings(ctx context.Context, jobID uuid.UUID) (*uuid.UUID, []WebFinding, error) {
	var prevID uuid.UUID
	err := s.pool.QueryRow(ctx, `
		SELECT pj.id
		FROM web_jobs cur
		JOIN web_jobs pj
		  ON COALESCE(pj.target_id::text, pj.target_url) = COALESCE(cur.target_id::text, cur.target_url)
		 AND pj.submitted_at < cur.submitted_at
		 AND pj.id <> cur.id
		WHERE cur.id = $1 AND cur.scan_profile <> 'manual'
		  AND pj.scan_profile <> 'manual' AND pj.status = 'complete'
		ORDER BY pj.submitted_at DESC
		LIMIT 1`, jobID).Scan(&prevID)
	if err == pgx.ErrNoRows {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("find previous job: %w", err)
	}

	rows, err := s.pool.Query(ctx, `
		WITH both_done AS (
			SELECT t.tool FROM web_jobs c, web_jobs p,
			LATERAL (VALUES
				('zap',    c.zap_status = 'complete'    AND p.zap_status = 'complete'),
				('nuclei', c.nuclei_status = 'complete' AND p.nuclei_status = 'complete')
			) AS t(tool, ok)
			WHERE c.id = $1 AND p.id = $2 AND t.ok
		)
		SELECT `+selectFindings("pf")+`
		FROM web_findings pf
		WHERE pf.job_id = $2
		  AND pf.triage_status <> 'false_positive'
		  AND pf.tool IN (SELECT tool FROM both_done)
		  AND pf.fingerprint IS NOT NULL
		  AND NOT EXISTS (
			SELECT 1 FROM web_findings cf
			WHERE cf.job_id = $1 AND cf.fingerprint = pf.fingerprint)
		ORDER BY `+severityOrder("pf")+`, pf.title`,
		jobID, prevID)
	if err != nil {
		return nil, nil, fmt.Errorf("list resolved findings: %w", err)
	}
	defer rows.Close()
	found, err := scanFindings(rows)
	return &prevID, found, err
}

// BackfillFingerprints computes fingerprints for rows that have none or an
// outdated version, then sets is_new / first_seen_at for rows that were never
// annotated (findings stored before migration 006). Triage is not touched.
// Returns the number of fingerprints written.
func (s *Store) BackfillFingerprints(ctx context.Context) (int, error) {
	prefix := findingid.Version + ":%"
	total := 0
	for {
		rows, err := s.pool.Query(ctx, `
			SELECT id, tool, title, url, template_id, details FROM web_findings
			WHERE fingerprint IS NULL OR fingerprint NOT LIKE $1
			LIMIT 500`, prefix)
		if err != nil {
			return total, fmt.Errorf("select findings to backfill: %w", err)
		}
		batch := &pgx.Batch{}
		n := 0
		for rows.Next() {
			var f WebFinding
			var details []byte
			if err := rows.Scan(&f.ID, &f.Tool, &f.Title, &f.URL, &f.TemplateID, &details); err != nil {
				rows.Close()
				return total, fmt.Errorf("scan finding to backfill: %w", err)
			}
			f.Details = details
			batch.Queue(`UPDATE web_findings SET fingerprint = $2 WHERE id = $1`, f.ID, fingerprintOf(f))
			n++
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return total, err
		}
		if n == 0 {
			break
		}
		if err := s.pool.SendBatch(ctx, batch).Close(); err != nil {
			return total, fmt.Errorf("write fingerprints: %w", err)
		}
		total += n
	}

	_, err := s.pool.Exec(ctx, `
		WITH s AS (
			SELECT f.id, f.created_at, j.submitted_at,
			       MIN(f.created_at)   OVER w AS first_seen,
			       MIN(j.submitted_at) OVER w AS first_job_at
			FROM web_findings f JOIN web_jobs j ON j.id = f.job_id
			WHERE j.scan_profile <> 'manual' AND f.fingerprint IS NOT NULL
			WINDOW w AS (PARTITION BY COALESCE(j.target_id::text, j.target_url), f.fingerprint)
		)
		UPDATE web_findings f
		SET first_seen_at = s.first_seen, is_new = (s.submitted_at = s.first_job_at)
		FROM s WHERE f.id = s.id AND f.first_seen_at IS NULL`)
	if err != nil {
		return total, fmt.Errorf("backfill first_seen/is_new: %w", err)
	}
	return total, nil
}

// ClaimNotification marks the job notified and reports whether this caller
// won the claim. At most one notification per job, across restarts and
// duplicate completion events.
func (s *Store) ClaimNotification(ctx context.Context, jobID uuid.UUID) (bool, error) {
	tag, err := s.pool.Exec(ctx,
		`UPDATE web_jobs SET notified_at = NOW() WHERE id = $1 AND notified_at IS NULL`, jobID)
	if err != nil {
		return false, fmt.Errorf("claim notification: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}
