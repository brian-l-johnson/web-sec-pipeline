package store

// Integration tests for cross-scan tracking. They need a throwaway Postgres:
//
//	TEST_DATABASE_URL=postgres://postgres:pw@localhost:55432/websec?sslmode=disable go test ./internal/store/
//
// Every table is dropped and the migrations re-applied, so never point this
// at a database you care about. Skipped when TEST_DATABASE_URL is unset.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`DROP SCHEMA public CASCADE; CREATE SCHEMA public;`); err != nil {
		t.Fatal(err)
	}
	_ = stdlib.GetDefaultDriver()
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	goose.SetLogger(goose.NopLogger())
	if err := goose.Up(db, "../../migrations"); err != nil {
		t.Fatal(err)
	}
	s, err := New(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

type scan struct {
	id  uuid.UUID
	ctx context.Context
	s   *Store
	t   *testing.T
}

// newScan creates a completed job for target (by target_id when tid != nil).
func newScan(t *testing.T, s *Store, url string, tid *uuid.UUID, at time.Time, zap, nuclei string) *scan {
	t.Helper()
	j := WebJob{ID: uuid.New(), Status: "complete", TargetURL: url, Scope: []string{}, ScanProfile: "active",
		SubmittedAt: at, CrawlStatus: "complete", ZAPStatus: zap, NucleiStatus: nuclei, TargetID: tid}
	if err := s.CreateJob(context.Background(), j); err != nil {
		t.Fatal(err)
	}
	return &scan{id: j.ID, ctx: context.Background(), s: s, t: t}
}

func (sc *scan) add(tool, sev, title, url, plugin string) uuid.UUID {
	sc.t.Helper()
	d, _ := json.Marshal(map[string]string{"plugin_id": plugin})
	f := WebFinding{ID: uuid.New(), JobID: sc.id, Tool: tool, Severity: sev, Title: title, URL: url, Details: d}
	if tool == "nuclei" {
		f.TemplateID = &plugin
		f.Details = nil
	}
	if err := sc.s.InsertFinding(sc.ctx, f); err != nil {
		sc.t.Fatal(err)
	}
	return f.ID
}

func (sc *scan) annotate() {
	sc.t.Helper()
	if _, err := sc.s.AnnotateJobFindings(sc.ctx, sc.id); err != nil {
		sc.t.Fatal(err)
	}
}

func (sc *scan) byTitle() map[string]WebFinding {
	sc.t.Helper()
	fs, err := sc.s.ListFindings(sc.ctx, sc.id)
	if err != nil {
		sc.t.Fatal(err)
	}
	out := map[string]WebFinding{}
	for _, f := range fs {
		out[f.Title] = f
	}
	return out
}

func TestTrackingAcrossScans(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	t0 := time.Now().Add(-72 * time.Hour)
	target := uuid.New()
	if err := s.CreateTarget(ctx, ScanTarget{ID: target, Name: "app", TargetURL: "https://app.example.com/", Scope: []string{}, ScanProfile: "active"}); err != nil {
		t.Fatal(err)
	}

	// Scan 1: three findings, all new.
	s1 := newScan(t, s, "https://app.example.com/", &target, t0, "complete", "complete")
	s1.add("zap", "high", "SQLi", "https://app.example.com/a?id=1", "40018")
	fpID := s1.add("zap", "medium", "Noise", "https://app.example.com/b", "10020")
	s1.add("nuclei", "high", "Git config", "https://app.example.com/.git/config", "git-config")
	s1.annotate()
	for title, f := range s1.byTitle() {
		if !f.IsNew || f.FirstSeenAt == nil || f.Fingerprint == "" {
			t.Errorf("scan1 %s: is_new=%v first_seen=%v fp=%q", title, f.IsNew, f.FirstSeenAt, f.Fingerprint)
		}
	}
	if err := s.TriageFinding(ctx, fpID, s1.id, "false_positive"); err != nil {
		t.Fatal(err)
	}

	// An ad-hoc scan of an unrelated target in between must not interfere.
	other := newScan(t, s, "https://other.example.com/", nil, t0.Add(time.Hour), "complete", "complete")
	other.add("zap", "high", "SQLi", "https://app.example.com/a?id=1", "40018")
	other.annotate()
	if !other.byTitle()["SQLi"].IsNew {
		t.Error("different series should not see scan1's fingerprints")
	}

	// Scan 2 (same target): SQLi recurs with a different payload value, Noise
	// recurs (FP carried), Git config is gone, XSS is new.
	s2 := newScan(t, s, "https://app.example.com/", &target, t0.Add(24*time.Hour), "complete", "complete")
	s2.add("zap", "high", "SQLi", "https://app.example.com/a?id=%27", "40018")
	s2.add("zap", "medium", "Noise", "https://app.example.com/b", "10020")
	s2.add("zap", "high", "XSS", "https://app.example.com/c?q=x", "40012")
	s2.add("nuclei", "medium", "Banner", "https://app.example.com/", "tech-banner")
	s2.annotate()
	s2.annotate() // idempotent
	got := s2.byTitle()
	if got["SQLi"].IsNew || got["Noise"].IsNew || !got["XSS"].IsNew {
		t.Errorf("is_new: sqli=%v noise=%v xss=%v", got["SQLi"].IsNew, got["Noise"].IsNew, got["XSS"].IsNew)
	}
	if got["Noise"].TriageStatus != "false_positive" {
		t.Errorf("FP not carried over: %q", got["Noise"].TriageStatus)
	}
	if got["SQLi"].FirstSeenAt == nil {
		t.Fatal("first_seen_at missing")
	}
	s1sqli := s1.byTitle()["SQLi"]
	if !got["SQLi"].FirstSeenAt.Equal(*s1sqli.FirstSeenAt) {
		t.Errorf("first_seen_at %v, want scan1's %v", got["SQLi"].FirstSeenAt, s1sqli.FirstSeenAt)
	}

	newOnes, err := s.ListNewFindings(ctx, s2.id)
	if err != nil || len(newOnes) != 2 || newOnes[0].Title != "XSS" || newOnes[1].Title != "Banner" {
		t.Fatalf("ListNewFindings: %v %+v", err, newOnes)
	}

	prev, resolved, err := s.ListResolvedFindings(ctx, s2.id)
	if err != nil || prev == nil || *prev != s1.id || len(resolved) != 1 || resolved[0].Title != "Git config" {
		t.Fatalf("resolved: prev=%v err=%v %+v", prev, err, resolved)
	}

	// A user decision made in scan2 wins over the one carried from scan1, and
	// an explicit decision in the current scan is never overwritten.
	if err := s.TriageFinding(ctx, got["SQLi"].ID, s2.id, "confirmed"); err != nil {
		t.Fatal(err)
	}

	// Scan 3: nuclei failed, so scan2's nuclei Banner must NOT count as
	// resolved; ZAP's XSS disappeared and does count.
	s3 := newScan(t, s, "https://app.example.com/", &target, t0.Add(48*time.Hour), "complete", "failed")
	s3.add("zap", "high", "SQLi", "https://app.example.com/a?id=2", "40018")
	s3.annotate()
	if ts := s3.byTitle()["SQLi"].TriageStatus; ts != "confirmed" {
		t.Errorf("latest decision not carried: %q", ts)
	}
	_, resolved, err = s.ListResolvedFindings(ctx, s3.id)
	if err != nil || len(resolved) != 1 || resolved[0].Title != "XSS" {
		t.Fatalf("resolved with failed nuclei: %v %+v", err, resolved)
	}

	// Summaries count new findings.
	sums, err := s.ListFindingsSummaries(ctx, []uuid.UUID{s1.id, s2.id, s3.id})
	if err != nil || sums[s1.id].New != 2 || sums[s2.id].New != 2 || sums[s3.id].New != 0 {
		// scan1: Noise is FP so excluded from the summary entirely.
		t.Fatalf("summaries: %v %+v", err, sums)
	}

	// No previous scan → nil.
	if prev, _, err := s.ListResolvedFindings(ctx, s1.id); err != nil || prev != nil {
		t.Fatalf("first scan resolved: %v %v", prev, err)
	}
}

func TestBackfillAndNotificationClaim(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	t0 := time.Now().Add(-48 * time.Hour)

	// Simulate rows written before migration 006: no fingerprint, never annotated.
	a := newScan(t, s, "https://legacy.example.com/", nil, t0, "complete", "complete")
	b := newScan(t, s, "https://legacy.example.com/", nil, t0.Add(time.Hour), "complete", "complete")
	a.add("zap", "high", "Old", "https://legacy.example.com/x", "1")
	b.add("zap", "high", "Old", "https://legacy.example.com/x", "1")
	b.add("zap", "low", "Newer", "https://legacy.example.com/y", "2")
	if _, err := s.pool.Exec(ctx, `UPDATE web_findings SET fingerprint = NULL, first_seen_at = NULL, is_new = false`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE web_findings SET fingerprint = 'v0:stale' WHERE title = 'Newer'`); err != nil {
		t.Fatal(err)
	}
	n, err := s.BackfillFingerprints(ctx)
	if err != nil || n != 3 {
		t.Fatalf("backfill: n=%d err=%v", n, err)
	}
	if n, _ := s.BackfillFingerprints(ctx); n != 0 {
		t.Fatalf("second backfill rewrote %d rows", n)
	}
	ga, gb := a.byTitle(), b.byTitle()
	if !ga["Old"].IsNew || gb["Old"].IsNew || !gb["Newer"].IsNew || ga["Old"].Fingerprint != gb["Old"].Fingerprint {
		t.Fatalf("backfill annotations: a.Old=%+v b.Old=%+v b.Newer=%+v", ga["Old"], gb["Old"], gb["Newer"])
	}

	// Migration 006 marks already-finished jobs notified; new ones claim once.
	ok1, err1 := s.ClaimNotification(ctx, a.id)
	if err1 != nil {
		t.Fatal(err1)
	}
	ok2, _ := s.ClaimNotification(ctx, a.id)
	if !ok1 || ok2 {
		t.Fatalf("claim: first=%v second=%v", ok1, ok2)
	}
	if err := s.ResetJobForRetrigger(ctx, a.id); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.ClaimNotification(ctx, a.id); !ok {
		t.Fatal("retrigger should allow a new notification")
	}
}

func TestMigrationMarksFinishedJobsNotified(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`DROP SCHEMA public CASCADE; CREATE SCHEMA public;`); err != nil {
		t.Fatal(err)
	}
	goose.SetLogger(goose.NopLogger())
	if err := goose.UpTo(db, "../../migrations", 5); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO web_jobs (target_url, status, completed_at) VALUES
		('https://a/', 'complete', NOW() - interval '1 day'), ('https://b/', 'running', NULL)`); err != nil {
		t.Fatal(err)
	}
	if err := goose.Up(db, "../../migrations"); err != nil {
		t.Fatal(err)
	}
	var done, running int
	_ = db.QueryRow(`SELECT COUNT(*) FILTER (WHERE status='complete' AND notified_at IS NOT NULL),
	                        COUNT(*) FILTER (WHERE status='running' AND notified_at IS NULL) FROM web_jobs`).Scan(&done, &running)
	if done != 1 || running != 1 {
		t.Fatalf("notified_at after migration: complete-notified=%d running-unnotified=%d", done, running)
	}
	if err := goose.Down(db, "../../migrations"); err != nil {
		t.Fatalf("down: %v", err)
	}
}

func TestDeleteJob(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	keep := newScan(t, s, "https://del.example.com/", nil, time.Now().Add(-time.Hour), "complete", "complete")
	gone := newScan(t, s, "https://del.example.com/", nil, time.Now(), "complete", "complete")
	keep.add("zap", "high", "Kept", "https://del.example.com/a", "1")
	gone.add("zap", "high", "Gone", "https://del.example.com/b", "2")

	if err := s.DeleteJob(ctx, gone.id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetJob(ctx, gone.id); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("job still there: %v", err)
	}
	var orphans int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM web_findings WHERE job_id = $1`, gone.id).Scan(&orphans); err != nil || orphans != 0 {
		t.Fatalf("findings not cascaded: %d %v", orphans, err)
	}
	if len(keep.byTitle()) != 1 {
		t.Fatal("other job's findings were touched")
	}
	if err := s.DeleteJob(ctx, gone.id); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("second delete: %v", err)
	}
}
