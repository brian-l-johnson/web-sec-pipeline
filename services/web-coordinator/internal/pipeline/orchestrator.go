package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	cronlib "github.com/robfig/cron/v3"

	"github.com/google/uuid"

	"github.com/brian-l-johnson/web-sec-pipeline/services/web-coordinator/internal/allowlist"
	"github.com/brian-l-johnson/web-sec-pipeline/services/web-coordinator/internal/jobs"
	"github.com/brian-l-johnson/web-sec-pipeline/services/web-coordinator/internal/notify"
	"github.com/brian-l-johnson/web-sec-pipeline/services/web-coordinator/internal/queue"
	"github.com/brian-l-johnson/web-sec-pipeline/services/web-coordinator/internal/store"
)

// EventPublisher publishes pipeline-stage events to NATS. Nil-safe — if nil,
// publish calls are silently skipped.
type EventPublisher interface {
	PublishJobStarted(ctx context.Context, msg *queue.JobStartedMessage) error
	PublishJobCompleted(ctx context.Context, msg *queue.JobCompletedMessage) error
	PublishJobFailed(ctx context.Context, msg *queue.JobFailedMessage) error
}

// Orchestrator implements queue.MessageHandler and jobs.JobEventHandler.
// It ties together the NATS consumer, k8s job manager, and store into the
// full web scan pipeline.
type Orchestrator struct {
	store     *store.Store
	manager   *jobs.Manager
	dataDir   string
	publisher EventPublisher
	allowed   *allowlist.List // nil or empty refuses every scan
	notifier  *notify.Notifier
}

// WithNotifier enables notifications for new findings and failed scans.
func (o *Orchestrator) WithNotifier(n *notify.Notifier) *Orchestrator {
	o.notifier = n
	return o
}

// NewOrchestrator creates an Orchestrator with all its dependencies.
func NewOrchestrator(s *store.Store, m *jobs.Manager, dataDir string) *Orchestrator {
	return &Orchestrator{store: s, manager: m, dataDir: dataDir}
}

// WithAllowlist sets the hosts scans may target. Without it every scan is refused.
func (o *Orchestrator) WithAllowlist(l *allowlist.List) *Orchestrator {
	o.allowed = l
	return o
}

// checkAllowed is the single enforcement point: every path that launches a
// crawl (NATS, API submit, target scan, schedules, retrigger) goes through it.
func (o *Orchestrator) checkAllowed(targetURL string, scope []string) error {
	return o.allowed.CheckScan(targetURL, scope)
}

// WithPublisher attaches an event publisher and returns the orchestrator for chaining.
func (o *Orchestrator) WithPublisher(p EventPublisher) *Orchestrator {
	o.publisher = p
	return o
}

// publishEvent calls fn and logs any error without failing the caller.
func (o *Orchestrator) publishEvent(fn func() error) {
	if o.publisher == nil {
		return
	}
	if err := fn(); err != nil {
		log.Printf("orchestrator: publish event error: %v", err)
	}
}

// Compile-time interface assertions.
var _ queue.MessageHandler = (*Orchestrator)(nil)
var _ jobs.JobEventHandler = (*Orchestrator)(nil)

// ---------------------------------------------------------------------------
// queue.MessageHandler implementation
// ---------------------------------------------------------------------------

// HandleSubmitted processes a webapp.submitted NATS message.
func (o *Orchestrator) HandleSubmitted(ctx context.Context, msg *queue.SubmittedMessage) error {
	jobID, err := uuid.Parse(msg.JobID)
	if err != nil {
		return fmt.Errorf("invalid job_id %q: %w", msg.JobID, err)
	}

	// Idempotency: if the job already exists (NATS redelivery after a crash
	// before ack), treat as success so the message is acked and not retried.
	if _, err := o.store.GetJob(ctx, jobID); err == nil {
		log.Printf("orchestrator: job %s already exists — skipping duplicate submission", jobID)
		return nil
	}

	submittedAt, err := time.Parse(time.RFC3339, msg.SubmittedAt)
	if err != nil {
		submittedAt = time.Now()
	}

	job := store.WebJob{
		ID:           jobID,
		Status:       "running",
		TargetURL:    msg.TargetURL,
		Scope:        msg.Scope,
		AuthConfig:   msg.AuthConfig,
		ScanProfile:  msg.ScanProfile,
		SubmittedAt:  submittedAt,
		CrawlStatus:  "running",
		ZAPStatus:    "pending",
		NucleiStatus: "pending",
	}
	if job.Scope == nil {
		job.Scope = []string{}
	}

	if err := o.store.CreateJob(ctx, job); err != nil {
		return fmt.Errorf("create job in db: %w", err)
	}

	now := time.Now()
	if err := o.store.SetJobStarted(ctx, jobID); err != nil {
		log.Printf("orchestrator: set job started failed (job=%s): %v", jobID, err)
	}
	o.publishEvent(func() error {
		return o.publisher.PublishJobStarted(ctx, &queue.JobStartedMessage{
			JobID:     jobID.String(),
			TargetURL: msg.TargetURL,
			Profile:   msg.ScanProfile,
			StartedAt: now.UTC().Format(time.RFC3339),
		})
	})

	// Manual engagements are created by the skill — no k8s jobs are launched.
	// All tool statuses are set to complete immediately so the job is not swept
	// as stale and findings can be attached directly via the API.
	if msg.ScanProfile == "manual" {
		for _, tool := range []string{"crawl", "zap", "nuclei"} {
			if err := o.store.UpdateJobToolStatus(ctx, jobID, tool, "complete"); err != nil {
				log.Printf("orchestrator: set %s complete (manual job=%s): %v", tool, jobID, err)
			}
		}
		log.Printf("orchestrator: manual engagement %s registered (target=%s)", jobID, msg.TargetURL)
		return nil
	}

	if err := o.checkAllowed(msg.TargetURL, msg.Scope); err != nil {
		// Recorded as a failed job (and acked) rather than returned: a NATS
		// redelivery would be refused the same way every time.
		log.Printf("orchestrator: refusing job %s: %v", jobID, err)
		o.failRefused(ctx, jobID, msg.TargetURL, err)
		return nil
	}

	if err := o.manager.CreateCrawlJob(ctx, jobID, msg.TargetURL, msg.Scope, msg.AuthConfig); err != nil {
		_ = o.store.SetJobError(ctx, jobID, fmt.Sprintf("create crawl job: %v", err))
		return fmt.Errorf("create crawl job: %w", err)
	}

	log.Printf("orchestrator: job %s started (target=%s profile=%s)", jobID, msg.TargetURL, msg.ScanProfile)
	return nil
}

// ---------------------------------------------------------------------------
// jobs.JobEventHandler implementation
// ---------------------------------------------------------------------------

// OnJobComplete is called when a crawler, ZAP, or Nuclei k8s Job completes.
func (o *Orchestrator) OnJobComplete(jobID uuid.UUID, tool string) {
	ctx := context.Background()

	// Guard against informer re-fires after coordinator restarts. The in-memory
	// handled map is empty on restart, so UpdateFunc fires again for any k8s Job
	// still within its TTL. Check DB state and skip if already processed.
	if existing, err := o.store.GetJob(ctx, jobID); err == nil {
		if s := jobToolStatus(existing, tool); s != "running" && s != "pending" {
			log.Printf("orchestrator: ignoring duplicate OnJobComplete (job=%s tool=%s db_status=%s)", jobID, tool, s)
			return
		}
	}

	if err := o.store.UpdateJobToolStatus(ctx, jobID, tool, "complete"); err != nil {
		log.Printf("orchestrator: update tool status failed (job=%s tool=%s): %v", jobID, tool, err)
		return
	}
	log.Printf("orchestrator: tool %s complete for job %s", tool, jobID)

	switch tool {
	case "crawl":
		harPath := fmt.Sprintf("%s/output/%s/crawl/capture.har", o.dataDir, jobID)
		if err := o.store.SetHARPath(ctx, jobID, harPath); err != nil {
			log.Printf("orchestrator: set har path failed (job=%s): %v", jobID, err)
		}
		o.launchScanners(ctx, jobID)

	case "zap":
		reportPath := fmt.Sprintf("%s/output/%s/zap/report.json", o.dataDir, jobID)
		if _, err := o.parseAndStoreZAPFindings(ctx, jobID, reportPath); err != nil {
			log.Printf("orchestrator: zap findings parse error (job=%s): %v", jobID, err)
		}
		o.annotateFindings(ctx, jobID)
		o.checkAndCompleteJob(ctx, jobID)

	case "nuclei":
		reportPath := fmt.Sprintf("%s/output/%s/nuclei/nuclei.jsonl", o.dataDir, jobID)
		if _, err := o.parseAndStoreNucleiFindings(ctx, jobID, reportPath); err != nil {
			log.Printf("orchestrator: nuclei findings parse error (job=%s): %v", jobID, err)
		}
		o.annotateFindings(ctx, jobID)
		o.checkAndCompleteJob(ctx, jobID)
	}
}

// OnJobFailed is called when a k8s Job fails.
func (o *Orchestrator) OnJobFailed(jobID uuid.UUID, tool string, logs string) {
	ctx := context.Background()

	// Same restart-dedup guard as OnJobComplete.
	if existing, err := o.store.GetJob(ctx, jobID); err == nil {
		if s := jobToolStatus(existing, tool); s != "running" && s != "pending" {
			log.Printf("orchestrator: ignoring duplicate OnJobFailed (job=%s tool=%s db_status=%s)", jobID, tool, s)
			return
		}
	}

	if err := o.store.UpdateJobToolStatus(ctx, jobID, tool, "failed"); err != nil {
		log.Printf("orchestrator: update tool status failed (job=%s tool=%s): %v", jobID, tool, err)
	}

	if tool == "crawl" {
		// Crawl failure is terminal — no point running ZAP/Nuclei.
		errMsg := fmt.Sprintf("crawl: %s", logs)
		if err := o.store.SetJobError(ctx, jobID, errMsg); err != nil {
			log.Printf("orchestrator: set job error failed (job=%s): %v", jobID, err)
		}
		log.Printf("orchestrator: crawl failed for job %s: %s", jobID, logs)
		o.removeScanInputs(jobID)
		o.notifyFailed(jobID, errMsg)
		if job, err := o.store.GetJob(ctx, jobID); err == nil {
			o.publishEvent(func() error {
				return o.publisher.PublishJobFailed(ctx, &queue.JobFailedMessage{
					JobID:     jobID.String(),
					TargetURL: job.TargetURL,
					FailedAt:  time.Now().UTC().Format(time.RFC3339),
					Reason:    errMsg,
				})
			})
		}
		return
	}

	// ZAP or Nuclei failure — log it but don't fail the whole job;
	// checkAndCompleteJob will mark the job complete once both are settled.
	log.Printf("orchestrator: tool %s failed for job %s: %s", tool, jobID, logs)
	o.checkAndCompleteJob(ctx, jobID)
}

// SubmitJob creates and immediately starts a new scan job.
// Called directly by the web UI API endpoint (bypasses NATS).
func (o *Orchestrator) SubmitJob(ctx context.Context, targetURL string, scope []string, authConfig json.RawMessage, scanProfile string) (uuid.UUID, error) {
	// API callers get the refusal directly (403) instead of a failed job row.
	if scanProfile != "manual" {
		if err := o.checkAllowed(targetURL, scope); err != nil {
			return uuid.Nil, err
		}
	}
	jobID := uuid.New()
	msg := &queue.SubmittedMessage{
		JobID:       jobID.String(),
		TargetURL:   targetURL,
		Scope:       scope,
		AuthConfig:  authConfig,
		ScanProfile: scanProfile,
		SubmittedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if err := o.HandleSubmitted(ctx, msg); err != nil {
		return uuid.Nil, err
	}
	return jobID, nil
}

// DeleteJob removes a scan and everything it produced: its Kubernetes Jobs
// (stopping any that are still running; their auth Secrets are owned by the
// crawl Job and go with it), the job row and its findings, and its output
// directory on the shared volume. Whether a running scan may be deleted is
// the caller's decision.
//
// Deleting a job from a target's series changes what later comparisons see:
// a finding first seen in the deleted scan will look new in the next one.
// Triage already carried onto later scans is kept.
func (o *Orchestrator) DeleteJob(ctx context.Context, job *store.WebJob) error {
	if job.ScanProfile != "manual" && o.manager != nil {
		o.manager.CancelJob(ctx, job.ID) // NotFound is ignored, so this is safe for finished jobs too
	}
	if err := o.store.DeleteJob(ctx, job.ID); err != nil {
		return err
	}
	dir := filepath.Join(o.dataDir, "output", job.ID.String())
	if err := os.RemoveAll(dir); err != nil {
		log.Printf("orchestrator: remove output for deleted job %s: %v", job.ID, err)
	}
	log.Printf("orchestrator: job %s deleted (target=%s, status=%s)", job.ID, job.TargetURL, job.Status)
	return nil
}

// RetriggerJob resets a job and re-launches the crawl.
func (o *Orchestrator) RetriggerJob(ctx context.Context, job *store.WebJob) error {
	if job.Status == "running" {
		return fmt.Errorf("job is already running")
	}
	if err := o.checkAllowed(job.TargetURL, job.Scope); err != nil {
		return err
	}
	if err := o.store.ResetJobForRetrigger(ctx, job.ID); err != nil {
		return fmt.Errorf("reset job: %w", err)
	}
	if err := o.manager.CreateCrawlJob(ctx, job.ID, job.TargetURL, job.Scope, job.AuthConfig); err != nil {
		_ = o.store.SetJobError(ctx, job.ID, fmt.Sprintf("retrigger: create crawl job: %v", err))
		return fmt.Errorf("create crawl job: %w", err)
	}
	log.Printf("orchestrator: job %s retriggered", job.ID)
	return nil
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

// launchScanners starts ZAP and Nuclei Jobs in parallel after a successful crawl.
// Failures are logged but do not abort the other scanner.
func (o *Orchestrator) launchScanners(ctx context.Context, jobID uuid.UUID) {
	job, err := o.store.GetJob(ctx, jobID)
	if err != nil {
		log.Printf("orchestrator: get job failed before launching scanners (job=%s): %v", jobID, err)
		return
	}

	if job.ZAPStatus == "pending" {
		go func() {
			if err := o.store.UpdateJobToolStatus(ctx, jobID, "zap", "running"); err != nil {
				log.Printf("orchestrator: set zap running (job=%s): %v", jobID, err)
			}
			if err := o.manager.CreateZAPJob(ctx, jobID, job.TargetURL, job.ScanProfile, job.Scope); err != nil {
				log.Printf("orchestrator: create zap job failed (job=%s): %v", jobID, err)
				_ = o.store.UpdateJobToolStatus(ctx, jobID, "zap", "failed")
				o.checkAndCompleteJob(ctx, jobID)
			}
		}()
	}

	if job.NucleiStatus == "pending" {
		go func() {
			if err := o.store.UpdateJobToolStatus(ctx, jobID, "nuclei", "running"); err != nil {
				log.Printf("orchestrator: set nuclei running (job=%s): %v", jobID, err)
			}
			if err := o.manager.CreateNucleiJob(ctx, jobID, job.TargetURL, job.ScanProfile); err != nil {
				log.Printf("orchestrator: create nuclei job failed (job=%s): %v", jobID, err)
				_ = o.store.UpdateJobToolStatus(ctx, jobID, "nuclei", "failed")
				o.checkAndCompleteJob(ctx, jobID)
			}
		}()
	}
}

// ---------------------------------------------------------------------------
// Scheduler
// ---------------------------------------------------------------------------

// RunScheduler runs every minute: launches due schedules and enforces scan windows.
// Blocks until ctx is cancelled.
func (o *Orchestrator) RunScheduler(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	o.schedulerTick(ctx) // run once immediately at startup
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			o.schedulerTick(ctx)
		}
	}
}

func (o *Orchestrator) schedulerTick(ctx context.Context) {
	o.launchDueSchedules(ctx)
	o.enforceWindows(ctx)
}

func (o *Orchestrator) launchDueSchedules(ctx context.Context) {
	schedules, err := o.store.ListDueSchedules(ctx)
	if err != nil {
		log.Printf("scheduler: list due schedules: %v", err)
		return
	}
	for _, sched := range schedules {
		target, err := o.store.GetTarget(ctx, sched.TargetID)
		if err != nil {
			log.Printf("scheduler: get target (schedule=%s): %v", sched.ID, err)
			continue
		}

		var windowExpiresAt *time.Time
		if sched.WindowEnd != nil {
			exp := windowTimeToday(*sched.WindowEnd)
			windowExpiresAt = &exp
		}

		jobID, err := o.submitScheduledJob(ctx, target, sched.ID, windowExpiresAt)
		if err != nil {
			log.Printf("scheduler: submit job (schedule=%s target=%s): %v", sched.ID, target.Name, err)
			continue
		}

		now := time.Now()
		nextRun, err := computeNextRun(sched.CronExpr, now)
		if err != nil {
			log.Printf("scheduler: compute next run (schedule=%s): %v", sched.ID, err)
			continue
		}
		if err := o.store.UpdateScheduleRunTimes(ctx, sched.ID, now, nextRun); err != nil {
			log.Printf("scheduler: update run times (schedule=%s): %v", sched.ID, err)
		}
		log.Printf("scheduler: launched job %s for '%s' (next=%s)", jobID, target.Name, nextRun.Format(time.RFC3339))
	}
}

func (o *Orchestrator) enforceWindows(ctx context.Context) {
	jobs, err := o.store.ListRunningJobsExceedingWindow(ctx)
	if err != nil {
		log.Printf("scheduler: enforce windows: %v", err)
		return
	}
	for _, job := range jobs {
		log.Printf("scheduler: scan window expired for job %s — cancelling", job.ID)
		o.manager.CancelJob(ctx, job.ID)
		o.removeScanInputs(job.ID)
		if err := o.store.SetJobError(ctx, job.ID, "scan window expired"); err != nil {
			log.Printf("scheduler: set error (job=%s): %v", job.ID, err)
		}
		o.notifyFailed(job.ID, "scan window expired before the scan finished")
	}
}

// submitScheduledJob creates a web_jobs row and launches the crawl k8s Job.
func (o *Orchestrator) submitScheduledJob(ctx context.Context, target *store.ScanTarget, scheduleID uuid.UUID, windowExpiresAt *time.Time) (uuid.UUID, error) {
	jobID := uuid.New()
	job := store.WebJob{
		ID:              jobID,
		Status:          "running",
		TargetURL:       target.TargetURL,
		Scope:           target.Scope,
		AuthConfig:      target.AuthConfig,
		ScanProfile:     target.ScanProfile,
		SubmittedAt:     time.Now(),
		CrawlStatus:     "running",
		ZAPStatus:       "pending",
		NucleiStatus:    "pending",
		TargetID:        &target.ID,
		ScheduleID:      &scheduleID,
		WindowExpiresAt: windowExpiresAt,
	}
	if job.Scope == nil {
		job.Scope = []string{}
	}
	if err := o.store.CreateJob(ctx, job); err != nil {
		return uuid.Nil, fmt.Errorf("create job: %w", err)
	}
	if err := o.store.SetJobStarted(ctx, jobID); err != nil {
		log.Printf("scheduler: set job started (job=%s): %v", jobID, err)
	}
	if err := o.checkAllowed(target.TargetURL, target.Scope); err != nil {
		// Keep the failed row so the refusal is visible in the UI; returning
		// the ID lets the scheduler advance to the next run instead of
		// retrying (and refusing) every minute.
		log.Printf("scheduler: refusing scheduled job %s for '%s': %v", jobID, target.Name, err)
		o.failRefused(ctx, jobID, target.TargetURL, err)
		return jobID, nil
	}
	if err := o.manager.CreateCrawlJob(ctx, jobID, target.TargetURL, target.Scope, target.AuthConfig); err != nil {
		_ = o.store.SetJobError(ctx, jobID, fmt.Sprintf("create crawl job: %v", err))
		return uuid.Nil, fmt.Errorf("create crawl job: %w", err)
	}
	return jobID, nil
}

// failRefused marks a just-created job as failed because its target is not
// allowed. Tool statuses are settled too so the stale-job sweep ignores it.
func (o *Orchestrator) failRefused(ctx context.Context, jobID uuid.UUID, targetURL string, reason error) {
	for _, tool := range []string{"crawl", "zap", "nuclei"} {
		_ = o.store.UpdateJobToolStatus(ctx, jobID, tool, "failed")
	}
	msg := "refused: " + reason.Error()
	if err := o.store.SetJobError(ctx, jobID, msg); err != nil {
		log.Printf("orchestrator: set refused error (job=%s): %v", jobID, err)
	}
	o.notifyFailed(jobID, msg)
	o.publishEvent(func() error {
		return o.publisher.PublishJobFailed(ctx, &queue.JobFailedMessage{
			JobID: jobID.String(), TargetURL: targetURL,
			FailedAt: time.Now().UTC().Format(time.RFC3339), Reason: msg,
		})
	})
}

// computeNextRun returns the next occurrence of cronExpr after t.
func computeNextRun(cronExpr string, after time.Time) (time.Time, error) {
	p := cronlib.NewParser(cronlib.Minute | cronlib.Hour | cronlib.Dom | cronlib.Month | cronlib.Dow)
	sched, err := p.Parse(cronExpr)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse cron %q: %w", cronExpr, err)
	}
	return sched.Next(after), nil
}

// windowTimeToday returns today's UTC date combined with the "HH:MM" time.
// If the resulting time is already in the past, it rolls to tomorrow.
func windowTimeToday(hhmm string) time.Time {
	parts := strings.SplitN(hhmm, ":", 2)
	hour, _ := strconv.Atoi(parts[0])
	min := 0
	if len(parts) == 2 {
		min, _ = strconv.Atoi(parts[1])
	}
	now := time.Now().UTC()
	t := time.Date(now.Year(), now.Month(), now.Day(), hour, min, 0, 0, time.UTC)
	if t.Before(now) {
		t = t.Add(24 * time.Hour)
	}
	return t
}

// SweepStaleJobs marks any job that has been stuck in 'running' longer than
// maxJobAge as failed. This handles the case where the coordinator was restarted
// after all k8s Jobs had already TTL-expired, leaving the DB row stranded.
func (o *Orchestrator) SweepStaleJobs(ctx context.Context) {
	const maxJobAge = 4 * time.Hour

	jobs, err := o.store.ListRunningJobs(ctx)
	if err != nil {
		log.Printf("orchestrator: sweep stale jobs: %v", err)
		return
	}
	now := time.Now()
	for _, job := range jobs {
		if job.StartedAt == nil {
			continue
		}
		if now.Sub(*job.StartedAt) > maxJobAge {
			msg := fmt.Sprintf("job timed out after %s with no completion recorded", now.Sub(*job.StartedAt).Round(time.Minute))
			if err := o.store.SetJobError(ctx, job.ID, msg); err != nil {
				log.Printf("orchestrator: sweep: set error (job=%s): %v", job.ID, err)
			} else {
				log.Printf("orchestrator: sweep: marked stale job %s as failed", job.ID)
			}
		}
	}
}

// ReparseFindings deletes existing findings for the job and re-reads the ZAP
// and Nuclei report files from disk. Missing files are skipped silently.
// Returns the counts of ZAP and Nuclei findings stored.
func (o *Orchestrator) ReparseFindings(ctx context.Context, jobID uuid.UUID) (int, int, error) {
	if err := o.store.DeleteFindingsForJob(ctx, jobID); err != nil {
		return 0, 0, fmt.Errorf("delete existing findings: %w", err)
	}

	zapPath := fmt.Sprintf("%s/output/%s/zap/report.json", o.dataDir, jobID)
	zapCount, err := o.parseAndStoreZAPFindings(ctx, jobID, zapPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("orchestrator: reparse zap findings failed (job=%s): %v", jobID, err)
	}

	nucleiPath := fmt.Sprintf("%s/output/%s/nuclei/nuclei.jsonl", o.dataDir, jobID)
	nucleiCount, err := o.parseAndStoreNucleiFindings(ctx, jobID, nucleiPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("orchestrator: reparse nuclei findings failed (job=%s): %v", jobID, err)
	}
	// Re-inserted rows lost their triage; carried-over decisions come back here.
	o.annotateFindings(ctx, jobID)

	log.Printf("orchestrator: reparsed findings for job %s (zap=%d nuclei=%d)", jobID, zapCount, nucleiCount)
	return zapCount, nucleiCount, nil
}

// jobToolStatus returns the DB status for a given tool on a job.
func jobToolStatus(job *store.WebJob, tool string) string {
	switch tool {
	case "crawl":
		return job.CrawlStatus
	case "zap":
		return job.ZAPStatus
	case "nuclei":
		return job.NucleiStatus
	default:
		return ""
	}
}

// removeScanInputs deletes the crawl's scan-inputs/ directory, which holds the
// live session cookies/headers handed to ZAP and Nuclei. Once no scanner will
// read it again there is no reason to keep credentials on the shared volume.
func (o *Orchestrator) removeScanInputs(jobID uuid.UUID) {
	dir := fmt.Sprintf("%s/output/%s/crawl/scan-inputs", o.dataDir, jobID)
	if err := os.RemoveAll(dir); err != nil {
		log.Printf("orchestrator: remove scan inputs (job=%s): %v", jobID, err)
	}
}

// checkAndCompleteJob marks the overall job complete when both ZAP and Nuclei
// have settled (complete or failed). One scanner failing does not block the other.
func (o *Orchestrator) checkAndCompleteJob(ctx context.Context, jobID uuid.UUID) {
	job, err := o.store.GetJob(ctx, jobID)
	if err != nil {
		log.Printf("orchestrator: get job failed in checkAndComplete (job=%s): %v", jobID, err)
		return
	}

	zapDone := job.ZAPStatus == "complete" || job.ZAPStatus == "failed"
	nucleiDone := job.NucleiStatus == "complete" || job.NucleiStatus == "failed"

	if zapDone && nucleiDone {
		o.removeScanInputs(jobID)
		now := time.Now().UTC().Format(time.RFC3339)
		if job.ZAPStatus == "failed" && job.NucleiStatus == "failed" {
			if err := o.store.SetJobError(ctx, jobID, "all scanners failed"); err != nil {
				log.Printf("orchestrator: set job error (all scanners failed) (job=%s): %v", jobID, err)
			} else {
				o.notifyFailed(jobID, "ZAP and Nuclei both failed")
				log.Printf("orchestrator: job %s failed — both ZAP and Nuclei errored", jobID)
				o.publishEvent(func() error {
					return o.publisher.PublishJobFailed(ctx, &queue.JobFailedMessage{
						JobID:     jobID.String(),
						TargetURL: job.TargetURL,
						FailedAt:  now,
						Reason:    "all scanners failed",
					})
				})
			}
		} else {
			if err := o.store.SetJobCompleted(ctx, jobID); err != nil {
				log.Printf("orchestrator: set job completed failed (job=%s): %v", jobID, err)
			} else {
				o.notifyNewFindings(jobID, job.TargetURL)
				log.Printf("orchestrator: job %s complete (zap=%s nuclei=%s)", jobID, job.ZAPStatus, job.NucleiStatus)
				o.publishEvent(func() error {
					return o.publisher.PublishJobCompleted(ctx, &queue.JobCompletedMessage{
						JobID:        jobID.String(),
						TargetURL:    job.TargetURL,
						CompletedAt:  now,
						ZAPStatus:    job.ZAPStatus,
						NucleiStatus: job.NucleiStatus,
					})
				})
			}
		}
	}
}
