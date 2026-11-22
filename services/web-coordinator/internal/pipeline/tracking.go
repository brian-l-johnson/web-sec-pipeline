package pipeline

import (
	"context"
	"log"
	"time"

	"github.com/google/uuid"

	"github.com/brian-l-johnson/web-sec-pipeline/services/web-coordinator/internal/notify"
	"github.com/brian-l-johnson/web-sec-pipeline/services/web-coordinator/internal/store"
)

// annotateFindings marks the job's findings new/recurring against earlier
// scans of the same target and carries triage decisions forward.
func (o *Orchestrator) annotateFindings(ctx context.Context, jobID uuid.UUID) {
	n, err := o.store.AnnotateJobFindings(ctx, jobID)
	if err != nil {
		log.Printf("orchestrator: annotate findings (job=%s): %v", jobID, err)
		return
	}
	log.Printf("orchestrator: annotated %d finding(s) for job %s", n, jobID)
}

// maxTop is how many findings a notification lists.
const maxTop = 10

// newFindingsEvent builds the notification for a completed job, or nil when
// nothing at/above the threshold is new. Pure, for testing.
func newFindingsEvent(jobID uuid.UUID, targetURL string, fresh []store.WebFinding, resolved int, minSev string) *notify.Event {
	min := notify.Rank(minSev)
	ev := &notify.Event{
		Kind: "new_findings", JobID: jobID.String(), TargetURL: targetURL,
		NewCounts: map[string]int{}, NewTotal: len(fresh), Resolved: resolved, MinSev: minSev,
	}
	for _, f := range fresh { // already most-severe first
		if notify.Rank(f.Severity) < min {
			continue
		}
		ev.NewCounts[f.Severity]++
		if len(ev.Top) < maxTop {
			ev.Top = append(ev.Top, notify.Item{Severity: f.Severity, Title: f.Title, URL: f.URL, Tool: f.Tool})
		}
	}
	if len(ev.NewCounts) == 0 {
		return nil
	}
	return ev
}

// notifyNewFindings sends one message per completed job listing findings that
// are new for this target at/above NOTIFY_MIN_SEVERITY. Carried-over false
// positives never count. Runs in the background; at most once per job.
func (o *Orchestrator) notifyNewFindings(jobID uuid.UUID, targetURL string) {
	if o.notifier == nil || !o.notifier.Config().Enabled() {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if !o.claim(ctx, jobID) {
			return
		}
		fresh, err := o.store.ListNewFindings(ctx, jobID)
		if err != nil {
			log.Printf("notify: list new findings (job=%s): %v", jobID, err)
			return
		}
		resolved := 0
		if _, r, err := o.store.ListResolvedFindings(ctx, jobID); err == nil {
			resolved = len(r)
		}
		ev := newFindingsEvent(jobID, targetURL, fresh, resolved, o.notifier.Config().MinSeverity)
		if ev == nil {
			log.Printf("notify: job %s has no new findings >= %s", jobID, o.notifier.Config().MinSeverity)
			return
		}
		ev.Link = o.notifier.Link(jobID.String())
		o.send(ctx, *ev)
	}()
}

// notifyFailed reports a failed, refused or window-expired scan.
func (o *Orchestrator) notifyFailed(jobID uuid.UUID, reason string) {
	if o.notifier == nil || !o.notifier.Config().Enabled() || !o.notifier.Config().OnFailure {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if !o.claim(ctx, jobID) {
			return
		}
		target := ""
		if job, err := o.store.GetJob(ctx, jobID); err == nil {
			target = job.TargetURL
		}
		o.send(ctx, notify.Event{Kind: "scan_failed", JobID: jobID.String(), TargetURL: target,
			Reason: reason, Link: o.notifier.Link(jobID.String())})
	}()
}

func (o *Orchestrator) claim(ctx context.Context, jobID uuid.UUID) bool {
	ok, err := o.store.ClaimNotification(ctx, jobID)
	if err != nil {
		log.Printf("notify: claim (job=%s): %v", jobID, err)
	}
	return ok
}

func (o *Orchestrator) send(ctx context.Context, ev notify.Event) {
	if err := o.notifier.Send(ctx, ev); err != nil {
		log.Printf("notify: %s for job %s failed: %v", ev.Kind, ev.JobID, err)
		return
	}
	log.Printf("notify: sent %s for job %s", ev.Kind, ev.JobID)
}
