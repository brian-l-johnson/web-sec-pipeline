package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/brian-l-johnson/web-sec-pipeline/services/web-coordinator/internal/allowlist"
	"github.com/brian-l-johnson/web-sec-pipeline/services/web-coordinator/internal/jobs"
	"github.com/brian-l-johnson/web-sec-pipeline/services/web-coordinator/internal/store"
)

// ---------------------------------------------------------------------------
// Mock implementations
// ---------------------------------------------------------------------------

type mockStore struct {
	jobs         map[uuid.UUID]*store.WebJob
	findings     map[uuid.UUID][]store.WebFinding
	resolvedPrev *uuid.UUID
	resolved     []store.WebFinding
	err          error
}

func newMockStore() *mockStore {
	return &mockStore{
		jobs:     make(map[uuid.UUID]*store.WebJob),
		findings: make(map[uuid.UUID][]store.WebFinding),
	}
}

func (m *mockStore) GetJob(_ context.Context, id uuid.UUID) (*store.WebJob, error) {
	if m.err != nil {
		return nil, m.err
	}
	job, ok := m.jobs[id]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	return job, nil
}

func (m *mockStore) ListJobs(_ context.Context, limit, offset int) ([]store.WebJob, error) {
	if m.err != nil {
		return nil, m.err
	}
	all := make([]store.WebJob, 0, len(m.jobs))
	for _, j := range m.jobs {
		all = append(all, *j)
	}
	if offset >= len(all) {
		return nil, nil
	}
	end := offset + limit
	if end > len(all) {
		end = len(all)
	}
	return all[offset:end], nil
}

func (m *mockStore) CountJobs(_ context.Context) (int, error) {
	if m.err != nil {
		return 0, m.err
	}
	return len(m.jobs), nil
}

func (m *mockStore) ListFindings(_ context.Context, jobID uuid.UUID) ([]store.WebFinding, error) {
	if m.err != nil {
		return nil, m.err
	}
	return m.findings[jobID], nil
}

func (m *mockStore) InsertFinding(_ context.Context, f store.WebFinding) error {
	if m.err != nil {
		return m.err
	}
	m.findings[f.JobID] = append(m.findings[f.JobID], f)
	return nil
}

func (m *mockStore) ListResolvedFindings(_ context.Context, jobID uuid.UUID) (*uuid.UUID, []store.WebFinding, error) {
	if m.err != nil {
		return nil, nil, m.err
	}
	if m.resolvedPrev == nil {
		return nil, nil, nil
	}
	return m.resolvedPrev, m.resolved, nil
}

func (m *mockStore) TriageFinding(_ context.Context, _, _ uuid.UUID, _ string) error {
	return m.err
}

func (m *mockStore) ListFindingsSummaries(_ context.Context, _ []uuid.UUID) (map[uuid.UUID]store.FindingsSummary, error) {
	return map[uuid.UUID]store.FindingsSummary{}, m.err
}

func (m *mockStore) Ping(_ context.Context) error {
	return m.err
}

type mockRetriggerer struct {
	called bool
	err    error
}

func (m *mockRetriggerer) RetriggerJob(_ context.Context, _ *store.WebJob) error {
	m.called = true
	return m.err
}

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

func makeJob(status string) *store.WebJob {
	now := time.Now()
	return &store.WebJob{
		ID:           uuid.New(),
		Status:       status,
		TargetURL:    "https://example.com",
		Scope:        []string{},
		ScanProfile:  "passive",
		SubmittedAt:  now,
		CrawlStatus:  "pending",
		ZAPStatus:    "pending",
		NucleiStatus: "pending",
	}
}

type mockDeleter struct {
	deleted []uuid.UUID
	err     error
}

func (m *mockDeleter) DeleteJob(_ context.Context, job *store.WebJob) error {
	if m.err != nil {
		return m.err
	}
	m.deleted = append(m.deleted, job.ID)
	return nil
}

type mockSubmitter struct{ err error }

func (m *mockSubmitter) SubmitJob(_ context.Context, _ string, _ []string, _ json.RawMessage, _ string) (uuid.UUID, error) {
	if m.err != nil {
		return uuid.Nil, m.err
	}
	return uuid.New(), nil
}

type mockReparserer struct {
	zapFindings    int
	nucleiFindings int
	err            error
}

func (m *mockReparserer) ReparseFindings(_ context.Context, _ uuid.UUID) (int, int, error) {
	return m.zapFindings, m.nucleiFindings, m.err
}

type mockLogStreamer struct{}

func (m *mockLogStreamer) StreamJobLogs(_ context.Context, _ uuid.UUID, out chan<- jobs.LogLine) {
	close(out)
}

type mockTargetStorer struct{}

func (m *mockTargetStorer) CreateTarget(_ context.Context, _ store.ScanTarget) error  { return nil }
func (m *mockTargetStorer) GetTarget(_ context.Context, _ uuid.UUID) (*store.ScanTarget, error) {
	return nil, pgx.ErrNoRows
}
func (m *mockTargetStorer) ListTargets(_ context.Context) ([]store.ScanTarget, error) { return nil, nil }
func (m *mockTargetStorer) UpdateTarget(_ context.Context, _ store.ScanTarget) error  { return nil }
func (m *mockTargetStorer) DeleteTarget(_ context.Context, _ uuid.UUID) error          { return nil }
func (m *mockTargetStorer) CreateSchedule(_ context.Context, _ store.ScanSchedule) error { return nil }
func (m *mockTargetStorer) GetSchedule(_ context.Context, _ uuid.UUID) (*store.ScanSchedule, error) {
	return nil, pgx.ErrNoRows
}
func (m *mockTargetStorer) ListSchedules(_ context.Context, _ uuid.UUID) ([]store.ScanSchedule, error) {
	return nil, nil
}
func (m *mockTargetStorer) UpdateSchedule(_ context.Context, _ store.ScanSchedule) error { return nil }
func (m *mockTargetStorer) DeleteSchedule(_ context.Context, _ uuid.UUID) error           { return nil }
func (m *mockTargetStorer) SetScheduleEnabled(_ context.Context, _ uuid.UUID, _ bool, _ *time.Time) error {
	return nil
}

func newTestHandler(s Storer, r JobRetriggerer) *Handler {
	return NewHandler(s, &mockTargetStorer{}, r, &mockSubmitter{}, &mockReparserer{}, &mockLogStreamer{}, "")
}

func doRequest(t *testing.T, h *Handler, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	rec := httptest.NewRecorder()
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	mux.ServeHTTP(rec, req)
	return rec
}

func doRequestWithBody(t *testing.T, h *Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	mux.ServeHTTP(rec, req)
	return rec
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

func TestHealthHandler(t *testing.T) {
	h := newTestHandler(newMockStore(), &mockRetriggerer{})
	rec := doRequest(t, h, http.MethodGet, "/health")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var resp map[string]string
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp["status"] != "ok" {
		t.Errorf("status = %q, want %q", resp["status"], "ok")
	}
}

func TestListJobsHandler_Empty(t *testing.T) {
	h := newTestHandler(newMockStore(), &mockRetriggerer{})
	rec := doRequest(t, h, http.MethodGet, "/jobs")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var resp JobListResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp.Total != 0 {
		t.Errorf("total = %d, want 0", resp.Total)
	}
	if resp.Jobs == nil {
		resp.Jobs = []JobResponse{}
	}
	if len(resp.Jobs) != 0 {
		t.Errorf("jobs len = %d, want 0", len(resp.Jobs))
	}
}

func TestListJobsHandler_WithJobs(t *testing.T) {
	s := newMockStore()
	job := makeJob("complete")
	s.jobs[job.ID] = job

	h := newTestHandler(s, &mockRetriggerer{})
	rec := doRequest(t, h, http.MethodGet, "/jobs")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var resp JobListResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp.Total != 1 {
		t.Errorf("total = %d, want 1", resp.Total)
	}
	if len(resp.Jobs) != 1 {
		t.Errorf("jobs len = %d, want 1", len(resp.Jobs))
	}
}

func TestListJobsHandler_StoreError(t *testing.T) {
	s := newMockStore()
	s.err = fmt.Errorf("db down")

	h := newTestHandler(s, &mockRetriggerer{})
	rec := doRequest(t, h, http.MethodGet, "/jobs")
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", rec.Code)
	}
}

func TestGetJobHandler_Found(t *testing.T) {
	s := newMockStore()
	job := makeJob("running")
	s.jobs[job.ID] = job

	h := newTestHandler(s, &mockRetriggerer{})
	rec := doRequest(t, h, http.MethodGet, "/jobs/"+job.ID.String())

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var resp JobResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp.JobID != job.ID.String() {
		t.Errorf("job_id = %q, want %q", resp.JobID, job.ID.String())
	}
	if resp.Status != "running" {
		t.Errorf("status = %q, want %q", resp.Status, "running")
	}
}

func TestGetJobHandler_NotFound(t *testing.T) {
	h := newTestHandler(newMockStore(), &mockRetriggerer{})
	rec := doRequest(t, h, http.MethodGet, "/jobs/"+uuid.NewString())
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

func TestGetJobHandler_InvalidID(t *testing.T) {
	h := newTestHandler(newMockStore(), &mockRetriggerer{})
	rec := doRequest(t, h, http.MethodGet, "/jobs/not-a-uuid")
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

func TestListFindingsHandler_NoFindings(t *testing.T) {
	s := newMockStore()
	job := makeJob("complete")
	s.jobs[job.ID] = job

	h := newTestHandler(s, &mockRetriggerer{})
	rec := doRequest(t, h, http.MethodGet, "/jobs/"+job.ID.String()+"/findings")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var resp FindingsListResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp.Total != 0 {
		t.Errorf("total = %d, want 0", resp.Total)
	}
}

func TestListFindingsHandler_WithFindings(t *testing.T) {
	s := newMockStore()
	job := makeJob("complete")
	s.jobs[job.ID] = job

	desc := "SQL injection via login parameter"
	cwe := 89
	s.findings[job.ID] = []store.WebFinding{
		{
			ID: uuid.New(), JobID: job.ID, Tool: "nuclei",
			Severity: "high", Title: "SQLi", URL: "https://example.com/login",
			Description: &desc, CWE: &cwe,
		},
	}

	h := newTestHandler(s, &mockRetriggerer{})
	rec := doRequest(t, h, http.MethodGet, "/jobs/"+job.ID.String()+"/findings")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var resp FindingsListResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp.Total != 1 {
		t.Errorf("total = %d, want 1", resp.Total)
	}
	f := resp.Findings[0]
	if f.Tool != "nuclei" {
		t.Errorf("tool = %q, want %q", f.Tool, "nuclei")
	}
	if f.CWE == nil || *f.CWE != 89 {
		t.Errorf("cwe = %v, want 89", f.CWE)
	}
}

func TestListFindingsHandler_JobNotFound(t *testing.T) {
	h := newTestHandler(newMockStore(), &mockRetriggerer{})
	rec := doRequest(t, h, http.MethodGet, "/jobs/"+uuid.NewString()+"/findings")
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

func TestRetriggerHandler_Success(t *testing.T) {
	s := newMockStore()
	job := makeJob("failed")
	s.jobs[job.ID] = job

	rt := &mockRetriggerer{}
	h := newTestHandler(s, rt)
	rec := doRequestWithBody(t, h, http.MethodPost, "/jobs/"+job.ID.String()+"/retrigger", "")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", rec.Code, rec.Body)
	}
	if !rt.called {
		t.Error("expected RetriggerJob to be called")
	}
	var resp map[string]string
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp["job_id"] != job.ID.String() {
		t.Errorf("job_id = %q, want %q", resp["job_id"], job.ID.String())
	}
}

func TestRetriggerHandler_AlreadyRunning(t *testing.T) {
	s := newMockStore()
	job := makeJob("running")
	s.jobs[job.ID] = job

	h := newTestHandler(s, &mockRetriggerer{})
	rec := doRequestWithBody(t, h, http.MethodPost, "/jobs/"+job.ID.String()+"/retrigger", "")
	if rec.Code != http.StatusConflict {
		t.Errorf("status = %d, want 409", rec.Code)
	}
}

func TestRetriggerHandler_NotFound(t *testing.T) {
	h := newTestHandler(newMockStore(), &mockRetriggerer{})
	rec := doRequestWithBody(t, h, http.MethodPost, "/jobs/"+uuid.NewString()+"/retrigger", "")
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

func TestRetriggerHandler_RetriggererError(t *testing.T) {
	s := newMockStore()
	job := makeJob("failed")
	s.jobs[job.ID] = job

	rt := &mockRetriggerer{err: fmt.Errorf("k8s unavailable")}
	h := newTestHandler(s, rt)
	rec := doRequestWithBody(t, h, http.MethodPost, "/jobs/"+job.ID.String()+"/retrigger", "")
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", rec.Code)
	}
}

func TestRetriggerHandler_InvalidID(t *testing.T) {
	h := newTestHandler(newMockStore(), &mockRetriggerer{})
	rec := doRequestWithBody(t, h, http.MethodPost, "/jobs/not-a-uuid/retrigger", "")
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

func TestReparseHandler_Success(t *testing.T) {
	s := newMockStore()
	job := makeJob("complete")
	s.jobs[job.ID] = job

	mux := http.NewServeMux()
	h := NewHandler(s, &mockTargetStorer{}, &mockRetriggerer{}, &mockSubmitter{}, &mockReparserer{zapFindings: 3, nucleiFindings: 2}, &mockLogStreamer{}, "")
	h.RegisterRoutes(mux)

	req := httptest.NewRequest(http.MethodPost, "/jobs/"+job.ID.String()+"/reparse-findings", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", rec.Code, rec.Body)
	}
	var resp ReparseResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp.ZAPFindings != 3 {
		t.Errorf("zap_findings = %d, want 3", resp.ZAPFindings)
	}
	if resp.NucleiFindings != 2 {
		t.Errorf("nuclei_findings = %d, want 2", resp.NucleiFindings)
	}
	if resp.JobID != job.ID.String() {
		t.Errorf("job_id = %q, want %q", resp.JobID, job.ID.String())
	}
}

func TestReparseHandler_JobNotFound(t *testing.T) {
	mux := http.NewServeMux()
	h := NewHandler(newMockStore(), &mockTargetStorer{}, &mockRetriggerer{}, &mockSubmitter{}, &mockReparserer{}, &mockLogStreamer{}, "")
	h.RegisterRoutes(mux)

	req := httptest.NewRequest(http.MethodPost, "/jobs/"+uuid.NewString()+"/reparse-findings", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

func TestReparseHandler_InvalidID(t *testing.T) {
	mux := http.NewServeMux()
	h := NewHandler(newMockStore(), &mockTargetStorer{}, &mockRetriggerer{}, &mockSubmitter{}, &mockReparserer{}, &mockLogStreamer{}, "")
	h.RegisterRoutes(mux)

	req := httptest.NewRequest(http.MethodPost, "/jobs/not-a-uuid/reparse-findings", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

func TestArtifactHandler_NotFound(t *testing.T) {
	s := newMockStore()
	job := makeJob("complete")
	s.jobs[job.ID] = job

	// dataDir="" so the file path won't exist → 404 artifact
	h := newTestHandler(s, &mockRetriggerer{})
	rec := doRequest(t, h, http.MethodGet, "/jobs/"+job.ID.String()+"/artifacts/zap")
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

func TestArtifactHandler_InvalidTool(t *testing.T) {
	s := newMockStore()
	job := makeJob("complete")
	s.jobs[job.ID] = job

	h := newTestHandler(s, &mockRetriggerer{})
	rec := doRequest(t, h, http.MethodGet, "/jobs/"+job.ID.String()+"/artifacts/unknown")
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

func TestArtifactHandler_JobNotFound(t *testing.T) {
	h := newTestHandler(newMockStore(), &mockRetriggerer{})
	rec := doRequest(t, h, http.MethodGet, "/jobs/"+uuid.NewString()+"/artifacts/zap")
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

func TestLogsHandler_OK(t *testing.T) {
	s := newMockStore()
	job := makeJob("running")
	s.jobs[job.ID] = job

	mux := http.NewServeMux()
	h := NewHandler(s, &mockTargetStorer{}, &mockRetriggerer{}, &mockSubmitter{}, &mockReparserer{}, &mockLogStreamer{}, "")
	h.RegisterRoutes(mux)

	req := httptest.NewRequest(http.MethodGet, "/jobs/"+job.ID.String()+"/logs", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/event-stream" {
		t.Errorf("Content-Type = %q, want text/event-stream", ct)
	}
	if !strings.Contains(rec.Body.String(), `"done":true`) {
		t.Errorf("body missing done event: %s", rec.Body.String())
	}
}

func TestTriageHandler_OK(t *testing.T) {
	s := newMockStore()
	job := makeJob("complete")
	s.jobs[job.ID] = job
	findingID := uuid.New()

	h := newTestHandler(s, &mockRetriggerer{})
	req := httptest.NewRequest(http.MethodPatch, "/jobs/"+job.ID.String()+"/findings/"+findingID.String(),
		strings.NewReader(`{"triage_status":"confirmed"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", rec.Code, rec.Body)
	}
}

func TestTriageHandler_InvalidStatus(t *testing.T) {
	s := newMockStore()
	job := makeJob("complete")
	s.jobs[job.ID] = job

	h := newTestHandler(s, &mockRetriggerer{})
	req := httptest.NewRequest(http.MethodPatch, "/jobs/"+job.ID.String()+"/findings/"+uuid.NewString(),
		strings.NewReader(`{"triage_status":"bogus"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

func TestLogsHandler_NotFound(t *testing.T) {
	mux := http.NewServeMux()
	h := NewHandler(newMockStore(), &mockTargetStorer{}, &mockRetriggerer{}, &mockSubmitter{}, &mockReparserer{}, &mockLogStreamer{}, "")
	h.RegisterRoutes(mux)

	req := httptest.NewRequest(http.MethodGet, "/jobs/"+uuid.NewString()+"/logs", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

func TestReparseHandler_ReparserError(t *testing.T) {
	s := newMockStore()
	job := makeJob("complete")
	s.jobs[job.ID] = job

	mux := http.NewServeMux()
	h := NewHandler(s, &mockTargetStorer{}, &mockRetriggerer{}, &mockSubmitter{}, &mockReparserer{err: fmt.Errorf("db error")}, &mockLogStreamer{}, "")
	h.RegisterRoutes(mux)

	req := httptest.NewRequest(http.MethodPost, "/jobs/"+job.ID.String()+"/reparse-findings", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", rec.Code)
	}
}

func TestIngestFindingHandler_AcceptsAllIngestTools(t *testing.T) {
	for _, tool := range IngestTools {
		t.Run(tool, func(t *testing.T) {
			ms := newMockStore()
			job := makeJob("complete")
			ms.jobs[job.ID] = job
			h := newTestHandler(ms, &mockRetriggerer{})

			body := fmt.Sprintf(`{"tool":%q,"severity":"medium","title":"t","url":"https://a.example/"}`, tool)
			rec := doRequestWithBody(t, h, http.MethodPost, "/jobs/"+job.ID.String()+"/findings", body)
			if rec.Code != http.StatusCreated {
				t.Fatalf("tool %q: status %d, body %s", tool, rec.Code, rec.Body.String())
			}
			if got := ms.findings[job.ID]; len(got) != 1 || got[0].Tool != tool {
				t.Fatalf("tool %q: stored %+v", tool, got)
			}
		})
	}
}

func TestIngestFindingHandler_RejectsUnknownTool(t *testing.T) {
	ms := newMockStore()
	job := makeJob("complete")
	ms.jobs[job.ID] = job
	h := newTestHandler(ms, &mockRetriggerer{})

	rec := doRequestWithBody(t, h, http.MethodPost, "/jobs/"+job.ID.String()+"/findings",
		`{"tool":"burp","severity":"medium","title":"t","url":"https://a.example/"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400", rec.Code)
	}
	if len(ms.findings[job.ID]) != 0 {
		t.Fatal("finding stored for unknown tool")
	}
}

// IngestTools must stay in sync with the CHECK constraint the latest migration
// installs on web_findings.tool, or accepted values 500 at INSERT.
func TestIngestTools_MatchMigrationConstraint(t *testing.T) {
	entries, err := os.ReadDir("../../migrations")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`tool IN \(([^)]*)\)`)
	var last []string
	for _, e := range entries { // ReadDir sorts by name, so the last Up match wins
		b, err := os.ReadFile("../../migrations/" + e.Name())
		if err != nil {
			t.Fatal(err)
		}
		up := strings.SplitN(string(b), "-- +goose Down", 2)[0]
		for _, m := range re.FindAllStringSubmatch(up, -1) {
			last = nil
			for _, v := range strings.Split(m[1], ",") {
				last = append(last, strings.Trim(strings.TrimSpace(v), "'"))
			}
		}
	}
	if !slices.Equal(last, IngestTools) {
		t.Fatalf("IngestTools %v != migration constraint %v", IngestTools, last)
	}
}


func TestSubmitJobHandler_AllowlistRefusalIs403(t *testing.T) {
	l, _ := allowlist.Parse("app.example.com")
	refusal := l.CheckScan("https://evil.example.com/", nil)
	h := NewHandler(newMockStore(), &mockTargetStorer{}, &mockRetriggerer{}, &mockSubmitter{err: refusal},
		&mockReparserer{}, &mockLogStreamer{}, "")
	rec := doRequestWithBody(t, h, http.MethodPost, "/jobs", `{"target_url":"https://evil.example.com/"}`)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "not in ALLOWED_TARGET_HOSTS") {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}

	h = NewHandler(newMockStore(), &mockTargetStorer{}, &mockRetriggerer{}, &mockSubmitter{err: fmt.Errorf("db down")},
		&mockReparserer{}, &mockLogStreamer{}, "")
	rec = doRequestWithBody(t, h, http.MethodPost, "/jobs", `{"target_url":"https://app.example.com/"}`)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("other errors should stay 500, got %d", rec.Code)
	}
}

func TestCreateTargetHandler_Allowlist(t *testing.T) {
	l, _ := allowlist.Parse("app.example.com")
	h := newTestHandler(newMockStore(), &mockRetriggerer{}).WithAllowlist(l)
	cases := []struct {
		body string
		want int
	}{
		{`{"name":"ok","target_url":"https://app.example.com/"}`, http.StatusCreated},
		{`{"name":"bad","target_url":"https://evil.example.com/"}`, http.StatusForbidden},
		{`{"name":"bad scope","target_url":"https://app.example.com/","scope":["https://evil.example.com/*"]}`, http.StatusForbidden},
		{`{"name":"manual","target_url":"https://evil.example.com/","scan_profile":"manual"}`, http.StatusCreated},
	}
	for _, tc := range cases {
		rec := doRequestWithBody(t, h, http.MethodPost, "/targets", tc.body)
		if rec.Code != tc.want {
			t.Errorf("%s: status %d, want %d (%s)", tc.body, rec.Code, tc.want, rec.Body.String())
		}
	}
}


func TestResolvedFindingsHandler(t *testing.T) {
	ms := newMockStore()
	job := makeJob("complete")
	ms.jobs[job.ID] = job
	h := newTestHandler(ms, &mockRetriggerer{})

	rec := doRequest(t, h, http.MethodGet, "/jobs/"+job.ID.String()+"/resolved")
	var resp ResolvedFindingsResponse
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &resp) != nil || resp.PreviousJobID != "" || len(resp.Findings) != 0 {
		t.Fatalf("no previous scan: %d %s", rec.Code, rec.Body.String())
	}

	prev := uuid.New()
	ms.resolvedPrev = &prev
	ms.resolved = []store.WebFinding{{ID: uuid.New(), JobID: prev, Tool: "zap", Severity: "high", Title: "Fixed", Fingerprint: "v1:abc"}}
	rec = doRequest(t, h, http.MethodGet, "/jobs/"+job.ID.String()+"/resolved")
	resp = ResolvedFindingsResponse{}
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &resp) != nil || resp.PreviousJobID != prev.String() ||
		len(resp.Findings) != 1 || resp.Findings[0].Fingerprint != "v1:abc" {
		t.Fatalf("with previous scan: %d %s", rec.Code, rec.Body.String())
	}

	if rec := doRequest(t, h, http.MethodGet, "/jobs/"+uuid.New().String()+"/resolved"); rec.Code != 404 {
		t.Fatalf("unknown job: %d", rec.Code)
	}
}

func TestDeleteJobHandler(t *testing.T) {
	s := newMockStore()
	done, running, manual := makeJob("complete"), makeJob("running"), makeJob("running")
	manual.ScanProfile = "manual"
	for _, j := range []*store.WebJob{done, running, manual} {
		s.jobs[j.ID] = j
	}
	del := &mockDeleter{}
	h := newTestHandler(s, &mockRetriggerer{}).WithDeleter(del)

	cases := []struct {
		name, path string
		want       int
	}{
		{"finished", "/jobs/" + done.ID.String(), http.StatusOK},
		{"running refused", "/jobs/" + running.ID.String(), http.StatusConflict},
		{"running forced", "/jobs/" + running.ID.String() + "?force=true", http.StatusOK},
		{"manual is never 'running'", "/jobs/" + manual.ID.String(), http.StatusOK},
		{"unknown", "/jobs/" + uuid.NewString(), http.StatusNotFound},
		{"bad id", "/jobs/nope", http.StatusBadRequest},
	}
	for _, c := range cases {
		if rec := doRequest(t, h, http.MethodDelete, c.path); rec.Code != c.want {
			t.Errorf("%s: got %d want %d (%s)", c.name, rec.Code, c.want, rec.Body)
		}
	}
	want := []uuid.UUID{done.ID, running.ID, manual.ID}
	if fmt.Sprint(del.deleted) != fmt.Sprint(want) {
		t.Fatalf("deleted %v, want %v", del.deleted, want)
	}

	del.err = pgx.ErrNoRows
	if rec := doRequest(t, h, http.MethodDelete, "/jobs/"+done.ID.String()); rec.Code != http.StatusNotFound {
		t.Errorf("concurrent delete: %d", rec.Code)
	}
	if rec := doRequest(t, newTestHandler(s, &mockRetriggerer{}), http.MethodDelete, "/jobs/"+done.ID.String()); rec.Code != http.StatusNotImplemented {
		t.Errorf("no deleter: %d", rec.Code)
	}
}
