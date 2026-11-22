package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/brian-l-johnson/web-sec-pipeline/services/web-coordinator/internal/store"
)

// ---------------------------------------------------------------------------
// ZAP report parsing
// ---------------------------------------------------------------------------

// flexString decodes a JSON string, number or null into a string. ZAP's
// report emits ids such as cweid as strings today, but a type mismatch here
// fails the whole report (it once silently dropped every ZAP finding), so
// accept either.
type flexString string

func (f *flexString) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	switch {
	case len(b) == 0 || string(b) == "null":
		*f = ""
	case b[0] == '"':
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*f = flexString(s)
	default:
		var n json.Number
		if err := json.Unmarshal(b, &n); err != nil {
			return fmt.Errorf("expected string or number, got %s", b)
		}
		*f = flexString(n.String())
	}
	return nil
}

// zapReport is the top-level structure of ZAP's traditional-json report.
type zapReport struct {
	Site []struct {
		Alerts []struct {
			Alert      string     `json:"alert"`
			RiskDesc   string     `json:"riskdesc"` // e.g. "High (Medium)"
			Desc       string     `json:"desc"`
			CWEID      flexString `json:"cweid"`      // "0" or "-1" when absent
			Confidence flexString `json:"confidence"` // code: 0 false positive, 1 low .. 4 confirmed
			Solution   string     `json:"solution"`
			Reference  string     `json:"reference"`
			OtherInfo  string     `json:"otherinfo"`
			PluginID   flexString `json:"pluginid"`
			WASCID     flexString `json:"wascid"`
			Instances  []struct {
				URI       string `json:"uri"`
				Evidence  string `json:"evidence"`
				Method    string `json:"method"`
				Param     string `json:"param"`
				Attack    string `json:"attack"`
				OtherInfo string `json:"otherinfo"`
			} `json:"instances"`
		} `json:"alerts"`
	} `json:"site"`
}

var (
	htmlTagRe   = regexp.MustCompile(`<[^>]*>`)
	htmlBreakRe = regexp.MustCompile(`(?i)</p>|<br\s*/?>|</li>|</div>`)
	blankRunRe  = regexp.MustCompile(`\n{3,}`)
)

// cleanZAPText turns ZAP's HTML text fields into plain text. Paragraph and
// line breaks become newlines so sentences from separate <p> elements don't
// run together.
func cleanZAPText(s string) string {
	s = htmlBreakRe.ReplaceAllString(s, "\n")
	s = htmlTagRe.ReplaceAllString(s, "")
	s = html.UnescapeString(s)
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSpace(l)
	}
	s = blankRunRe.ReplaceAllString(strings.Join(lines, "\n"), "\n\n")
	return strings.TrimSpace(s)
}

// zapConfidence returns a confidence label. The traditional-json report's
// "confidence" is a code (0 false positive .. 4 confirmed); the label also
// appears in riskdesc, e.g. "High (Medium)".
func zapConfidence(code, riskdesc string) string {
	switch strings.TrimSpace(code) {
	case "0":
		return "False Positive"
	case "1":
		return "Low"
	case "2":
		return "Medium"
	case "3":
		return "High"
	case "4":
		return "Confirmed"
	case "":
		if i, j := strings.Index(riskdesc, "("), strings.LastIndex(riskdesc, ")"); i >= 0 && j > i {
			return strings.TrimSpace(riskdesc[i+1 : j])
		}
		return ""
	default:
		return strings.TrimSpace(code) // already a label in other report formats
	}
}

// zapRiskToSeverity maps ZAP riskdesc prefixes to our severity values.
func zapRiskToSeverity(riskdesc string) string {
	prefix := strings.ToLower(strings.SplitN(riskdesc, " ", 2)[0])
	switch prefix {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	default:
		return "info"
	}
}

// parseAndStoreZAPFindings reads the ZAP JSON report from reportPath and
// inserts one web_findings row per alert instance. Returns the number stored.
func (o *Orchestrator) parseAndStoreZAPFindings(ctx context.Context, jobID uuid.UUID, reportPath string) (int, error) {
	data, err := os.ReadFile(reportPath)
	if err != nil {
		return 0, fmt.Errorf("read zap report: %w", err)
	}
	findings, err := zapFindings(jobID, data)
	if err != nil {
		return 0, err
	}
	return o.insertFindings(ctx, jobID, "ZAP", findings)
}

// zapFindings converts a ZAP traditional-json report into one finding per
// alert instance.
func zapFindings(jobID uuid.UUID, data []byte) ([]store.WebFinding, error) {
	var report zapReport
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("parse zap report json: %w", err)
	}

	var out []store.WebFinding
	for _, site := range report.Site {
		for _, alert := range site.Alerts {
			severity := zapRiskToSeverity(alert.RiskDesc)
			desc := cleanZAPText(alert.Desc)
			pluginID := strings.TrimSpace(string(alert.PluginID))
			wascID := strings.TrimSpace(string(alert.WASCID))

			// Alert-level details shared by every instance.
			alertDetails := map[string]any{}
			if c := zapConfidence(string(alert.Confidence), alert.RiskDesc); c != "" {
				alertDetails["confidence"] = c
			}
			if s := cleanZAPText(alert.Solution); s != "" {
				alertDetails["solution"] = s
			}
			if r := cleanZAPText(alert.Reference); r != "" {
				alertDetails["reference"] = r
			}
			if o := cleanZAPText(alert.OtherInfo); o != "" {
				alertDetails["other_info"] = o
			}
			if pluginID != "" && pluginID != "0" {
				alertDetails["plugin_id"] = pluginID
			}
			if wascID != "" && wascID != "0" {
				alertDetails["wasc_id"] = wascID
			}

			for _, inst := range alert.Instances {
				f := store.WebFinding{
					ID:       uuid.New(),
					JobID:    jobID,
					Tool:     "zap",
					Severity: severity,
					Title:    alert.Alert,
					URL:      inst.URI,
				}
				if desc != "" {
					f.Description = &desc
				}
				if ev := strings.TrimSpace(inst.Evidence); ev != "" {
					f.Evidence = &ev
				}
				if n, err := strconv.Atoi(strings.TrimSpace(string(alert.CWEID))); err == nil && n > 0 {
					f.CWE = &n
				}

				// Merge instance-specific fields into details.
				d := copyMap(alertDetails)
				if inst.Method != "" {
					d["method"] = inst.Method
				}
				if inst.Param != "" {
					d["param"] = inst.Param
				}
				if inst.Attack != "" {
					d["attack"] = inst.Attack
				}
				if o := strings.TrimSpace(inst.OtherInfo); o != "" {
					d["instance_other_info"] = o
				}
				f.Details = marshalDetails(d)
				out = append(out, f)
			}
		}
	}
	return out, nil
}

// insertFindings stores findings, continuing past individual failures.
func (o *Orchestrator) insertFindings(ctx context.Context, jobID uuid.UUID, tool string, findings []store.WebFinding) (int, error) {
	count, errs := 0, 0
	for _, f := range findings {
		if err := o.store.InsertFinding(ctx, f); err != nil {
			log.Printf("orchestrator: insert %s finding failed (job=%s url=%s): %v", tool, jobID, f.URL, err)
			errs++
		} else {
			count++
		}
	}
	log.Printf("orchestrator: stored %d %s findings for job %s (%d insert errors)", count, tool, jobID, errs)
	if errs > 0 {
		return count, fmt.Errorf("%d of %d %s findings failed to insert", errs, count+errs, tool)
	}
	return count, nil
}

// ---------------------------------------------------------------------------
// Nuclei report parsing
// ---------------------------------------------------------------------------

const maxDetailBytes = 4096 // truncate large fields (request/response) before storing

// nucleiResult represents one entry in Nuclei's JSON array output.
type nucleiResult struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Name           string   `json:"name"`
		Author         []string `json:"author"`
		Tags           []string `json:"tags"`
		Reference      []string `json:"reference"`
		Severity       string   `json:"severity"`
		Description    string   `json:"description"`
		Remediation    string   `json:"remediation"`
		Classification struct {
			CWEID          []string `json:"cwe-id"`
			CVEID          []string `json:"cve-id"`
			CVSSMetrics    string   `json:"cvss-metrics"`
			CVSSScore      float64  `json:"cvss-score"`
			EPSSScore      float64  `json:"epss-score"`
			EPSSPercentile float64  `json:"epss-percentile"`
		} `json:"classification"`
	} `json:"info"`
	Type             string   `json:"type"`
	Host             string   `json:"host"`
	IP               string   `json:"ip"`
	MatchedAt        string   `json:"matched-at"`
	MatcherName      string   `json:"matcher-name"`
	ExtractedResults []string `json:"extracted-results"`
	CurlCommand      string   `json:"curl-command"`
	Request          string   `json:"request"`
	Response         string   `json:"response"`
	Timestamp        string   `json:"timestamp"`
}

// parseCWE extracts the first integer CWE ID from strings like "CWE-79".
func parseCWE(ids []string) *int {
	for _, s := range ids {
		var n int
		if _, err := fmt.Sscanf(strings.ToUpper(strings.TrimPrefix(s, "CWE-")), "%d", &n); err == nil && n > 0 {
			return &n
		}
	}
	return nil
}

// nucleiSeverityNorm normalises Nuclei severity to our enum values.
func nucleiSeverityNorm(s string) string {
	switch strings.ToLower(s) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	default:
		return "info"
	}
}

// decodeNucleiResults accepts both formats nuclei-runner has produced: a JSON
// array (-json-export, older runner images and old jobs being reparsed) and
// JSON Lines (-jsonl -o, current runner, which concatenates one file per
// target/pass). Empty input is zero results, not an error.
func decodeNucleiResults(data []byte) ([]nucleiResult, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if trimmed[0] == '[' {
		var results []nucleiResult
		if err := json.Unmarshal(trimmed, &results); err != nil {
			return nil, err
		}
		return results, nil
	}
	var results []nucleiResult
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	for {
		var r nucleiResult
		if err := dec.Decode(&r); err == io.EOF {
			return results, nil
		} else if err != nil {
			return results, fmt.Errorf("result %d: %w", len(results)+1, err)
		}
		results = append(results, r)
	}
}

// parseAndStoreNucleiFindings reads nuclei-runner output (JSON array or JSON
// Lines, see decodeNucleiResults) and inserts findings. Returns the number stored.
func (o *Orchestrator) parseAndStoreNucleiFindings(ctx context.Context, jobID uuid.UUID, reportPath string) (int, error) {
	data, err := os.ReadFile(reportPath)
	if err != nil {
		return 0, fmt.Errorf("read nuclei report: %w", err)
	}

	findings, err := nucleiFindings(jobID, data)
	if err != nil {
		if len(findings) == 0 {
			return 0, err
		}
		// A truncated last line (pod killed mid-write) shouldn't discard the
		// findings before it.
		log.Printf("orchestrator: nuclei report partially parsed (job=%s, kept %d): %v", jobID, len(findings), err)
	}
	return o.insertFindings(ctx, jobID, "Nuclei", findings)
}

// nucleiFindings converts nuclei-runner output into findings, one per result.
// On a decode error it returns the findings decoded before it, with the error.
func nucleiFindings(jobID uuid.UUID, data []byte) ([]store.WebFinding, error) {
	results, err := decodeNucleiResults(data)
	if err != nil && len(results) == 0 {
		return nil, fmt.Errorf("parse nuclei report json: %w", err)
	}
	out := make([]store.WebFinding, 0, len(results))
	for _, result := range results {
		finding := store.WebFinding{
			ID:         uuid.New(),
			JobID:      jobID,
			Tool:       "nuclei",
			Severity:   nucleiSeverityNorm(result.Info.Severity),
			Title:      result.Info.Name,
			URL:        result.MatchedAt,
			TemplateID: ptr(result.TemplateID),
			CWE:        parseCWE(result.Info.Classification.CWEID),
		}
		if desc := strings.TrimSpace(result.Info.Description); desc != "" {
			finding.Description = &desc
		}

		d := map[string]any{}
		if len(result.Info.Author) > 0 {
			d["author"] = result.Info.Author
		}
		if len(result.Info.Tags) > 0 {
			d["tags"] = result.Info.Tags
		}
		if len(result.Info.Reference) > 0 {
			d["reference"] = result.Info.Reference
		}
		if len(result.Info.Classification.CVEID) > 0 {
			d["cve_id"] = result.Info.Classification.CVEID
		}
		if result.Info.Classification.CVSSMetrics != "" {
			d["cvss_metrics"] = result.Info.Classification.CVSSMetrics
		}
		if result.Info.Classification.CVSSScore > 0 {
			d["cvss_score"] = result.Info.Classification.CVSSScore
		}
		if result.Info.Classification.EPSSScore > 0 {
			d["epss_score"] = result.Info.Classification.EPSSScore
		}
		if result.Info.Classification.EPSSPercentile > 0 {
			d["epss_percentile"] = result.Info.Classification.EPSSPercentile
		}
		if rem := strings.TrimSpace(result.Info.Remediation); rem != "" {
			d["remediation"] = rem
		}
		if result.MatcherName != "" {
			d["matcher_name"] = result.MatcherName
		}
		if result.Type != "" {
			d["type"] = result.Type
		}
		if result.Host != "" {
			d["host"] = result.Host
		}
		if result.IP != "" {
			d["ip"] = result.IP
		}
		if len(result.ExtractedResults) > 0 {
			d["extracted_results"] = result.ExtractedResults
		}
		if result.CurlCommand != "" {
			d["curl_command"] = result.CurlCommand
		}
		if result.Request != "" {
			d["request"] = truncate(result.Request, maxDetailBytes)
		}
		if result.Response != "" {
			d["response"] = truncate(result.Response, maxDetailBytes)
		}
		finding.Details = marshalDetails(d)

		out = append(out, finding)
	}
	if err != nil {
		return out, fmt.Errorf("parse nuclei report json: %w", err)
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func marshalDetails(d map[string]any) json.RawMessage {
	if len(d) == 0 {
		return nil
	}
	b, err := json.Marshal(d)
	if err != nil {
		return nil
	}
	return json.RawMessage(b)
}

func copyMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// truncate cuts s to at most max bytes without splitting a UTF-8 sequence.
func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

func ptr[T any](v T) *T { return &v }
