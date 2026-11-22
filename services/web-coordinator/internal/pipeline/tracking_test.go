package pipeline

import (
	"fmt"
	"testing"

	"github.com/google/uuid"

	"github.com/brian-l-johnson/web-sec-pipeline/services/web-coordinator/internal/store"
)

func TestNewFindingsEvent(t *testing.T) {
	f := func(sev, title string) store.WebFinding {
		return store.WebFinding{Severity: sev, Title: title, Tool: "zap"}
	}
	id := uuid.New()

	if ev := newFindingsEvent(id, "https://a/", []store.WebFinding{f("medium", "m"), f("low", "l")}, 0, "high"); ev != nil {
		t.Fatalf("nothing at/above high should yield no event, got %+v", ev)
	}
	if ev := newFindingsEvent(id, "https://a/", nil, 3, "high"); ev != nil {
		t.Fatal("no new findings should yield no event even with resolved ones")
	}

	fresh := []store.WebFinding{f("critical", "c1"), f("high", "h1"), f("high", "h2"), f("medium", "m1")}
	for i := 0; i < 12; i++ {
		fresh = append(fresh, f("high", fmt.Sprintf("bulk%d", i)))
	}
	ev := newFindingsEvent(id, "https://a/", fresh, 2, "high")
	if ev == nil || ev.NewCounts["critical"] != 1 || ev.NewCounts["high"] != 14 || ev.NewCounts["medium"] != 0 {
		t.Fatalf("counts: %+v", ev)
	}
	if ev.NewTotal != len(fresh) || ev.Resolved != 2 || len(ev.Top) != maxTop || ev.Top[0].Title != "c1" {
		t.Fatalf("totals/top: total=%d resolved=%d top=%d first=%q", ev.NewTotal, ev.Resolved, len(ev.Top), ev.Top[0].Title)
	}
	if ev := newFindingsEvent(id, "https://a/", fresh, 0, "medium"); ev.NewCounts["medium"] != 1 {
		t.Fatalf("medium threshold: %+v", ev.NewCounts)
	}
}
