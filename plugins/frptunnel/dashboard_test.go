package frptunnel

import (
	"math"
	"testing"
	"time"
)

func freshStats(t *testing.T) {
	t.Helper()
	old := defaultStats
	defaultStats = NewStats()
	t.Cleanup(func() { defaultStats = old })
}

func TestBuildDashboardAggregates(t *testing.T) {
	freshStats(t)
	now := time.Date(2026, 12, 19, 16, 30, 0, 0, time.Local)
	defaultStats.Add(CallStat{Time: now.Add(-2 * time.Hour), Method: "POST", Path: "/v1/chat/completions", Model: "m1", KeyID: "k1", KeyName: "A", Status: 200, LatencyMS: 100, PromptTokens: 10, CompletionTokens: 5, CostUSD: 0.01})
	defaultStats.Add(CallStat{Time: now.Add(-1 * time.Hour), Method: "POST", Path: "/v1/chat/completions", Model: "m1", KeyID: "k1", KeyName: "A", Status: 500, LatencyMS: 300, PromptTokens: 20, CompletionTokens: 0, CostUSD: 0.02})
	defaultStats.Add(CallStat{Time: now.Add(-10 * time.Minute), Method: "POST", Path: "/v1/chat/completions", Model: "m2", KeyID: "k2", KeyName: "B", Status: 200, LatencyMS: 200, PromptTokens: 4, CompletionTokens: 1, CostUSD: 0.03})

	d, err := BuildDashboard("24h", now)
	if err != nil {
		t.Fatal(err)
	}
	if d.KPI.Requests != 3 || d.KPI.Tokens != 40 || math.Abs(d.KPI.CostUSD-0.06) > 1e-9 {
		t.Fatalf("kpi %+v", d.KPI)
	}
	if d.KPI.SuccessRate == nil || math.Abs(*d.KPI.SuccessRate-2.0/3.0) > 1e-9 {
		t.Fatalf("successRate %v", d.KPI.SuccessRate)
	}
	if d.KPI.P95Ms != 300 {
		t.Fatalf("p95 %d", d.KPI.P95Ms)
	}
	if d.KPI.AvgMs != 200 || d.KPI.P50Ms != 200 || d.KPI.MaxMs != 300 {
		t.Fatalf("latency stats %+v", d.KPI)
	}
	if d.StatusCounts["2xx"] != 2 || d.StatusCounts["5xx"] != 1 {
		t.Fatalf("statusCounts %v", d.StatusCounts)
	}
	if len(d.Series) != 60 {
		t.Fatalf("series len %d", len(d.Series))
	}
	sum := 0
	for _, p := range d.Series {
		sum += p.Requests
	}
	if sum != 3 {
		t.Fatalf("series requests %d", sum)
	}
	if len(d.ByModel) != 2 || d.ByModel[0].Model != "m1" || d.ByModel[0].Requests != 2 {
		t.Fatalf("byModel %+v", d.ByModel)
	}
	if len(d.ByKey) != 2 || d.ByKey[0].ID != "k1" {
		t.Fatalf("byKey %+v", d.ByKey)
	}
}

func TestBuildDashboardRangeExcludesOld(t *testing.T) {
	freshStats(t)
	now := time.Date(2026, 12, 19, 16, 30, 0, 0, time.UTC)
	defaultStats.Add(CallStat{Time: now.Add(-30 * 24 * time.Hour), Status: 200})
	if d, _ := BuildDashboard("24h", now); d.KPI.Requests != 0 {
		t.Fatalf("24h included old: %d", d.KPI.Requests)
	}
	if _, err := BuildDashboard("bad", now); err == nil {
		t.Fatal("bad range accepted")
	}
}

func TestCallsPage(t *testing.T) {
	freshStats(t)
	now := time.Now()
	for i := 0; i < 3; i++ {
		defaultStats.Add(CallStat{Time: now.Add(time.Duration(i) * time.Second), Status: 200})
	}
	c, next := CallsPage(2, 0)
	if len(c) != 2 || c[0].ID != 3 || c[1].ID != 2 || next != 2 {
		t.Fatalf("page1 %+v next=%d", c, next)
	}
	c2, _ := CallsPage(2, next)
	if len(c2) != 1 || c2[0].ID != 1 {
		t.Fatalf("page2 %+v", c2)
	}
}

func TestUsageDetailFromResponse(t *testing.T) {
	d := usageDetailFromResponse([]byte(`{"usage":{"prompt_tokens":16,"completion_tokens":1,"cost":0.001}}`))
	if d.PromptTokens != 16 || d.CompletionTokens != 1 || d.CostUSD != 0.001 {
		t.Fatalf("%+v", d)
	}
	d = usageDetailFromResponse([]byte("data: {\"usage\":{\"input_tokens\":7,\"output_tokens\":3}}\n"))
	if d.PromptTokens != 7 || d.CompletionTokens != 3 {
		t.Fatalf("%+v", d)
	}
}
