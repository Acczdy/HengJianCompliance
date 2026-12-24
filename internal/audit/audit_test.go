package audit

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/tool"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/sensitive"
	"data-security-assessor/internal/store"
)

func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	return st
}

func TestEmptyStatsNonNilAndEvents(t *testing.T) {
	st := newTestStore(t)
	svc := New(st)
	stats := svc.Stats("")
	if stats.SanitizeByRule == nil || stats.ByTool == nil || stats.BySource == nil ||
		stats.RemoteByConclusion == nil || stats.RecentEvents == nil {
		t.Fatalf("stats fields must be non-nil: %+v", stats)
	}
	if stats.ToolCalls != 0 || stats.SanitizeEvents != 0 || stats.RemoteRuns != 0 || len(stats.RecentEvents) != 0 {
		t.Fatalf("empty store stats not zero: %+v", stats)
	}
	if events := svc.Events("", 0); events == nil || len(events) != 0 {
		t.Fatalf("empty events should be non-nil empty slice: %#v", events)
	}
	// Nil service/store must be safe.
	var nilSvc *Service
	nilSvc.RecordTool("x", "", "", time.Millisecond, false)
	nilSvc.RecordSanitize("x", "", "", sensitive.Stats{KeyValues: 1})
	if len(nilSvc.Events("", 10)) != 0 {
		t.Fatal("nil service events should be empty")
	}
	_ = nilSvc.Stats("")
}

func TestRecordToolAndSanitizeEvents(t *testing.T) {
	st := newTestStore(t)
	svc := New(st)
	svc.RecordTool("tool_a", "p1", "s1", 1500*time.Millisecond, false)
	svc.RecordTool("tool_b", "p1", "s2", 20*time.Millisecond, true)
	svc.RecordTool("tool_c", "p2", "", 5*time.Millisecond, false)
	svc.RecordSanitize("llm_request", "p1", "s1", sensitive.Stats{KeyValues: 2, IPAddresses: 1})
	svc.RecordSanitize("tool:tool_a", "p1", "s1", sensitive.Stats{Mobiles: 1})
	// Zero-total sanitize events are skipped.
	svc.RecordSanitize("llm_request", "p1", "s1", sensitive.Stats{})

	all := svc.Events("", 0)
	if len(all) != 5 {
		t.Fatalf("expected 5 events, got %d: %+v", len(all), all)
	}
	// Newest first.
	if all[0].Type != "sanitize" || all[0].Source != "tool:tool_a" {
		t.Fatalf("expected newest sanitize event first, got %+v", all[0])
	}
	if all[3].Type != "tool_call" || all[3].Name != "tool_b" || all[3].Status != "error" || all[3].SessionID != "s2" {
		t.Fatalf("unexpected tool_b event: %+v", all[3])
	}
	if all[4].DurationMs != 1500 || all[4].ProjectID != "p1" || all[4].SessionID != "s1" || all[4].Status != "ok" {
		t.Fatalf("unexpected tool_a event: %+v", all[4])
	}
	// Sanitize event recorded items and rule counts.
	var llmEv *model.AuditEvent
	for i := range all {
		if all[i].Type == "sanitize" && all[i].Source == "llm_request" {
			llmEv = &all[i]
		}
	}
	if llmEv == nil || llmEv.Items != 3 || llmEv.Rules[sensitive.RuleCredentials] != 2 || llmEv.Rules[sensitive.RuleIPAddress] != 1 || llmEv.SessionID != "s1" {
		t.Fatalf("unexpected sanitize event: %+v", llmEv)
	}

	// Project filter.
	p1 := svc.Events("p1", 0)
	if len(p1) != 4 {
		t.Fatalf("p1 events = %d, want 4", len(p1))
	}
	for _, ev := range p1 {
		if ev.ProjectID != "p1" {
			t.Fatalf("project filter leaked event: %+v", ev)
		}
	}
	// Limit keeps the most recent.
	limited := svc.Events("p1", 2)
	if len(limited) != 2 || limited[0].Source != "tool:tool_a" || limited[1].Source != "llm_request" {
		t.Fatalf("unexpected limited events: %+v", limited)
	}
}

func TestRecordSanitizeSamplesPersistedAndCopied(t *testing.T) {
	st := newTestStore(t)
	svc := New(st)
	src := sensitive.Stats{
		KeyValues: 1,
		Samples: map[string][]string{
			sensitive.RuleCredentials: {"password=*** → password=" + sensitive.MaskToken},
		},
	}
	svc.RecordSanitize("llm_request", "p1", "s1", src)
	// Mutating the source after recording must not alter the stored event.
	src.Samples[sensitive.RuleCredentials][0] = "mutated"
	src.Samples[sensitive.RuleMobile] = []string{"x → y"}

	events := svc.Events("p1", 0)
	if len(events) != 1 || events[0].Type != "sanitize" {
		t.Fatalf("unexpected events: %+v", events)
	}
	got := events[0].Samples
	if len(got) != 1 || len(got[sensitive.RuleCredentials]) != 1 ||
		got[sensitive.RuleCredentials][0] != "password=*** → password="+sensitive.MaskToken {
		t.Fatalf("samples not copied into event: %+v", got)
	}
	if _, ok := got[sensitive.RuleMobile]; ok {
		t.Fatalf("source map aliased into event: %+v", got)
	}
	// Stats.RecentEvents surfaces the same samples.
	stats := svc.Stats("p1")
	if len(stats.RecentEvents) != 1 || stats.RecentEvents[0].Samples[sensitive.RuleCredentials][0] != "password=*** → password="+sensitive.MaskToken {
		t.Fatalf("recent events missing samples: %+v", stats.RecentEvents)
	}
	// JSON serialization includes samples for API consumers.
	blob, err := json.Marshal(stats)
	if err != nil {
		t.Fatalf("marshal stats: %v", err)
	}
	if !strings.Contains(string(blob), `"samples"`) || !strings.Contains(string(blob), "password=***") {
		t.Fatalf("stats JSON missing samples: %s", blob)
	}
}

func TestStatsAggregation(t *testing.T) {
	st := newTestStore(t)
	svc := New(st)
	svc.RecordTool("run_asset_assessment", "p1", "s1", 200*time.Millisecond, false)
	svc.RecordTool("run_asset_assessment", "p1", "s1", 400*time.Millisecond, true)
	svc.RecordTool("list_assets", "p2", "", 50*time.Millisecond, false)
	svc.RecordTool("get_asset_run", "p1", "s2", 0, false)
	svc.RecordSanitize("llm_request", "p1", "s1", sensitive.Stats{KeyValues: 2, IPAddresses: 1})
	svc.RecordSanitize("tool:run_asset_assessment", "p1", "s1", sensitive.Stats{Mobiles: 1})
	svc.RecordSanitize("llm_request", "p2", "", sensitive.Stats{IDCards: 1})

	runs := []model.AssetCheckRun{
		{ID: "run-1", AssetID: "a1", ProjectID: "p1", Status: "done", Conclusion: "符合"},
		{ID: "run-2", AssetID: "a2", ProjectID: "p1", Status: "done", Conclusion: "不符合"},
		{ID: "run-3", AssetID: "a1", ProjectID: "p1", Status: "done", Conclusion: "符合"},
		{ID: "run-4", AssetID: "a3", ProjectID: "p2", Status: "failed", Conclusion: "测评异常"},
	}
	for i := range runs {
		if err := st.SaveAssetCheckRun(&runs[i]); err != nil {
			t.Fatalf("save run: %v", err)
		}
	}

	p1 := svc.Stats("p1")
	if p1.ToolCalls != 3 || p1.ToolErrors != 1 {
		t.Fatalf("p1 tool totals wrong: %+v", p1)
	}
	wantAvg := float64(200+400+0) / 3.0
	if p1.ToolAvgMs != wantAvg {
		t.Errorf("p1 ToolAvgMs = %v, want %v", p1.ToolAvgMs, wantAvg)
	}
	if p1.SanitizeEvents != 2 || p1.SanitizeItems != 4 {
		t.Errorf("p1 sanitize totals wrong: %+v", p1)
	}
	if p1.SanitizeByRule[sensitive.RuleCredentials] != 2 || p1.SanitizeByRule[sensitive.RuleIPAddress] != 1 || p1.SanitizeByRule[sensitive.RuleMobile] != 1 {
		t.Errorf("p1 sanitize rules wrong: %+v", p1.SanitizeByRule)
	}
	if len(p1.ByTool) == 0 || p1.ByTool[0].Name != "run_asset_assessment" || p1.ByTool[0].Count != 2 || p1.ByTool[0].Errors != 1 {
		t.Errorf("p1 ByTool wrong: %+v", p1.ByTool)
	}
	if p1.ByTool[0].AvgMs != 300 {
		t.Errorf("p1 run_asset_assessment avg = %v, want 300", p1.ByTool[0].AvgMs)
	}
	if len(p1.ByTool) != 2 {
		t.Errorf("p1 ByTool len = %d, want 2: %+v", len(p1.ByTool), p1.ByTool)
	}
	if len(p1.BySource) != 2 {
		t.Errorf("p1 BySource len = %d, want 2: %+v", len(p1.BySource), p1.BySource)
	}
	bySource := map[string]int{}
	for _, sc := range p1.BySource {
		bySource[sc.Name] = sc.Count
	}
	if bySource["llm_request"] != 1 || bySource["tool:run_asset_assessment"] != 1 {
		t.Errorf("p1 BySource counts wrong: %+v", p1.BySource)
	}
	if p1.RemoteRuns != 3 || p1.RemoteAssets != 2 {
		t.Errorf("p1 remote totals wrong: runs=%d assets=%d", p1.RemoteRuns, p1.RemoteAssets)
	}
	if p1.RemoteByConclusion["符合"] != 2 || p1.RemoteByConclusion["不符合"] != 1 {
		t.Errorf("p1 remote conclusions wrong: %+v", p1.RemoteByConclusion)
	}
	if len(p1.RecentEvents) != 5 {
		t.Errorf("p1 recent events len = %d, want 5", len(p1.RecentEvents))
	}
	for _, ev := range p1.RecentEvents {
		if ev.ProjectID != "p1" {
			t.Errorf("recent events not filtered: %+v", ev)
		}
	}

	p2 := svc.Stats("p2")
	if p2.ToolCalls != 1 || p2.ToolErrors != 0 || p2.SanitizeEvents != 1 || p2.SanitizeItems != 1 {
		t.Errorf("p2 tool/sanitize wrong: %+v", p2)
	}
	if p2.SanitizeByRule[sensitive.RuleIDCard] != 1 || len(p2.SanitizeByRule) != 1 {
		t.Errorf("p2 sanitize rules wrong: %+v", p2.SanitizeByRule)
	}
	if p2.RemoteRuns != 1 || p2.RemoteAssets != 1 || p2.RemoteByConclusion["测评异常"] != 1 {
		t.Errorf("p2 remote wrong: %+v", p2)
	}
	if len(p2.ByTool) != 1 || p2.ByTool[0].Name != "list_assets" || p2.ByTool[0].AvgMs != 50 {
		t.Errorf("p2 ByTool wrong: %+v", p2.ByTool)
	}

	all := svc.Stats("")
	if all.ToolCalls != 4 || all.SanitizeEvents != 3 || all.RemoteRuns != 4 || all.RemoteAssets != 3 {
		t.Errorf("global stats wrong: %+v", all)
	}
}

func TestStatsRecentEventsCappedAt20(t *testing.T) {
	st := newTestStore(t)
	svc := New(st)
	for i := 0; i < 25; i++ {
		svc.RecordTool("tool_"+strings.Repeat("x", i%3), "p1", "s1", time.Duration(i)*time.Millisecond, false)
	}
	stats := svc.Stats("p1")
	if len(stats.RecentEvents) != 20 {
		t.Fatalf("RecentEvents len = %d, want 20", len(stats.RecentEvents))
	}
	if stats.ToolCalls != 25 {
		t.Fatalf("ToolCalls = %d, want 25", stats.ToolCalls)
	}
	// Newest event first; durations increase with i, so newest has 24ms.
	if stats.RecentEvents[0].DurationMs != 24 {
		t.Fatalf("newest event duration = %d, want 24", stats.RecentEvents[0].DurationMs)
	}
	if stats.RecentEvents[len(stats.RecentEvents)-1].DurationMs != 5 {
		t.Fatalf("oldest kept event duration = %d, want 5", stats.RecentEvents[len(stats.RecentEvents)-1].DurationMs)
	}
}

func TestWrapToolRecordsAndPreservesInterface(t *testing.T) {
	st := newTestStore(t)
	svc := New(st)
	inner := tool.Build(tool.Spec{
		Name:        "run_asset_assessment",
		Description: "desc",
		Prompt:      "prompt",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{"asset_id": map[string]any{"type": "string"}}},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return false },
		RawInput:    true,
		Run: func(ctx context.Context, in json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
			return tool.Text("ok"), nil
		},
	})
	wrapped := WrapTool(inner, svc, "p1", "s1")
	if wrapped.Name() != inner.Name() || wrapped.Description() != "desc" || wrapped.Prompt() != "prompt" {
		t.Fatal("wrapper did not delegate metadata")
	}
	if len(wrapped.InputSchema()) != 2 || !wrapped.IsReadOnly(nil) || wrapped.IsConcurrencySafe(nil) {
		t.Fatal("wrapper did not delegate schema/behavior")
	}
	if r, ok := wrapped.(interface{ AcceptsRawInput() bool }); !ok || !r.AcceptsRawInput() {
		t.Fatal("AcceptsRawInput not preserved")
	}

	res, err := wrapped.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || res.Content[0].Text != "ok" {
		t.Fatalf("unexpected call result: %+v %v", res, err)
	}
	events := svc.Events("p1", 0)
	if len(events) != 1 {
		t.Fatalf("expected 1 audit event, got %d", len(events))
	}
	ev := events[0]
	if ev.Type != "tool_call" || ev.Name != "run_asset_assessment" || ev.ProjectID != "p1" || ev.SessionID != "s1" || ev.Status != "ok" {
		t.Fatalf("unexpected audit event: %+v", ev)
	}
	if ev.Time.IsZero() || ev.DurationMs < 0 {
		t.Fatalf("invalid time/duration: %+v", ev)
	}
}

func TestWrapToolRecordsErrors(t *testing.T) {
	st := newTestStore(t)
	svc := New(st)

	errTool := tool.Build(tool.Spec{
		Name:   "fails",
		Schema: map[string]any{"type": "object"},
		Run: func(ctx context.Context, in json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
			return tool.Result{}, errors.New("boom")
		},
	})
	res, err := WrapTool(errTool, svc, "p1", "").Call(context.Background(), json.RawMessage(`{}`), nil)
	if err == nil || err.Error() != "boom" || res.IsError {
		t.Fatalf("error not propagated: res=%+v err=%v", res, err)
	}

	isErrTool := tool.Build(tool.Spec{
		Name:   "returns_error_result",
		Schema: map[string]any{"type": "object"},
		Run: func(ctx context.Context, in json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
			return tool.Errorf("bad input"), nil
		},
	})
	if _, err := WrapTool(isErrTool, svc, "p1", "").Call(context.Background(), json.RawMessage(`{}`), nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	stats := svc.Stats("p1")
	if stats.ToolCalls != 2 || stats.ToolErrors != 2 {
		t.Fatalf("error events not recorded: %+v", stats)
	}
	if len(stats.ByTool) != 2 {
		t.Fatalf("wrong ByTool: %+v", stats.ByTool)
	}
	for _, tc := range stats.ByTool {
		if tc.Errors != 1 {
			t.Fatalf("tool %s errors = %d, want 1", tc.Name, tc.Errors)
		}
	}
}

func TestWrapToolPlainAndNil(t *testing.T) {
	st := newTestStore(t)
	svc := New(st)
	plain := tool.Build(tool.Spec{
		Name:   "plain",
		Schema: map[string]any{"type": "object"},
		Run: func(ctx context.Context, in json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
			return tool.Text("ok"), nil
		},
	})
	wrapped := WrapTool(plain, svc, "", "")
	if r, ok := wrapped.(interface{ AcceptsRawInput() bool }); ok && r.AcceptsRawInput() {
		t.Fatal("plain tool should report AcceptsRawInput=false")
	}
	if WrapTool(nil, svc, "", "") != nil {
		t.Fatal("wrapping nil tool should return nil")
	}
	// Nil service must not panic.
	nilSvcWrapped := WrapTool(plain, nil, "", "")
	if _, err := nilSvcWrapped.Call(context.Background(), json.RawMessage(`{}`), nil); err != nil {
		t.Fatalf("call with nil service failed: %v", err)
	}
}
