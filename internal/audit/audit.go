// Package audit records tool calls and sanitize operations and aggregates
// them for the settings/audit dashboard.
package audit

import (
	"sort"
	"strings"
	"time"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/sensitive"
	"data-security-assessor/internal/store"
)

// Service records and aggregates audit events on top of the store.
type Service struct {
	st *store.Store
}

// New creates an audit service backed by the given store.
func New(st *store.Store) *Service {
	return &Service{st: st}
}

// RecordTool records a completed tool call.
func (s *Service) RecordTool(name, projectID, sessionID string, d time.Duration, isErr bool) {
	if s == nil || s.st == nil {
		return
	}
	status := "ok"
	if isErr {
		status = "error"
	}
	ms := d.Milliseconds()
	if ms < 0 {
		ms = 0
	}
	ev := &model.AuditEvent{
		Type:       "tool_call",
		Time:       time.Now(),
		ProjectID:  projectID,
		SessionID:  sessionID,
		Name:       name,
		Status:     status,
		DurationMs: ms,
	}
	_ = s.st.SaveAuditEvent(ev)
}

// RecordSanitize records a sanitize operation. Events with no masked items are
// skipped so the audit log only reflects actual transformations.
func (s *Service) RecordSanitize(source, projectID, sessionID string, st sensitive.Stats) {
	if s == nil || s.st == nil || st.Total() == 0 {
		return
	}
	ev := &model.AuditEvent{
		Type:      "sanitize",
		Time:      time.Now(),
		ProjectID: projectID,
		SessionID: sessionID,
		Source:    source,
		Items:     st.Total(),
		Rules:     st.RuleCounts(),
		Samples:   sensitive.CloneSamples(st.Samples),
	}
	_ = s.st.SaveAuditEvent(ev)
}

// VerifyIntegrity validates the persisted audit hash chain.
func (s *Service) VerifyIntegrity() (model.AuditIntegrity, error) {
	if s == nil || s.st == nil {
		return model.AuditIntegrity{Valid: true, Message: "审计存储未初始化", VerifiedAt: time.Now()}, nil
	}
	return s.st.VerifyAuditChain()
}

// Events returns audit events (newest first), optionally filtered by project
// ID, limited to at most limit entries when limit > 0.
func (s *Service) Events(projectID string, limit int) []model.AuditEvent {
	out := []model.AuditEvent{}
	if s == nil || s.st == nil {
		return out
	}
	all, err := s.st.ListAuditEvents()
	if err != nil {
		return out
	}
	projectID = strings.TrimSpace(projectID)
	out = make([]model.AuditEvent, 0, len(all))
	for i := len(all) - 1; i >= 0; i-- {
		ev := all[i]
		if projectID != "" && ev.ProjectID != projectID {
			continue
		}
		out = append(out, ev)
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

type nameAgg struct {
	count   int
	errors  int
	totalMs int64
}

// Stats aggregates audit events (and remote asset runs) into the dashboard
// summary. Map and slice fields are always non-nil.
func (s *Service) Stats(projectID string) model.AuditStats {
	out := emptyStats()
	if s == nil || s.st == nil {
		return out
	}
	projectID = strings.TrimSpace(projectID)
	events, _ := s.st.ListAuditEvents()
	runs, _ := s.st.ListAssetRuns()
	if projectID != "" {
		filteredEvents := make([]model.AuditEvent, 0, len(events))
		for _, ev := range events {
			if ev.ProjectID == projectID {
				filteredEvents = append(filteredEvents, ev)
			}
		}
		filteredRuns := make([]model.AssetCheckRun, 0, len(runs))
		for _, r := range runs {
			if r.ProjectID == projectID {
				filteredRuns = append(filteredRuns, r)
			}
		}
		events, runs = filteredEvents, filteredRuns
	}
	return AggregateStats(events, runs)
}

func emptyStats() model.AuditStats {
	return model.AuditStats{
		SanitizeByRule:     map[string]int{},
		ByTool:             []model.AuditNameCount{},
		BySource:           []model.AuditNameCount{},
		RemoteByConclusion: map[string]int{},
		RecentEvents:       []model.AuditEvent{},
		RecentSanitize:     []model.AuditEvent{},
	}
}

// AggregateStats computes the audit summary from already-filtered events
// (chronological) and runs.
func AggregateStats(events []model.AuditEvent, runs []model.AssetCheckRun) model.AuditStats {
	out := emptyStats()
	byTool := map[string]*nameAgg{}
	bySource := map[string]*nameAgg{}
	var toolTotalMs int64

	for _, ev := range events {
		switch ev.Type {
		case "tool_call":
			out.ToolCalls++
			toolTotalMs += ev.DurationMs
			name := ev.Name
			if name == "" {
				name = "unknown"
			}
			agg := byTool[name]
			if agg == nil {
				agg = &nameAgg{}
				byTool[name] = agg
			}
			agg.count++
			agg.totalMs += ev.DurationMs
			if isErrorStatus(ev.Status) {
				out.ToolErrors++
				agg.errors++
			}
		case "sanitize":
			out.SanitizeEvents++
			items := ev.Items
			if items == 0 {
				for _, n := range ev.Rules {
					if n > 0 {
						items += n
					}
				}
			}
			out.SanitizeItems += items
			for rule, n := range ev.Rules {
				if rule == "" || n <= 0 {
					continue
				}
				out.SanitizeByRule[rule] += n
			}
			source := ev.Source
			if source == "" {
				source = "unknown"
			}
			agg := bySource[source]
			if agg == nil {
				agg = &nameAgg{}
				bySource[source] = agg
			}
			agg.count++
		}
	}
	if out.ToolCalls > 0 {
		out.ToolAvgMs = float64(toolTotalMs) / float64(out.ToolCalls)
	}
	out.ByTool = buildNameCounts(byTool)
	out.BySource = buildNameCounts(bySource)

	seenAssets := map[string]bool{}
	for _, r := range runs {
		out.RemoteRuns++
		if r.AssetID != "" {
			seenAssets[r.AssetID] = true
		}
		if c := strings.TrimSpace(r.Conclusion); c != "" {
			out.RemoteByConclusion[c]++
		}
	}
	out.RemoteAssets = len(seenAssets)
	for i := len(events) - 1; i >= 0 && len(out.RecentEvents) < 20; i-- {
		out.RecentEvents = append(out.RecentEvents, events[i])
	}
	for i := len(events) - 1; i >= 0 && len(out.RecentSanitize) < 20; i-- {
		if events[i].Type == "sanitize" {
			out.RecentSanitize = append(out.RecentSanitize, events[i])
		}
	}
	return out
}

func isErrorStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "error", "failed", "fail", "err":
		return true
	default:
		return false
	}
}

func buildNameCounts(m map[string]*nameAgg) []model.AuditNameCount {
	out := make([]model.AuditNameCount, 0, len(m))
	for name, agg := range m {
		item := model.AuditNameCount{Name: name, Count: agg.count, Errors: agg.errors}
		if agg.count > 0 && agg.totalMs > 0 {
			item.AvgMs = float64(agg.totalMs) / float64(agg.count)
		}
		out = append(out, item)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	return out
}
