package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"data-security-assessor/internal/audit"
	"data-security-assessor/internal/gateway"
	"data-security-assessor/internal/model"
	"data-security-assessor/internal/sensitive"
	"data-security-assessor/internal/store"
)

func newSensitiveAPIServer(t *testing.T) (*Server, *store.Store) {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{store: st, mux: http.NewServeMux()}
	s.routes()
	return s, st
}

func TestSensitiveRulesCustomCRUDAndMasking(t *testing.T) {
	s, st := newSensitiveAPIServer(t)

	// Initial list has built-ins.
	code, raw := doAPI(t, s, "GET", "/api/sensitive/rules", nil)
	if code != http.StatusOK || !strings.Contains(string(raw), `"builtin":true`) {
		t.Fatalf("list rules: %d %s", code, raw)
	}

	// Create custom regex rule.
	code, raw = doAPI(t, s, "POST", "/api/sensitive/rules", map[string]any{
		"name": "内部员工编号", "description": "隐藏内部工号", "example": "EMP-20260001",
		"pattern": `\bEMP-\d{6,}\b`, "replacement": "[工号已脱敏]",
	})
	if code != http.StatusOK {
		t.Fatalf("create custom rule: %d %s", code, raw)
	}
	var created struct {
		Rule  model.SensitiveRule   `json:"rule"`
		Rules []model.SensitiveRule `json:"rules"`
	}
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatal(err)
	}
	if created.Rule.ID == "" || created.Rule.Builtin || created.Rule.Pattern == "" {
		t.Fatalf("created rule wrong: %+v", created.Rule)
	}
	id := created.Rule.ID

	// Preview uses custom rule and returns sample content.
	code, raw = doAPI(t, s, "POST", "/api/sensitive/preview", map[string]any{
		"text": "员工 EMP-20260001 的账号", "rule_ids": []string{id},
	})
	if code != http.StatusOK || !strings.Contains(string(raw), "[工号已脱敏]") || !strings.Contains(string(raw), "EMP-20260001") {
		t.Fatalf("preview custom rule: %d %s", code, raw)
	}

	// Policy resolution includes the custom rule and applies it.
	cfg, _ := st.GetConfig()
	policy := gateway.ResolvePolicy(st, cfg, "")
	if len(policy.CustomRules) != 1 || policy.CustomRules[0].ID != id {
		t.Fatalf("policy missing custom rule: %+v", policy.CustomRules)
	}
	masked, stats := sensitive.MaskTextWithPolicy("员工 EMP-20260001，手机 13800138000", policy)
	if !strings.Contains(masked, "[工号已脱敏]") || !strings.Contains(masked, "138****8000") {
		t.Fatalf("masked = %q", masked)
	}
	if stats.Custom[id] != 1 || stats.Total() < 2 || len(stats.Samples[id]) == 0 {
		t.Fatalf("stats = %+v", stats)
	}

	// Invalid regex rejected.
	if code, _ := doAPI(t, s, "POST", "/api/sensitive/rules", map[string]any{
		"name": "坏规则", "pattern": "(",
	}); code != http.StatusBadRequest {
		t.Fatalf("invalid regex code = %d", code)
	}

	// Update custom rule.
	code, raw = doAPI(t, s, "PUT", "/api/sensitive/rules/"+id, map[string]any{
		"name": "内部员工编号（改）", "description": "已更新", "example": "EMP-20260002",
		"pattern": `\bEMP-\d{4,}\b`, "replacement": "[STAFF]",
	})
	if code != http.StatusOK || !strings.Contains(string(raw), "内部员工编号（改）") || !strings.Contains(string(raw), "[STAFF]") {
		t.Fatalf("update custom rule: %d %s", code, raw)
	}

	// Built-in metadata override (name/description) keeps engine matching.
	code, raw = doAPI(t, s, "PUT", "/api/sensitive/rules/mobile", map[string]any{
		"name": "手机号码（自定义名称）", "description": "移动电话", "example": "13800138000",
	})
	if code != http.StatusOK || !strings.Contains(string(raw), "已定制") && !strings.Contains(string(raw), "手机号码（自定义名称）") {
		t.Fatalf("update builtin metadata: %d %s", code, raw)
	}

	// Delete built-in hides it from catalog and masks nothing for that rule.
	code, raw = doAPI(t, s, "DELETE", "/api/sensitive/rules/ip_address", nil)
	if code != http.StatusOK || strings.Contains(string(raw), `"id":"ip_address"`) {
		t.Fatalf("delete builtin: %d %s", code, raw)
	}
	cfg, _ = st.GetConfig()
	policy = gateway.ResolvePolicy(st, cfg, "")
	masked, _ = sensitive.MaskTextWithPolicy("host 10.0.0.5", policy)
	if !strings.Contains(masked, "10.0.0.5") {
		t.Fatalf("hidden builtin still masked: %q", masked)
	}
	// Restore built-ins brings ip_address back.
	code, raw = doAPI(t, s, "POST", "/api/sensitive/rules/restore", nil)
	if code != http.StatusOK || !strings.Contains(string(raw), `"id":"ip_address"`) {
		t.Fatalf("restore builtins: %d %s", code, raw)
	}

	// Delete custom rule removes it and its config references.
	code, raw = doAPI(t, s, "DELETE", "/api/sensitive/rules/"+id, nil)
	if code != http.StatusOK || strings.Contains(string(raw), id) {
		t.Fatalf("delete custom rule: %d %s", code, raw)
	}
	cfg, _ = st.GetConfig()
	if containsString(cfg.SensitiveRuleIDs, id) {
		t.Fatalf("deleted rule still in config: %v", cfg.SensitiveRuleIDs)
	}
}

func TestAuditStatsExposeRecentSanitizeSamples(t *testing.T) {
	s, st := newSensitiveAPIServer(t)
	svc := audit.New(st)
	masked, stats := sensitive.MaskTextWithStats("password=SuperSecret123 phone 13800138000")
	if !strings.Contains(masked, sensitive.MaskToken) || stats.Total() == 0 {
		t.Fatalf("mask failed: %q %+v", masked, stats)
	}
	svc.RecordSanitize("llm_request", "", "sess-1", stats)
	code, raw := doAPI(t, s, "GET", "/api/audit/stats", nil)
	if code != http.StatusOK {
		t.Fatalf("audit stats: %d %s", code, raw)
	}
	var resp model.AuditStats
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.RecentSanitize) != 1 {
		t.Fatalf("recent_sanitize = %+v", resp.RecentSanitize)
	}
	ev := resp.RecentSanitize[0]
	if len(ev.Samples) == 0 {
		t.Fatalf("audit samples missing: %+v", ev)
	}
	joined, _ := json.Marshal(ev.Samples)
	if !strings.Contains(string(joined), "13800138000") && !strings.Contains(string(joined), "password") {
		t.Fatalf("audit sample content missing: %s", joined)
	}
	// Raw credential secret must still not be in samples.
	if strings.Contains(string(joined), "SuperSecret123") {
		t.Fatalf("raw secret leaked in audit samples: %s", joined)
	}
}
