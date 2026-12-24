package api

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"data-security-assessor/internal/agent"
	"data-security-assessor/internal/asset"
	"data-security-assessor/internal/mcpmanager"
	"data-security-assessor/internal/model"
	"data-security-assessor/internal/retrieval"
	"data-security-assessor/internal/skills"
	"data-security-assessor/internal/store"
)

func newAgentAPIServer(t *testing.T) (*Server, *store.Store) {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sk, err := skills.New("../../skills", st.UserSkillsDir())
	if err != nil {
		t.Fatalf("init skills: %v", err)
	}
	ag := agent.New(st, retrieval.New(st), nil, nil, nil, nil, nil, nil)
	s := &Server{
		store:  st,
		agent:  ag,
		asset:  asset.New(st, retrieval.New(st)),
		skills: sk,
		mcp:    mcpmanager.New(st),
		mux:    http.NewServeMux(),
	}
	s.routes()
	return s, st
}

func TestAgentsAPICRUD(t *testing.T) {
	s, st := newAgentAPIServer(t)

	// Built-in list.
	code, raw := doAPI(t, s, "GET", "/api/agents", nil)
	if code != http.StatusOK {
		t.Fatalf("list agents code = %d body=%s", code, raw)
	}
	var listed struct {
		Agents []model.AgentProfile `json:"agents"`
	}
	if err := json.Unmarshal(raw, &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Agents) != 7 || listed.Agents[0].ID != "general" || !listed.Agents[0].Builtin {
		t.Fatalf("builtin agents wrong: %+v", listed.Agents)
	}

	// Create custom via wrapped payload.
	code, raw = doAPI(t, s, "POST", "/api/agents", map[string]any{
		"agent": map[string]any{
			"name":           "自定义核查智能体",
			"description":    "用于测试",
			"role_prompt":    "按证据核查",
			"skill_ids":      []string{"evidence-mapping"},
			"mcp_servers":    []string{"demo"},
			"standard_types": []string{"国家标准"},
			"quick_prompts":  []string{"开始核查"},
		},
	})
	if code != http.StatusOK {
		t.Fatalf("create agent code = %d body=%s", code, raw)
	}
	var created struct {
		Agent model.AgentProfile `json:"agent"`
	}
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(created.Agent.ID, "agent-") || created.Agent.Name != "自定义核查智能体" || created.Agent.Builtin {
		t.Fatalf("created agent wrong: %+v", created.Agent)
	}
	if _, err := os.Stat(filepath.Join(st.Dir(), "agents.json")); err != nil {
		t.Fatalf("agents.json not persisted: %v", err)
	}
	// Empty name rejected.
	if code, _ := doAPI(t, s, "POST", "/api/agents", map[string]any{"agent": map[string]any{"name": "  "}}); code != http.StatusBadRequest {
		t.Fatalf("empty name create code = %d", code)
	}

	// Update custom via direct payload.
	code, raw = doAPI(t, s, "PUT", "/api/agents/"+created.Agent.ID, map[string]any{
		"name":        "自定义核查智能体 2",
		"role_prompt": "更新后的角色要求",
		"skill_ids":   []string{"report-writing"},
	})
	if code != http.StatusOK {
		t.Fatalf("update agent code = %d body=%s", code, raw)
	}
	var updated struct {
		Agent model.AgentProfile `json:"agent"`
	}
	if err := json.Unmarshal(raw, &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Agent.ID != created.Agent.ID || updated.Agent.Name != "自定义核查智能体 2" || updated.Agent.RolePrompt != "更新后的角色要求" {
		t.Fatalf("updated agent wrong: %+v", updated.Agent)
	}
	// Builtin can be overridden and reset.
	if code, raw = doAPI(t, s, "PUT", "/api/agents/general", map[string]any{"name": "改名"}); code != http.StatusOK || !strings.Contains(string(raw), `"overridden":true`) {
		t.Fatalf("update builtin code=%d body=%s", code, raw)
	}
	if code, raw = doAPI(t, s, "DELETE", "/api/agents/general", nil); code != http.StatusOK {
		t.Fatalf("reset builtin override code=%d body=%s", code, raw)
	}
	if code, raw = doAPI(t, s, "DELETE", "/api/agents/djbh", nil); code != http.StatusBadRequest || !strings.Contains(string(raw), "内置") {
		t.Fatalf("delete builtin without override code=%d body=%s", code, raw)
	}
	// Updating a missing custom agent -> 404.
	if code, _ := doAPI(t, s, "PUT", "/api/agents/agent-missing", map[string]any{"name": "x"}); code != http.StatusNotFound {
		t.Fatalf("update missing code = %d", code)
	}

	// Listed with custom included.
	code, raw = doAPI(t, s, "GET", "/api/agents", nil)
	if code != http.StatusOK || !strings.Contains(string(raw), created.Agent.ID) {
		t.Fatalf("list after create code=%d body=%s", code, raw)
	}

	// Delete custom.
	code, raw = doAPI(t, s, "DELETE", "/api/agents/"+created.Agent.ID, nil)
	if code != http.StatusOK || !strings.Contains(string(raw), `"ok":true`) {
		t.Fatalf("delete custom code=%d body=%s", code, raw)
	}
	if code, _ = doAPI(t, s, "DELETE", "/api/agents/"+created.Agent.ID, nil); code != http.StatusNotFound {
		t.Fatalf("delete missing code = %d", code)
	}
	code, raw = doAPI(t, s, "GET", "/api/agents", nil)
	if code != http.StatusOK || strings.Contains(string(raw), created.Agent.ID) {
		t.Fatalf("list after delete code=%d body=%s", code, raw)
	}
}

func TestSessionsAgentIDValidationAndResponse(t *testing.T) {
	s, st := newAgentAPIServer(t)

	// Defaults to general on create.
	code, raw := doAPI(t, s, "POST", "/api/sessions", map[string]any{"title": "默认会话"})
	if code != http.StatusOK {
		t.Fatalf("create default session code=%d body=%s", code, raw)
	}
	var created struct {
		Session model.SessionMeta  `json:"session"`
		Agent   model.AgentProfile `json:"agent"`
	}
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatal(err)
	}
	if created.Session.AgentID != "general" || created.Agent.ID != "general" || !created.Agent.Builtin {
		t.Fatalf("default session agent wrong: session=%+v agent=%+v", created.Session, created.Agent)
	}
	stored, err := st.GetSession(created.Session.ID)
	if err != nil || stored.AgentID != "general" {
		t.Fatalf("stored session agent wrong: %+v err=%v", stored, err)
	}

	// Explicit agent.
	code, raw = doAPI(t, s, "POST", "/api/sessions", map[string]any{"title": "等保会话", "agent_id": "djbh"})
	if code != http.StatusOK {
		t.Fatalf("create djbh session code=%d body=%s", code, raw)
	}
	var djbhSess struct {
		Session model.SessionMeta  `json:"session"`
		Agent   model.AgentProfile `json:"agent"`
	}
	if err := json.Unmarshal(raw, &djbhSess); err != nil {
		t.Fatal(err)
	}
	if djbhSess.Session.AgentID != "djbh" || djbhSess.Agent.ID != "djbh" {
		t.Fatalf("djbh session wrong: %+v / %+v", djbhSess.Session, djbhSess.Agent)
	}
	// Invalid agent rejected.
	if code, raw = doAPI(t, s, "POST", "/api/sessions", map[string]any{"title": "坏会话", "agent_id": "nope"}); code != http.StatusBadRequest {
		t.Fatalf("create invalid agent code=%d body=%s", code, raw)
	}

	// GET session includes agent_id and agent object.
	code, raw = doAPI(t, s, "GET", "/api/sessions/"+djbhSess.Session.ID, nil)
	if code != http.StatusOK {
		t.Fatalf("get session code=%d body=%s", code, raw)
	}
	var got struct {
		Session model.SessionMeta  `json:"session"`
		AgentID string             `json:"agent_id"`
		Agent   model.AgentProfile `json:"agent"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Session.AgentID != "djbh" || got.AgentID != "djbh" || got.Agent.ID != "djbh" || got.Agent.Name == "" {
		t.Fatalf("get session agent response wrong: %+v", got)
	}

	// PATCH switches agent and validates.
	code, raw = doAPI(t, s, "PATCH", "/api/sessions/"+djbhSess.Session.ID, map[string]any{"agent_id": "report-writer"})
	if code != http.StatusOK {
		t.Fatalf("patch agent code=%d body=%s", code, raw)
	}
	var patched struct {
		Session model.SessionMeta  `json:"session"`
		AgentID string             `json:"agent_id"`
		Agent   model.AgentProfile `json:"agent"`
	}
	if err := json.Unmarshal(raw, &patched); err != nil {
		t.Fatal(err)
	}
	if patched.Session.AgentID != "report-writer" || patched.AgentID != "report-writer" || patched.Agent.ID != "report-writer" {
		t.Fatalf("patched session wrong: %+v", patched)
	}
	if code, raw = doAPI(t, s, "PATCH", "/api/sessions/"+djbhSess.Session.ID, map[string]any{"agent_id": "nope"}); code != http.StatusBadRequest {
		t.Fatalf("patch invalid agent code=%d body=%s", code, raw)
	}
	stored, _ = st.GetSession(djbhSess.Session.ID)
	if stored.AgentID != "report-writer" {
		t.Fatalf("invalid patch mutated agent: %+v", stored)
	}
	if code, raw = doAPI(t, s, "PATCH", "/api/sessions/"+djbhSess.Session.ID, map[string]any{"agent_id": ""}); code != http.StatusOK || !strings.Contains(string(raw), `"agent_id":"general"`) {
		t.Fatalf("patch empty agent should default general: code=%d body=%s", code, raw)
	}

	// Legacy session with empty agent_id resolves to general in GET.
	legacy := &model.SessionMeta{ID: "sess-legacy", Title: "旧会话"}
	if err := st.SaveSession(legacy); err != nil {
		t.Fatal(err)
	}
	code, raw = doAPI(t, s, "GET", "/api/sessions/"+legacy.ID, nil)
	if code != http.StatusOK {
		t.Fatalf("get legacy session code=%d body=%s", code, raw)
	}
	var legacyResp struct {
		AgentID string             `json:"agent_id"`
		Agent   model.AgentProfile `json:"agent"`
	}
	if err := json.Unmarshal(raw, &legacyResp); err != nil {
		t.Fatal(err)
	}
	if legacyResp.AgentID != "general" || legacyResp.Agent.ID != "general" {
		t.Fatalf("legacy session agent fallback wrong: %+v", legacyResp)
	}
}

func TestDashboardRouteAndReportWritingSkill(t *testing.T) {
	s, _ := newAgentAPIServer(t)
	code, raw := doAPI(t, s, "GET", "/api/dashboard", nil)
	if code != http.StatusOK {
		t.Fatalf("dashboard code=%d body=%s", code, raw)
	}
	var resp map[string]any
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"overview", "records_by_conclusion", "records_by_risk", "assets_by_status", "evidence_by_source", "projects", "recent_reports", "recent_audit", "activity"} {
		if _, ok := resp[key]; !ok {
			t.Fatalf("dashboard response missing %q: %s", key, raw)
		}
	}
	found := false
	for _, sk := range s.skills.List() {
		if sk.Name == "report-writing" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("report-writing skill not loaded: %+v", s.skills.List())
	}
}
