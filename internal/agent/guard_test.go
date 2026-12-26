package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"

	"data-security-assessor/internal/audit"
	"data-security-assessor/internal/auth"
	"data-security-assessor/internal/mcpmanager"
	"data-security-assessor/internal/model"
	"data-security-assessor/internal/store"
)

func newGuardTestManager(t *testing.T, perms map[string][]string) (*Manager, *store.Store) {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := &Manager{store: st, audit: audit.New(st), active: map[string]*activeSession{}}
	m.SetAdminResolver(func(owner string) bool { return owner == "admin" })
	m.SetPermissionResolver(func(owner, key string) bool {
		for _, p := range perms[owner] {
			if p == key {
				return true
			}
		}
		return false
	})
	return m, st
}

func toolNames(list []tool.CoreTool) map[string]tool.CoreTool {
	out := map[string]tool.CoreTool{}
	for _, t := range list {
		out[t.Name()] = t
	}
	return out
}

func TestGuardBuiltinToolPermissions(t *testing.T) {
	perms := map[string][]string{
		"reviewer": {auth.PermProjects, auth.PermStandards, auth.PermEvidence, auth.PermAgents, auth.PermSkills, auth.PermAudit},
		"writer":   {auth.PermChat, auth.PermProjects, auth.PermEvidence, auth.PermAssess, auth.PermReports},
		"admin":    {},
	}
	m, _ := newGuardTestManager(t, perms)
	meta := &model.SessionMeta{ID: "sess-r", OwnerID: "reviewer", ProjectID: "p1"}

	reviewerTools := toolNames(m.guardBuiltinTools(m.buildTools(nil, model.ProviderConfig{}, "p1", "", "reviewer"), meta))
	for _, forbidden := range []string{
		"generate_assessment_record", "generate_standard_records", "save_assessment_record",
		"list_assessment_records", "get_assessment_record", "generate_project_report",
		"list_reports", "list_report_templates", "run_asset_assessment", "list_assets",
		"get_asset_check_catalog", "list_asset_runs", "get_asset_run",
	} {
		if _, ok := reviewerTools[forbidden]; ok {
			t.Errorf("reviewer should not receive tool %s", forbidden)
		}
	}
	for _, allowed := range []string{"list_projects", "list_standards", "list_evidence", "search_evidence", "get_evidence_document"} {
		if _, ok := reviewerTools[allowed]; !ok {
			t.Errorf("reviewer should keep read tool %s", allowed)
		}
	}

	writerTools := toolNames(m.guardBuiltinTools(m.buildTools(nil, model.ProviderConfig{}, "p1", "", "writer"), &model.SessionMeta{ID: "sess-w", OwnerID: "writer", ProjectID: "p1"}))
	if _, ok := writerTools["generate_assessment_record"]; !ok {
		t.Error("writer with assess should receive generate_assessment_record")
	}
	if _, ok := writerTools["generate_project_report"]; !ok {
		t.Error("writer with reports should receive generate_project_report")
	}
	if _, ok := writerTools["run_asset_assessment"]; ok {
		t.Error("writer without assets should not receive asset tools")
	}

	// Revoking a permission mid-session must deny the already-registered tool.
	projTool := reviewerTools["list_projects"]
	if projTool == nil {
		t.Fatal("list_projects missing")
	}
	if dec := projTool.CheckPermissions(context.Background(), json.RawMessage(`{}`), permission.Context{}); dec.Behavior != permission.Allow {
		t.Fatalf("allowed tool decision = %+v", dec)
	}
	perms["reviewer"] = []string{auth.PermStandards, auth.PermEvidence}
	dec := projTool.CheckPermissions(context.Background(), json.RawMessage(`{}`), permission.Context{})
	if dec.Behavior != permission.Deny {
		t.Fatalf("revoked permission should deny, got %+v", dec)
	}
	res, _ := projTool.Call(context.Background(), json.RawMessage(`{}`), nil)
	if !res.IsError || !strings.Contains(res.Flatten(), "无权") {
		t.Fatalf("revoked tool call should error, got %+v", res)
	}

	// Legacy ownerless sessions keep full access; admin also passes.
	legacy := toolNames(m.guardBuiltinTools(m.buildTools(nil, model.ProviderConfig{}, "", "", ""), &model.SessionMeta{ID: "sess-legacy"}))
	if _, ok := legacy["generate_assessment_record"]; !ok {
		t.Error("ownerless legacy session should keep tools")
	}
	admin := toolNames(m.guardBuiltinTools(m.buildTools(nil, model.ProviderConfig{}, "", "", "admin"), &model.SessionMeta{ID: "sess-admin", OwnerID: "admin"}))
	if _, ok := admin["generate_project_report"]; !ok {
		t.Error("admin should receive all tools")
	}
}

func TestGuardMCPToolsPermissionAndCallerInjection(t *testing.T) {
	perms := map[string][]string{
		"assessor": {auth.PermChat, auth.PermAssets, auth.PermMCP},
		"reviewer": {auth.PermProjects},
		"admin":    {},
	}
	m, _ := newGuardTestManager(t, perms)
	var captured string
	fake := tool.Build(tool.Spec{
		Name: "mcp__host__host_get_system_info",
		Schema: map[string]any{"type": "object", "properties": map[string]any{
			"asset_id": map[string]any{"type": "string"},
		}},
		ReadOnly: func(json.RawMessage) bool { return true },
		Run: func(_ context.Context, in json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			captured = string(in)
			return tool.Text("ok"), nil
		},
	})
	raw := []mcpmanager.AgentTool{{Tool: fake, Server: "host", Builtin: true}}

	if got := m.guardMCPTools(raw, &model.SessionMeta{ID: "s-r", OwnerID: "reviewer"}); len(got) != 0 {
		t.Fatalf("reviewer without mcp should receive no MCP tools, got %d", len(got))
	}

	got := m.guardMCPTools(raw, &model.SessionMeta{ID: "s-a", OwnerID: "assessor", ProjectID: "p1"})
	if len(got) != 1 {
		t.Fatalf("assessor with mcp+assets should receive MCP tool, got %d", len(got))
	}
	input := `{"asset_id":"asset-1","_caller":{"username":"admin","admin":true}}`
	if _, err := got[0].Call(context.Background(), json.RawMessage(input), nil); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(captured, `"admin":true`) || !strings.Contains(captured, `"username":"assessor"`) {
		t.Fatalf("caller context not overwritten: %s", captured)
	}
	if !strings.Contains(captured, `"asset_id":"asset-1"`) {
		t.Fatalf("original args lost: %s", captured)
	}

	// A user with mcp but no assets must not reach host/database tools.
	perms["assessor"] = []string{auth.PermChat, auth.PermMCP}
	if got := m.guardMCPTools(raw, &model.SessionMeta{ID: "s-a2", OwnerID: "assessor"}); len(got) != 0 {
		t.Fatalf("mcp without assets should hide host tools, got %d", len(got))
	}
}
