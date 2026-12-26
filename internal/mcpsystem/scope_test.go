package mcpsystem

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/store"
)

func seedScopeStore(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	projects := []model.Project{
		{ID: "p-admin", Name: "Admin 项目", OwnerID: "admin"},
		{ID: "p-user", Name: "Assessor 项目", OwnerID: "assessor1"},
		{ID: "p-shared", Name: "共享项目", OwnerID: "admin", SharedWith: []string{"assessor1"}},
	}
	for i := range projects {
		if err := st.SaveProject(&projects[i]); err != nil {
			t.Fatal(err)
		}
	}
	assets := []model.Asset{
		{ID: "a-admin", ProjectID: "p-admin", Name: "admin-host", Host: "10.0.0.1", Port: 22, OS: "linux", AssetType: "server", Enabled: true},
		{ID: "a-user", ProjectID: "p-user", Name: "assessor-host", Host: "10.0.0.2", Port: 22, OS: "linux", AssetType: "server", Enabled: true},
		{ID: "a-shared", ProjectID: "p-shared", Name: "shared-host", Host: "10.0.0.3", Port: 22, OS: "linux", AssetType: "server", Enabled: true},
	}
	for i := range assets {
		if err := st.SaveAsset(&assets[i]); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestSystemMCPToolsRespectCallerScope(t *testing.T) {
	dir := seedScopeStore(t)
	srv, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	call := func(name string, args map[string]any) string {
		args["_caller"] = map[string]any{"username": "assessor1"}
		raw, _ := json.Marshal(args)
		text, _ := srv.callTool(context.Background(), name, raw)
		return text
	}
	out := call("list_all_assets", map[string]any{})
	if strings.Contains(out, "a-admin") || !strings.Contains(out, "a-user") || !strings.Contains(out, "a-shared") {
		t.Fatalf("scoped list_all_assets wrong: %s", out)
	}
	if out := call("get_asset_summary", map[string]any{"asset_id": "a-admin"}); !strings.Contains(out, "未找到资产") {
		t.Fatalf("cross-tenant asset summary leaked: %s", out)
	}
	if out := call("get_project_coverage", map[string]any{"project_id": "p-admin"}); !strings.Contains(out, "未找到项目") {
		t.Fatalf("cross-tenant coverage leaked: %s", out)
	}
	overview := call("system_get_overview", map[string]any{})
	var ov map[string]any
	if err := json.Unmarshal([]byte(overview), &ov); err != nil {
		t.Fatalf("overview json: %v %s", err, overview)
	}
	if ov["projects"].(float64) != 2 || ov["assets"].(float64) != 2 {
		t.Fatalf("overview not scoped: %s", overview)
	}
	if _, exists := ov["data_dir"]; exists {
		t.Fatalf("non-admin overview should not expose data_dir: %s", overview)
	}

	// Admin sees everything.
	raw, _ := json.Marshal(map[string]any{
		"system_get_overview": map[string]any{},
		"_caller":             map[string]any{"username": "admin", "admin": true},
	})
	adminOverview, _ := srv.callTool(context.Background(), "system_get_overview", raw)
	if !strings.Contains(adminOverview, `"projects": 3`) || !strings.Contains(adminOverview, `"assets": 3`) {
		t.Fatalf("admin overview wrong: %s", adminOverview)
	}
}
