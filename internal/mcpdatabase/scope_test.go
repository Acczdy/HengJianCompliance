package mcpdatabase

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/store"
)

func TestDatabaseMCPToolsRespectCallerScope(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []model.Project{
		{ID: "p-admin", Name: "Admin", OwnerID: "admin"},
		{ID: "p-user", Name: "User", OwnerID: "assessor1"},
	} {
		p := p
		if err := st.SaveProject(&p); err != nil {
			t.Fatal(err)
		}
	}
	for _, a := range []model.Asset{
		{ID: "a-admin", ProjectID: "p-admin", Name: "admin-db", Host: "127.0.0.1", Port: 3306, OS: "linux", AssetType: "database", DBType: "mysql", Enabled: true},
		{ID: "a-user", ProjectID: "p-user", Name: "user-db", Host: "127.0.0.1", Port: 3306, OS: "linux", AssetType: "database", DBType: "mysql", Enabled: true},
	} {
		a := a
		if err := st.SaveAsset(&a); err != nil {
			t.Fatal(err)
		}
	}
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
	out := call("list_database_assets", map[string]any{})
	if strings.Contains(out, "a-admin") || !strings.Contains(out, "a-user") {
		t.Fatalf("scoped list_database_assets wrong: %s", out)
	}
	if out := call("get_database_info", map[string]any{"asset_id": "a-admin"}); !strings.Contains(out, "未找到资产") {
		t.Fatalf("cross-tenant database info not blocked: %s", out)
	}
	if out := call("test_database_connection", map[string]any{"asset_id": "a-admin"}); !strings.Contains(out, "未找到资产") {
		t.Fatalf("cross-tenant database connection test not blocked: %s", out)
	}
}
