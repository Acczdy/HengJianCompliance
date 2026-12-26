package mcphost

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/store"
)

func TestHostMCPToolsRespectCallerScope(t *testing.T) {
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
		{ID: "a-admin", ProjectID: "p-admin", Name: "admin-host", Host: "127.0.0.1", Port: 22, OS: "linux", AssetType: "server", Enabled: true},
		{ID: "a-user", ProjectID: "p-user", Name: "user-host", Host: "127.0.0.1", Port: 22, OS: "linux", AssetType: "server", Enabled: true},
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
	out := call("list_host_assets", map[string]any{})
	if strings.Contains(out, "a-admin") || !strings.Contains(out, "a-user") {
		t.Fatalf("scoped list_host_assets wrong: %s", out)
	}
	if out := call("host_get_system_info", map[string]any{"asset_id": "a-admin"}); !strings.Contains(out, "未找到资产") {
		t.Fatalf("cross-tenant host access not blocked: %s", out)
	}
	if out := call("test_host_connection", map[string]any{"asset_id": "a-admin"}); !strings.Contains(out, "未找到资产") {
		t.Fatalf("cross-tenant host connection test not blocked: %s", out)
	}
}
