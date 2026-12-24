package mcpdatabase

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"data-security-assessor/internal/asset"
	"data-security-assessor/internal/model"
	"data-security-assessor/internal/retrieval"
	"data-security-assessor/internal/store"
)

func newTestServer(t *testing.T) (*Server, *store.Store) {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return &Server{st: st, assets: asset.New(st, retrieval.New(st))}, st
}

func TestDatabaseMCPToolsListAndAssetScope(t *testing.T) {
	srv, st := newTestServer(t)
	p := &model.Project{ID: "proj-mcp-db", Name: "数据库项目"}
	if err := st.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveAsset(&model.Asset{
		ID: "asset-db-1", ProjectID: p.ID, Name: "mysql-01", Host: "10.0.0.5", Port: 3306,
		OS: "linux", AssetType: "database", DBType: "mysql", Username: "root", Password: "McpSecret!", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveAsset(&model.Asset{
		ID: "asset-host-1", ProjectID: p.ID, Name: "web-01", Host: "10.0.0.6", Port: 22,
		OS: "linux", AssetType: "server", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	text, isErr := srv.callTool(context.Background(), "list_database_assets", json.RawMessage(`{"project_id":"proj-mcp-db"}`))
	if isErr || !strings.Contains(text, "asset-db-1") || strings.Contains(text, "asset-host-1") {
		t.Fatalf("list_database_assets wrong: err=%v text=%s", isErr, text)
	}
	if strings.Contains(text, "McpSecret!") || strings.Contains(text, "10.0.0.5") || strings.Contains(text, "root") {
		t.Fatalf("list_database_assets leaked sensitive fields: %s", text)
	}
	if _, isErr := srv.callTool(context.Background(), "get_database_info", json.RawMessage(`{"asset_id":"asset-host-1"}`)); !isErr {
		t.Fatalf("non-database asset should be rejected")
	}
	if text, isErr := srv.callTool(context.Background(), "list_database_checks", json.RawMessage(`{"db_type":"postgresql"}`)); isErr || !strings.Contains(text, "postgres_tls") {
		t.Fatalf("list_database_checks wrong: err=%v text=%s", isErr, text)
	}
	if text, isErr := srv.callTool(context.Background(), "list_database_checks", json.RawMessage(`{"db_type":"sqlite"}`)); !isErr || !strings.Contains(text, "不支持") {
		t.Fatalf("unsupported db_type should error: err=%v text=%s", isErr, text)
	}
}

func TestDatabaseMCPProtocol(t *testing.T) {
	srv, _ := newTestServer(t)
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_database_checks","arguments":{"db_type":"redis"}}}`,
	}, "\n") + "\n"
	var out strings.Builder
	if err := srv.Serve(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("responses = %d: %s", len(lines), out.String())
	}
	if !strings.Contains(lines[0], "hengjian-database-tools") {
		t.Errorf("initialize response = %s", lines[0])
	}
	if !strings.Contains(lines[1], "list_database_assets") || !strings.Contains(lines[1], "check_database_security") {
		t.Errorf("tools/list missing tools: %s", lines[1])
	}
	if !strings.Contains(lines[2], "redis_auth") {
		t.Errorf("tools/call response = %s", lines[2])
	}
}
