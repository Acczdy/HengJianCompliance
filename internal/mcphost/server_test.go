package mcphost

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

func newTestHostServer(t *testing.T) (*Server, *store.Store) {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return &Server{st: st, assets: nil}, st
}

func mustAssetService(st *store.Store) *asset.Service {
	return asset.New(st, retrieval.New(st))
}

func TestHostMCPToolsAndValidation(t *testing.T) {
	srv, st := newTestHostServer(t)
	srv.assets = mustAssetService(st)
	p := &model.Project{ID: "p-host-mcp", Name: "主机项目"}
	if err := st.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveAsset(&model.Asset{ID: "a-linux", ProjectID: p.ID, Name: "linux-01", Host: "10.0.0.8", Port: 22, OS: "linux", AssetType: "server", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveAsset(&model.Asset{ID: "a-db", ProjectID: p.ID, Name: "mysql-01", Host: "10.0.0.9", Port: 3306, OS: "linux", AssetType: "database", DBType: "mysql", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	text, isErr := srv.callTool(context.Background(), "list_host_assets", json.RawMessage(`{"project_id":"p-host-mcp"}`))
	if isErr || !strings.Contains(text, "a-linux") || strings.Contains(text, "a-db") || strings.Contains(text, "10.0.0.8") {
		t.Fatalf("list_host_assets wrong: err=%v text=%s", isErr, text)
	}
	if text, isErr := srv.callTool(context.Background(), "list_host_checks", json.RawMessage(`{"os":"linux"}`)); isErr || !strings.Contains(text, "linux_ssh_config") || !strings.Contains(text, "database") {
		t.Fatalf("list_host_checks wrong: err=%v text=%s", isErr, text)
	}
	if text, isErr := srv.callTool(context.Background(), "host_get_system_info", json.RawMessage(`{"asset_id":"a-db"}`)); !isErr || !strings.Contains(text, "数据库") {
		t.Fatalf("db asset via host MCP should be rejected: err=%v text=%s", isErr, text)
	}
	if text, isErr := srv.callTool(context.Background(), "host_check_security", json.RawMessage(`{"asset_id":"a-linux","groups":["not-a-group"]}`)); isErr || !strings.Contains(text, "未找到") {
		t.Fatalf("invalid group should return error text: err=%v text=%s", isErr, text)
	}
}

func TestHostMCPProtocol(t *testing.T) {
	srv, _ := newTestHostServer(t)
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_host_checks","arguments":{"os":"linux"}}}`,
	}, "\n") + "\n"
	var out strings.Builder
	if err := srv.Serve(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "hengjian-host-tools") || !strings.Contains(out.String(), "host_check_security") || !strings.Contains(out.String(), "linux_host_info") {
		t.Fatalf("mcp protocol response wrong: %s", out.String())
	}
}
