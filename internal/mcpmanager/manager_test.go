package mcpmanager

import (
	"testing"

	"data-security-assessor/internal/store"
)

func TestEnsureBuiltinDatabaseServer(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := EnsureBuiltinDatabaseServer(st, "/app/data-assess", "/app/data"); err != nil {
		t.Fatal(err)
	}
	list, err := st.ListMCP()
	if err != nil || len(list) != 1 {
		t.Fatalf("list after seed: %+v err=%v", list, err)
	}
	cfg := list[0]
	if cfg.ID != BuiltinDatabaseServerID || !cfg.Builtin || cfg.Name != "database" || !cfg.Enabled || cfg.Command != "/app/data-assess" || len(cfg.Args) != 2 || cfg.Args[0] != "-mcp=database" || cfg.Args[1] != "-data=/app/data" {
		t.Fatalf("builtin config wrong: %+v", cfg)
	}
	// Disabled state is preserved across restarts while command/args are refreshed.
	cfg.Enabled = false
	if err := st.SaveMCP(&cfg); err != nil {
		t.Fatal(err)
	}
	if err := EnsureBuiltinDatabaseServer(st, "/new/data-assess", "/new/data"); err != nil {
		t.Fatal(err)
	}
	list, _ = st.ListMCP()
	cfg = list[0]
	if cfg.Enabled || cfg.Command != "/new/data-assess" || cfg.Args[1] != "-data=/new/data" {
		t.Fatalf("builtin config update wrong: %+v", cfg)
	}
}
