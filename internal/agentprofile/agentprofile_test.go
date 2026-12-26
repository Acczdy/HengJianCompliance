package agentprofile

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/store"
)

func testStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestBuiltinProfiles(t *testing.T) {
	st := testStore(t)
	svc := New(st)
	list := svc.List()
	if len(list) != 7 {
		t.Fatalf("builtin profiles = %d, want 7", len(list))
	}
	wantOrder := []string{"general", "djbh", "data-security", "legal-compliance", "data-governance", "report-writer", "asset-checker"}
	for i, id := range wantOrder {
		if list[i].ID != id || !list[i].Builtin {
			t.Fatalf("profile[%d] = %+v, want builtin id %s", i, list[i], id)
		}
		if list[i].Name == "" || list[i].Description == "" || list[i].RolePrompt == "" {
			t.Fatalf("profile %s missing basic fields: %+v", id, list[i])
		}
		if len(list[i].SkillIDs) == 0 || len(list[i].MCPServers) == 0 || len(list[i].StandardTypes) == 0 || len(list[i].QuickPrompts) == 0 {
			t.Fatalf("profile %s missing related config: %+v", id, list[i])
		}
	}

	general, err := svc.Get("")
	if err != nil || general.ID != "general" {
		t.Fatalf("Get(empty) = %+v, err=%v", general, err)
	}
	if len(general.SkillIDs) != 21 || len(general.StandardTypes) != 4 {
		t.Fatalf("general profile wrong: %+v", general)
	}
	if got := strings.Join(general.SkillIDs, ","); got != "data-security-assessment,djbh-assessment,data-security-law-compliance,cybersecurity-law-compliance,data-classification-grading,crypto-application-assessment,evidence-mapping,assessment-record-writing,report-generation,mcp-tools,assessment-preparation,onsite-assessment,rectification-retest,assessment-qa-review,data-export-assessment,pipl-compliance-assessment,pipl-impact-assessment,database-security-assessment,middleware-security-assessment,cloud-security-assessment,vulnerability-baseline-analysis" {
		t.Fatalf("general skills = %s", got)
	}
	legal, err := svc.Get("legal-compliance")
	if err != nil || !legal.Builtin || legal.Icon != "scale" || len(legal.SkillIDs) != 9 {
		t.Fatalf("legal-compliance profile wrong: %+v err=%v", legal, err)
	}
	gov, err := svc.Get("data-governance")
	if err != nil || !gov.Builtin || gov.Icon != "layers" || len(gov.SkillIDs) != 10 {
		t.Fatalf("data-governance profile wrong: %+v err=%v", gov, err)
	}
	reportWriter, err := svc.Get("report-writer")
	if err != nil || !reportWriter.Builtin {
		t.Fatalf("report-writer = %+v, err=%v", reportWriter, err)
	}
	if _, err := svc.Get("missing-agent"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get missing err = %v, want ErrNotFound", err)
	}
}

func TestCustomProfileCRUDAndPersistence(t *testing.T) {
	st := testStore(t)
	svc := New(st)

	created, err := svc.SaveCustom(model.AgentProfile{
		Name:          " 自定义智能体 ",
		Description:   "  自定义描述 ",
		RolePrompt:    " 自定义角色 ",
		SkillIDs:      []string{"evidence-mapping", "", "evidence-mapping", "djbh-assessment"},
		MCPServers:    []string{"demo"},
		StandardTypes: []string{"国家标准"},
		QuickPrompts:  []string{"开始评估"},
	})
	if err != nil {
		t.Fatalf("SaveCustom create: %v", err)
	}
	if !strings.HasPrefix(created.ID, "agent-") {
		t.Fatalf("created id = %q, want agent- prefix", created.ID)
	}
	if created.Builtin || created.Name != "自定义智能体" || created.Description != "自定义描述" || created.RolePrompt != "自定义角色" {
		t.Fatalf("created profile not normalized: %+v", created)
	}
	if len(created.SkillIDs) != 2 || created.CreatedAt.IsZero() || created.UpdatedAt.IsZero() {
		t.Fatalf("created profile slice/time wrong: %+v", created)
	}

	// Persisted to data/agents.json (0600) and visible to a fresh service.
	path := filepath.Join(st.Dir(), "agents.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("agents.json missing: %v", err)
	}
	var stored []model.AgentProfile
	if err := json.Unmarshal(raw, &stored); err != nil || len(stored) != 1 || stored[0].ID != created.ID {
		t.Fatalf("agents.json content wrong: err=%v data=%s", err, raw)
	}
	if info, err := os.Stat(path); err == nil && info.Mode().Perm() != 0o600 {
		t.Fatalf("agents.json mode = %o, want 600", info.Mode().Perm())
	}
	svc2 := New(st)
	if got, err := svc2.Get(created.ID); err != nil || got.Name != "自定义智能体" {
		t.Fatalf("fresh service Get custom = %+v, err=%v", got, err)
	}
	if list := svc2.List(); len(list) != 8 || list[7].ID != created.ID {
		t.Fatalf("fresh service List = %+v", list)
	}

	// Update only custom profiles.
	updated, err := svc2.SaveCustom(model.AgentProfile{
		ID:          created.ID,
		Name:        "自定义智能体 2",
		Description: "更新描述",
		SkillIDs:    []string{"report-writing"},
	})
	if err != nil {
		t.Fatalf("SaveCustom update: %v", err)
	}
	if updated.ID != created.ID || updated.Name != "自定义智能体 2" || !updated.CreatedAt.Equal(created.CreatedAt) {
		t.Fatalf("updated profile wrong: %+v created=%+v", updated, created)
	}
	ov, err := svc.SaveCustom(model.AgentProfile{ID: "general", Name: "改名"})
	if err != nil || !ov.Builtin || !ov.Overridden {
		t.Fatalf("builtin override failed: %+v err=%v", ov, err)
	}
	if got, err := svc2.Get("general"); err != nil || got.Name != "改名" || !got.Overridden {
		t.Fatalf("override not applied: %+v err=%v", got, err)
	}
	if err := svc.DeleteCustom("general"); err != nil {
		t.Fatalf("reset builtin override: %v", err)
	}
	if got, err := svc.Get("general"); err != nil || got.Name == "改名" || got.Overridden {
		t.Fatalf("builtin reset failed: %+v err=%v", got, err)
	}
	if _, err := svc.SaveCustom(model.AgentProfile{ID: "agent-missing", Name: "x"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("updating missing err = %v, want ErrNotFound", err)
	}
	if _, err := svc.SaveCustom(model.AgentProfile{Name: "  "}); !errors.Is(err, ErrEmptyName) {
		t.Fatalf("empty name err = %v, want ErrEmptyName", err)
	}

	// Builtin deletion rejected; custom deletion persists.
	if err := svc.DeleteCustom("djbh"); !errors.Is(err, ErrBuiltin) {
		t.Fatalf("delete builtin err = %v, want ErrBuiltin", err)
	}
	if err := svc.DeleteCustom("agent-missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete missing err = %v, want ErrNotFound", err)
	}
	if err := svc.DeleteCustom(created.ID); err != nil {
		t.Fatalf("delete custom: %v", err)
	}
	if _, err := New(st).Get(created.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after delete err = %v, want ErrNotFound", err)
	}
	if list := New(st).List(); len(list) != 7 {
		t.Fatalf("List after delete = %d, want 7", len(list))
	}
}
