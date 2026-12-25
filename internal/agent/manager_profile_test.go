package agent

import (
	"strings"
	"testing"

	"data-security-assessor/internal/agentprofile"
	"data-security-assessor/internal/llmprov"
	"data-security-assessor/internal/model"
	"data-security-assessor/internal/retrieval"
	"data-security-assessor/internal/store"
)

func newProfileTestManager(t *testing.T) (*Manager, *store.Store) {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	lm, err := llmprov.New(st)
	if err != nil {
		t.Fatal(err)
	}
	m := New(st, retrieval.New(st), lm, nil, nil, nil, nil, nil)
	return m, st
}

func TestBuildSystemPromptAppendsAgentProfile(t *testing.T) {
	m, _ := newProfileTestManager(t)

	prompt := m.buildSystemPrompt(&model.SessionMeta{ID: "sess-default", Title: "默认"})
	for _, want := range []string{
		"【本次会话上下文】",
		"【当前智能体】",
		"综合测评智能体",
		"id=general",
		"data-security-assessment",
		"djbh-assessment",
		"关联 MCP 服务：database、host、system、demo",
		"推荐标准类型：国家标准、行业标准、法律法规、自定义标准",
		"梳理当前项目测评范围与进度",
		"Skill 工具",
	} {
		if !strings.Contains(prompt, want) {
			t.Fatalf("default prompt missing %q:\n%s", want, prompt)
		}
	}

	djbhPrompt := m.buildSystemPrompt(&model.SessionMeta{ID: "sess-djbh", Title: "等保", AgentID: "djbh"})
	for _, want := range []string{"【当前智能体】", "等保测评智能体", "standard-indicator-extraction", "推荐标准类型：国家标准、行业标准", "解析等保三级指标与控制领域"} {
		if !strings.Contains(djbhPrompt, want) {
			t.Fatalf("djbh prompt missing %q:\n%s", want, djbhPrompt)
		}
	}

	// Unknown agent IDs fall back to the general profile.
	fallback := m.buildSystemPrompt(&model.SessionMeta{ID: "sess-unknown", AgentID: "missing-agent"})
	if !strings.Contains(fallback, "综合测评智能体") {
		t.Fatalf("unknown agent should fall back to general:\n%s", fallback)
	}
}

func TestBuildSystemPromptSeesCustomAgentProfile(t *testing.T) {
	m, st := newProfileTestManager(t)

	// Save through a separate service instance to verify fresh loading.
	svc := agentprofile.New(st)
	saved, err := svc.SaveCustom(model.AgentProfile{
		Name:          "自定义巡检智能体",
		Description:   "自定义巡检说明",
		RolePrompt:    "按自定义流程巡检并输出证据清单。",
		SkillIDs:      []string{"report-writing"},
		MCPServers:    []string{"demo"},
		StandardTypes: []string{"国家标准", "自定义标准"},
		QuickPrompts:  []string{"开始巡检"},
	})
	if err != nil {
		t.Fatal(err)
	}

	prompt := m.buildSystemPrompt(&model.SessionMeta{ID: "sess-custom", AgentID: saved.ID})
	for _, want := range []string{
		"【当前智能体】",
		"自定义巡检智能体",
		"id=" + saved.ID,
		"自定义巡检说明",
		"按自定义流程巡检并输出证据清单",
		"report-writing",
		"关联 MCP 服务：demo",
		"推荐标准类型：国家标准、自定义标准",
		"开始巡检",
	} {
		if !strings.Contains(prompt, want) {
			t.Fatalf("custom prompt missing %q:\n%s", want, prompt)
		}
	}
}
