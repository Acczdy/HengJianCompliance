package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/compaction"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/memory"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/skill"
	"github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"

	"data-security-assessor/internal/agentprofile"
	"data-security-assessor/internal/assess"
	"data-security-assessor/internal/asset"
	"data-security-assessor/internal/audit"
	"data-security-assessor/internal/auth"
	"data-security-assessor/internal/gateway"
	"data-security-assessor/internal/llmprov"
	"data-security-assessor/internal/mcpmanager"
	"data-security-assessor/internal/model"
	"data-security-assessor/internal/prompts"
	"data-security-assessor/internal/report"
	"data-security-assessor/internal/retrieval"
	"data-security-assessor/internal/sensitive"
	"data-security-assessor/internal/skills"
	"data-security-assessor/internal/store"
	"data-security-assessor/internal/util"
)

var ErrBusy = errors.New("该会话正在生成回复，请稍候或先停止当前任务")

type StreamEvent struct {
	Type      string          `json:"type"`
	Text      string          `json:"text,omitempty"`
	Name      string          `json:"name,omitempty"`
	Input     json.RawMessage `json:"input,omitempty"`
	ToolUseID string          `json:"tool_use_id,omitempty"`
	Preview   string          `json:"preview,omitempty"`
	IsError   bool            `json:"is_error,omitempty"`
	Usage     *llm.Usage      `json:"usage,omitempty"`
	Reason    string          `json:"reason,omitempty"`
	Message   string          `json:"message,omitempty"`
}

type liveChat struct {
	events  []StreamEvent
	running bool
}

type activeSession struct {
	meta model.SessionMeta
	sess *agentcore.Session
	prov llm.Provider
	pc   model.ProviderConfig

	mu     sync.Mutex
	busy   bool
	cancel context.CancelFunc
	live   *liveChat
}

type Manager struct {
	store     *store.Store
	retr      *retrieval.Service
	llm       *llmprov.Manager
	assess    *assess.Service
	skills    *skills.Manager
	mcp       *mcpmanager.Manager
	reportSvc *report.Service
	assetSvc  *asset.Service
	gw        *gateway.Gateway
	audit     *audit.Service
	profiles  *agentprofile.Service

	adminResolver      func(owner string) bool
	permissionResolver func(owner, key string) bool

	mu     sync.Mutex
	active map[string]*activeSession
}

func New(st *store.Store, retr *retrieval.Service, lm *llmprov.Manager, as *assess.Service, sk *skills.Manager, mc *mcpmanager.Manager, rs *report.Service, assetSvc *asset.Service) *Manager {
	return &Manager{
		store:     st,
		retr:      retr,
		llm:       lm,
		assess:    as,
		skills:    sk,
		mcp:       mc,
		reportSvc: rs,
		assetSvc:  assetSvc,
		gw:        gateway.New(st),
		audit:     audit.New(st),
		profiles:  agentprofile.New(st),
		active:    map[string]*activeSession{},
	}
}

// policyForProject resolves the effective sensitive policy (project override
// else global config) dynamically on each call.
func (m *Manager) policyForProject(projectID string) sensitive.Policy {
	cfg, err := m.store.GetConfig()
	if err != nil {
		cfg = model.AppConfig{}
	}
	return gateway.ResolvePolicy(m.store, cfg, projectID)
}

func policySummary(p sensitive.Policy) string {
	status := "开启"
	if !p.Enabled {
		status = "关闭"
	}
	rules := "默认全部规则"
	if p.RuleIDs != nil {
		if len(p.RuleIDs) == 0 {
			rules = "未启用任何规则"
		} else {
			rules = strings.Join(p.RuleIDs, ",")
		}
	}
	return status + "（规则：" + rules + "）"
}

func (m *Manager) ResetSessions() {
	m.mu.Lock()
	old := m.active
	m.active = map[string]*activeSession{}
	m.mu.Unlock()
	for _, a := range old {
		a.mu.Lock()
		if a.cancel != nil {
			a.cancel()
		}
		a.mu.Unlock()
		_ = a.sess.Close()
	}
}

func (m *Manager) ResetSession(sessionID string) {
	m.mu.Lock()
	a := m.active[sessionID]
	delete(m.active, sessionID)
	m.mu.Unlock()
	if a != nil {
		a.mu.Lock()
		if a.cancel != nil {
			a.cancel()
		}
		a.mu.Unlock()
		_ = a.sess.Close()
	}
}

func (m *Manager) Stop(sessionID string) {
	m.mu.Lock()
	a := m.active[sessionID]
	m.mu.Unlock()
	if a != nil {
		a.mu.Lock()
		if a.cancel != nil {
			a.cancel()
		}
		a.mu.Unlock()
	}
}

func (m *Manager) DeleteSession(sessionID string) error {
	m.Stop(sessionID)
	m.mu.Lock()
	if a := m.active[sessionID]; a != nil {
		_ = a.sess.Close()
		delete(m.active, sessionID)
	}
	m.mu.Unlock()
	return m.store.DeleteSession(sessionID)
}

func (m *Manager) IsBusy(sessionID string) bool {
	m.mu.Lock()
	a := m.active[sessionID]
	m.mu.Unlock()
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.busy
}

func cloneStreamEvent(ev StreamEvent) StreamEvent {
	out := ev
	if ev.Input != nil {
		out.Input = append(json.RawMessage(nil), ev.Input...)
	}
	if ev.Usage != nil {
		u := *ev.Usage
		out.Usage = &u
	}
	return out
}

// LiveEvents returns a copy of the buffered events for the session's current
// or most recent chat run and whether that run is still in progress.
func (m *Manager) LiveEvents(sessionID string) ([]StreamEvent, bool) {
	m.mu.Lock()
	a := m.active[sessionID]
	m.mu.Unlock()
	if a == nil {
		return nil, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.live == nil {
		return nil, false
	}
	events := make([]StreamEvent, len(a.live.events))
	for i := range a.live.events {
		events[i] = cloneStreamEvent(a.live.events[i])
	}
	return events, a.live.running
}

func (m *Manager) buildSystemPrompt(meta *model.SessionMeta) string {
	var b strings.Builder
	b.WriteString(prompts.BaseSystemPrompt)
	cfg := m.llm.Config()
	if strings.TrimSpace(cfg.SystemPromptExtra) != "" {
		b.WriteString("\n\n【补充要求】\n")
		b.WriteString(strings.TrimSpace(cfg.SystemPromptExtra))
	}
	b.WriteString("\n\n【本次会话上下文】\n")
	if meta.ProjectID != "" {
		if p, err := m.store.GetProject(meta.ProjectID); err == nil {
			fmt.Fprintf(&b, "- 所属项目：%s（project_id=%s）\n", p.Name, p.ID)
			b.WriteString("  - 本次会话的测评记录将自动归入该项目；调用 generate_standard_records / generate_assessment_record / save_assessment_record 时无需手工填写 project_id（工具已自动绑定）。\n")
			fmt.Fprintf(&b, "  - 当前项目脱敏策略：%s；资产主机地址/登录用户名仅以本地网关别名（host-xxx / user-xxx / cred-xxx）提供，凭据仅保存在服务端。\n", policySummary(m.policyForProject(meta.ProjectID)))
		}
	}
	if meta.AssetID != "" {
		if a, err := m.store.GetAsset(meta.AssetID); err == nil {
			status := "未测评"
			if meta.ProjectID != "" && m.assetSvc != nil {
				if items, lerr := m.assetSvc.ListLedger(meta.ProjectID); lerr == nil {
					for _, it := range items {
						if it.ID == a.ID && it.AssessmentStatus != "" {
							status = it.AssessmentStatus
							break
						}
					}
				}
			}
			fmt.Fprintf(&b, "- 会话绑定资产：%s（asset_id=%s，状态：%s）；本次对话默认针对该资产开展远程只读核查，可直接调用 run_asset_assessment，无需用户再次指定资产。资产真实主机地址、用户名与凭据不会出现在上下文中。\n", a.Name, a.ID, status)
		}
	}
	if meta.StandardID != "" {
		if st, err := m.store.GetStandard(meta.StandardID); err == nil {
			fmt.Fprintf(&b, "- 绑定标准：%s（standard_id=%s，指标数=%d）\n", st.Name, st.ID, len(st.Indicators))
		}
	} else {
		b.WriteString("- 未绑定特定标准；需要时先调用 list_standards 查看标准库。\n")
	}
	if len(meta.DocIDs) > 0 {
		docs, _ := m.store.ListEvidence()
		byID := map[string]model.EvidenceMeta{}
		for _, d := range docs {
			byID[d.ID] = d
		}
		var names []string
		for _, id := range meta.DocIDs {
			if d, ok := byID[id]; ok {
				names = append(names, d.Name+"（"+d.ID+"）")
			}
		}
		if len(names) > 0 {
			b.WriteString("- 指定参考材料：" + strings.Join(names, "、") + "\n")
		}
	} else {
		b.WriteString("- 未限定材料范围；默认检索材料库中的全部文档。\n")
	}
	if meta.ProjectID != "" && m.assetSvc != nil {
		if items, err := m.assetSvc.ListLedger(meta.ProjectID); err == nil {
			if len(items) == 0 {
				b.WriteString("- 项目资产：暂无服务器资产；可在“资产核查”页面添加需要远程核查的服务器（凭据仅在服务端保存，不会发送给模型）。\n")
			} else {
				byStatus := map[string]int{}
				for _, it := range items {
					byStatus[it.AssessmentStatus]++
				}
				var parts []string
				for _, st := range []string{"符合", "部分符合", "不符合", "测评中", "测评异常", "未测评"} {
					if n := byStatus[st]; n > 0 {
						parts = append(parts, fmt.Sprintf("%s %d 台", st, n))
					}
				}
				fmt.Fprintf(&b, "- 项目资产：共 %d 台服务器资产", len(items))
				if len(parts) > 0 {
					b.WriteString("（" + strings.Join(parts, "，") + "）")
				}
				b.WriteString("。\n")
				var names []string
				for i, it := range items {
					if i >= 8 {
						names = append(names, fmt.Sprintf("等共 %d 台", len(items)))
						break
					}
					label := fmt.Sprintf("%s（id=%s，状态：%s", it.Name, it.ID, it.AssessmentStatus)
					if it.LastError != "" && it.AssessmentStatus == "测评异常" {
						label += "，上次失败：" + util.TruncateRunes(it.LastError, 120)
					}
					names = append(names, label+"）")
				}
				b.WriteString("  - 资产清单：" + strings.Join(names, "、") + "\n")
				b.WriteString("  - 可使用 list_assets 查看资产清单与上次失败原因、get_asset_check_catalog 查看只读检查项、run_asset_assessment 对指定资产执行远程只读核查、list_asset_runs/get_asset_run 查看历史结果。凭据仅在服务端资产核查中配置，严禁在对话中向用户索要密码、私钥或口令。Linux 资产通过 SSH 核查；Windows 资产默认端口 3389（RDP），通过本地采集脚本核查。\n")
			}
		}
	}
	m.appendAgentProfileBlock(&b, meta.AgentID, m.callerHasPermission(meta.OwnerID, auth.PermMCP))
	return b.String()
}

func (m *Manager) currentAgentProfile(agentID string) *model.AgentProfile {
	svc := m.profiles
	if svc == nil {
		svc = agentprofile.New(m.store)
	}
	if p, err := svc.Get(agentID); err == nil && p != nil {
		return p
	}
	if p, err := svc.Get(agentprofile.DefaultAgentID); err == nil && p != nil {
		return p
	}
	return nil
}

func (m *Manager) appendAgentProfileBlock(b *strings.Builder, agentID string, includeMCP bool) {
	profile := m.currentAgentProfile(agentID)
	if profile == nil {
		return
	}
	b.WriteString("\n\n【当前智能体】\n")
	fmt.Fprintf(b, "- 智能体：%s（id=%s）\n", profile.Name, profile.ID)
	if strings.TrimSpace(profile.Description) != "" {
		fmt.Fprintf(b, "- 定位说明：%s\n", strings.TrimSpace(profile.Description))
	}
	b.WriteString("- 角色定位与工作要求：\n")
	if strings.TrimSpace(profile.RolePrompt) != "" {
		b.WriteString(strings.TrimSpace(profile.RolePrompt))
		b.WriteString("\n")
	} else {
		b.WriteString("按基础系统提示词中的通用测评流程开展工作。\n")
	}
	if len(profile.SkillIDs) > 0 {
		fmt.Fprintf(b, "- 关联技能：%s\n", strings.Join(profile.SkillIDs, "、"))
		b.WriteString("  - 当任务与上述技能匹配时，先通过 Skill 工具加载对应技能并严格遵循其步骤；技能与用户最新指令冲突时，以用户指令为准。\n")
	} else {
		b.WriteString("- 关联技能：无特定关联技能，可按通用流程开展工作。\n")
	}
	if len(profile.MCPServers) > 0 && includeMCP {
		fmt.Fprintf(b, "- 关联 MCP 服务：%s\n", strings.Join(profile.MCPServers, "、"))
		b.WriteString("  - 若对应 MCP 服务已启用，可按需调用其 mcp__ 前缀工具；若未启用或未配置，直接使用内置工具完成任务，不要向用户报错或编造外部结果。\n")
	} else if includeMCP {
		b.WriteString("- 关联 MCP 服务：无特定关联服务，使用内置工具即可。\n")
	} else {
		b.WriteString("- 当前账号未启用 MCP 工具，请使用内置工具完成任务。\n")
	}
	if len(profile.StandardTypes) > 0 {
		fmt.Fprintf(b, "- 推荐标准类型：%s\n", strings.Join(profile.StandardTypes, "、"))
		b.WriteString("  - 选择标准时优先考虑上述类型；若会话已绑定标准，仍以绑定标准为准。\n")
	}
	if len(profile.QuickPrompts) > 0 {
		b.WriteString("- 快捷引导（可在合适时向用户建议或按此推进任务）：\n")
		for _, q := range profile.QuickPrompts {
			q = strings.TrimSpace(q)
			if q != "" {
				fmt.Fprintf(b, "  - %s\n", q)
			}
		}
	}
}

func (m *Manager) registryFor(owner string) *skill.Registry {
	if m.skills == nil || !m.callerHasPermission(owner, auth.PermSkills) {
		return nil
	}
	return m.skills.Registry()
}

func (m *Manager) buildSession(meta *model.SessionMeta) (*activeSession, error) {
	prov, pc, err := m.llm.Build(meta.ProviderID)
	if err != nil {
		return nil, err
	}
	ctxWin := pc.ContextWindow
	if ctxWin <= 0 {
		ctxWin = 128000
	}
	maxOut := pc.MaxTokens
	if maxOut <= 0 {
		maxOut = 8192
	}
	projectID := meta.ProjectID
	sessionID := meta.ID
	policyFn := func() sensitive.Policy { return m.policyForProject(projectID) }
	prov = sensitive.WrapProviderWithPolicy(prov, policyFn, func(st sensitive.Stats) {
		if m.audit != nil {
			m.audit.RecordSanitize("llm_request", projectID, sessionID, st)
		}
	})
	rawTools := m.guardBuiltinTools(m.buildTools(prov, pc, projectID, meta.StandardID, meta.OwnerID), meta)
	if m.mcp != nil {
		rawTools = append(rawTools, m.guardMCPTools(m.mcp.AgentTools(), meta)...)
	}
	tools := make([]tool.CoreTool, 0, len(rawTools))
	for _, raw := range rawTools {
		if raw == nil {
			continue
		}
		toolName := raw.Name()
		wrapped := sensitive.WrapToolWithPolicy(raw, policyFn, func(st sensitive.Stats) {
			if m.audit != nil {
				m.audit.RecordSanitize("tool:"+toolName, projectID, sessionID, st)
			}
		})
		if m.audit != nil {
			wrapped = audit.WrapTool(wrapped, m.audit, projectID, sessionID)
		}
		tools = append(tools, wrapped)
	}
	keepRecent := pc.KeepRecent
	if keepRecent <= 0 {
		keepRecent = 10
	}
	memStore := memory.NewStore(m.store.MemoryDir())
	transStore := transcript.NewStore(m.store.TranscriptsDir())
	opts := agentcore.Options{
		Provider:       prov,
		SystemPrompt:   []string{m.buildSystemPrompt(meta)},
		Tools:          tools,
		PermissionMode: permission.ModeDefault,
		CanUseTool: func(context.Context, string, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		MaxTokens:   maxOut,
		Temperature: pc.Temperature,
		Compaction: &compaction.Config{
			ContextWindow:   ctxWin,
			MaxOutputTokens: maxOut,
			KeepRecent:      keepRecent,
		},
		Memory: &agentcore.MemoryOptions{
			Store:                memStore,
			AutoInject:           true,
			MaxInject:            5,
			IncludeIndexInPrompt: true,
		},
		Skills:                 m.registryFor(meta.OwnerID),
		Transcript:             transStore,
		SessionID:              meta.ID,
		WorkingDir:             m.store.Dir(),
		MaxTurns:               0,
		MaxDuration:            0,
		DisableBackgroundTasks: true,
		ToolOutputDir:          m.store.ToolOutputDir(),
		OnWarn:                 func(s string) { log.Printf("[norma] %s", s) },
		SystemReminderFunc: func() string {
			standards, _ := m.store.ListStandards()
			evidence, _ := m.store.ListEvidence()
			records, _ := m.store.ListRecords()
			indicators := 0
			for _, s := range standards {
				indicators += s.IndicatorCount
			}
			assets, _ := m.store.ListAssets()
			return fmt.Sprintf("当前工作库：标准 %d 份（指标 %d 个），材料 %d 份，测评记录 %d 条，资产 %d 台。", len(standards), indicators, len(evidence), len(records), len(assets))
		},
	}
	sess := agentcore.NewSession(opts)
	path := transStore.MainPath(meta.ID)
	if _, statErr := os.Stat(path); statErr == nil {
		if err := sess.Resume(meta.ID); err != nil {
			log.Printf("[agent] resume session %s failed: %v", meta.ID, err)
		}
	}
	return &activeSession{meta: *meta, sess: sess, prov: prov, pc: pc}, nil
}

func (m *Manager) getOrCreateActive(sessionID string) (*activeSession, error) {
	m.mu.Lock()
	a := m.active[sessionID]
	m.mu.Unlock()
	if a != nil {
		return a, nil
	}
	meta, err := m.store.GetSession(sessionID)
	if err != nil {
		return nil, fmt.Errorf("未找到会话: %s", sessionID)
	}
	na, err := m.buildSession(meta)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	if existing := m.active[sessionID]; existing != nil {
		m.mu.Unlock()
		return existing, nil
	}
	m.active[sessionID] = na
	m.mu.Unlock()
	return na, nil
}

func blockText(b *llm.ContentBlock) string {
	if b == nil {
		return ""
	}
	if b.Text != "" {
		return b.Text
	}
	var sb strings.Builder
	for i := range b.Content {
		if b.Content[i].Text != "" {
			sb.WriteString(b.Content[i].Text)
		}
	}
	return sb.String()
}

func (m *Manager) Chat(ctx context.Context, sessionID, message string, emit func(StreamEvent) error) error {
	message = strings.TrimSpace(message)
	if message == "" {
		return errors.New("消息不能为空")
	}
	a, err := m.getOrCreateActive(sessionID)
	if err != nil {
		return err
	}
	a.mu.Lock()
	if a.busy {
		a.mu.Unlock()
		return ErrBusy
	}
	a.busy = true
	// The run is intentionally detached from the HTTP request context so a
	// refresh, page switch, or dropped connection does not stop generation.
	runCtx, cancel := context.WithCancel(context.Background())
	a.cancel = cancel
	a.live = &liveChat{events: []StreamEvent{}, running: true}
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.busy = false
		a.cancel = nil
		if a.live != nil {
			a.live.running = false
		}
		a.mu.Unlock()
		cancel()
	}()

	meta := a.meta
	if strings.TrimSpace(meta.Title) == "" || meta.Title == "新会话" {
		meta.Title = util.TruncateRunes(message, 28)
	}
	meta.UpdatedAt = time.Now()
	meta.MessageCount++
	if err := m.store.SaveSession(&meta); err == nil {
		a.mu.Lock()
		a.meta = meta
		a.mu.Unlock()
	}

	// send always buffers the event for live followers, then forwards it to
	// the original request stream when available. A write failure only
	// detaches the client listener; the run keeps draining to completion.
	send := func(ev StreamEvent) {
		a.mu.Lock()
		if a.live != nil {
			a.live.events = append(a.live.events, cloneStreamEvent(ev))
		}
		a.mu.Unlock()
		if emit == nil {
			return
		}
		if err := emit(ev); err != nil {
			emit = nil
		}
	}
	for ev, runErr := range a.sess.Prompt(runCtx, message) {
		if runErr != nil {
			send(StreamEvent{Type: "error", Message: runErr.Error()})
			send(StreamEvent{Type: "done", Reason: "error", Message: runErr.Error()})
			return runErr
		}
		switch ev.Kind {
		case harness.KindText:
			if ev.Text != "" {
				send(StreamEvent{Type: "text", Text: ev.Text})
			}
		case harness.KindThinking:
			if ev.Text != "" {
				send(StreamEvent{Type: "thinking", Text: ev.Text})
			}
		case harness.KindToolUse:
			if ev.ToolUse != nil {
				send(StreamEvent{Type: "tool_use", Name: ev.ToolUse.Name, ToolUseID: ev.ToolUse.ID, Input: ev.ToolUse.Input})
			}
		case harness.KindToolResult:
			if ev.ToolResult != nil {
				text := blockText(ev.ToolResult)
				send(StreamEvent{
					Type:      "tool_result",
					ToolUseID: ev.ToolResult.ToolUseID,
					Preview:   util.TruncateRunes(strings.TrimSpace(text), 4000),
					IsError:   ev.ToolResult.IsError,
				})
			}
		case harness.KindProgress:
			if ev.Text != "" {
				send(StreamEvent{Type: "progress", Text: ev.Text})
			}
		case harness.KindUsage:
			if ev.Usage != nil {
				u := *ev.Usage
				send(StreamEvent{Type: "usage", Usage: &u})
			}
		case harness.KindResult:
			reason := ""
			errMsg := ""
			var usage *llm.Usage
			if ev.Terminal != nil {
				reason = string(ev.Terminal.Reason)
				u := ev.Terminal.Usage
				usage = &u
				if ev.Terminal.Err != nil {
					errMsg = ev.Terminal.Err.Error()
				}
			}
			send(StreamEvent{Type: "done", Reason: reason, Message: errMsg, Usage: usage})
		}
	}
	return nil
}
