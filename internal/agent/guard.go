package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"

	"data-security-assessor/internal/access"
	"data-security-assessor/internal/auth"
	"data-security-assessor/internal/mcpmanager"
	"data-security-assessor/internal/model"
)

var builtinToolPermissions = map[string]string{
	"list_projects":              auth.PermProjects,
	"list_standards":             auth.PermStandards,
	"get_indicators":             auth.PermStandards,
	"get_assessment_template":    auth.PermAssess,
	"list_evidence":              auth.PermEvidence,
	"search_evidence":            auth.PermEvidence,
	"get_evidence_document":      auth.PermEvidence,
	"generate_assessment_record": auth.PermAssess,
	"generate_standard_records":  auth.PermAssess,
	"save_assessment_record":     auth.PermAssess,
	"list_assessment_records":    auth.PermAssess,
	"get_assessment_record":      auth.PermAssess,
	"list_report_templates":      auth.PermReports,
	"list_reports":               auth.PermReports,
	"generate_project_report":    auth.PermReports,
	"list_assets":                auth.PermAssets,
	"get_asset_check_catalog":    auth.PermAssets,
	"run_asset_assessment":       auth.PermAssets,
	"list_asset_runs":            auth.PermAssets,
	"get_asset_run":              auth.PermAssets,
}

// SetPermissionResolver lets the host tell the agent whether a session owner
// currently holds a module permission. It is consulted on every tool call so
// revoked permissions take effect immediately.
func (m *Manager) SetPermissionResolver(fn func(owner, key string) bool) {
	m.mu.Lock()
	m.permissionResolver = fn
	m.mu.Unlock()
}

func (m *Manager) callerHasPermission(owner, key string) bool {
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return true
	}
	if m.ownerIsAdmin(owner) {
		return true
	}
	if key == "" {
		return true
	}
	m.mu.Lock()
	fn := m.permissionResolver
	m.mu.Unlock()
	if fn == nil {
		return false
	}
	return fn(owner, key)
}

func builtinToolPermission(name string) string {
	if p, ok := builtinToolPermissions[name]; ok {
		return p
	}
	if name == "Skill" {
		return auth.PermSkills
	}
	return ""
}

type guardedTool struct {
	inner     tool.CoreTool
	manager   *Manager
	owner     string
	projectID string
	sessionID string
	perms     []string
	denyMsg   string
	rewrite   func(json.RawMessage) (json.RawMessage, error)
}

func (g *guardedTool) allowed() bool {
	for _, p := range g.perms {
		if !g.manager.callerHasPermission(g.owner, p) {
			return false
		}
	}
	return true
}

func (g *guardedTool) deny() permission.Decision {
	if g.manager.audit != nil {
		g.manager.audit.RecordTool(g.inner.Name(), g.projectID, g.sessionID, 0, true)
	}
	return permission.Denied(g.denyMsg)
}

func (g *guardedTool) Name() string                       { return g.inner.Name() }
func (g *guardedTool) Description() string                { return g.inner.Description() }
func (g *guardedTool) Prompt() string                     { return g.inner.Prompt() }
func (g *guardedTool) InputSchema() map[string]any        { return g.inner.InputSchema() }
func (g *guardedTool) IsReadOnly(in json.RawMessage) bool { return g.inner.IsReadOnly(in) }
func (g *guardedTool) IsConcurrencySafe(in json.RawMessage) bool {
	return g.inner.IsConcurrencySafe(in)
}

func (g *guardedTool) CheckPermissions(ctx context.Context, in json.RawMessage, pc permission.Context) permission.Decision {
	if !g.allowed() {
		return g.deny()
	}
	return g.inner.CheckPermissions(ctx, in, pc)
}

func (g *guardedTool) Call(ctx context.Context, in json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
	if !g.allowed() {
		g.deny()
		return tool.Errorf(g.denyMsg), nil
	}
	if g.rewrite != nil {
		rewritten, err := g.rewrite(in)
		if err != nil {
			return tool.Errorf("工具参数处理失败: " + err.Error()), nil
		}
		in = rewritten
	}
	return g.inner.Call(ctx, in, tc)
}

func (m *Manager) guardBuiltinTools(raw []tool.CoreTool, meta *model.SessionMeta) []tool.CoreTool {
	out := make([]tool.CoreTool, 0, len(raw))
	for _, t := range raw {
		if t == nil {
			continue
		}
		perm := builtinToolPermission(t.Name())
		if perm != "" && !m.callerHasPermission(meta.OwnerID, perm) {
			continue
		}
		perms := []string{}
		if perm != "" {
			perms = append(perms, perm)
		}
		msg := fmt.Sprintf("当前账号无权调用工具 %s（缺少 %s 权限）", t.Name(), perm)
		if perm == "" {
			msg = fmt.Sprintf("当前账号无权调用工具 %s", t.Name())
		}
		out = append(out, &guardedTool{
			inner: t, manager: m, owner: meta.OwnerID, projectID: meta.ProjectID, sessionID: meta.ID,
			perms: perms, denyMsg: msg,
		})
	}
	return out
}

func (m *Manager) guardMCPTools(raw []mcpmanager.AgentTool, meta *model.SessionMeta) []tool.CoreTool {
	if !m.callerHasPermission(meta.OwnerID, auth.PermMCP) {
		return nil
	}
	out := make([]tool.CoreTool, 0, len(raw))
	for _, at := range raw {
		if at.Tool == nil {
			continue
		}
		perms := []string{auth.PermMCP}
		if at.Builtin && (strings.EqualFold(at.Server, "host") || strings.EqualFold(at.Server, "database")) {
			perms = append(perms, auth.PermAssets)
		}
		missing := ""
		for _, p := range perms {
			if !m.callerHasPermission(meta.OwnerID, p) {
				missing = p
				break
			}
		}
		if missing != "" {
			continue
		}
		gt := &guardedTool{
			inner: at.Tool, manager: m, owner: meta.OwnerID, projectID: meta.ProjectID, sessionID: meta.ID,
			perms: perms, denyMsg: fmt.Sprintf("当前账号无权调用 MCP 工具 %s（权限校验未通过）", at.Tool.Name()),
		}
		if at.Builtin {
			gt.rewrite = func(in json.RawMessage) (json.RawMessage, error) {
				return access.Inject(in, access.Caller{
					Username: strings.TrimSpace(meta.OwnerID),
					Admin:    m.ownerIsAdmin(meta.OwnerID),
				})
			}
		}
		out = append(out, gt)
	}
	return out
}
