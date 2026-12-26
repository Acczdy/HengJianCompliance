package auth

import "strings"

const (
	PermChat            = "chat"
	PermProjects        = "projects"
	PermAssets          = "assets"
	PermStandards       = "standards"
	PermStandardsManage = "standards_manage"
	PermEvidence        = "evidence"
	PermAssess          = "assess"
	PermReports         = "reports"
	PermTemplatesManage = "templates_manage"
	PermAgents          = "agents"
	PermAgentsManage    = "agents_manage"
	PermSkills          = "skills"
	PermSkillsManage    = "skills_manage"
	PermModelConfig     = "model_config"
	PermBench           = "model_eval"
	PermSensitive       = "sensitive"
	PermAudit           = "audit"
	PermMCP             = "mcp"
	PermAdmin           = "_admin"
)

type PermissionItem struct {
	Key   string `json:"key"`
	Label string `json:"label"`
}

type PermissionGroup struct {
	Group string           `json:"group"`
	Items []PermissionItem `json:"items"`
}

// PermissionGroups is the catalog shown in user management permission editing.
var PermissionGroups = []PermissionGroup{
	{
		Group: "测评工作台",
		Items: []PermissionItem{
			{Key: PermChat, Label: "智能对话"},
			{Key: PermProjects, Label: "项目管理"},
			{Key: PermAssets, Label: "资产核查与远程核查"},
			{Key: PermStandards, Label: "标准库（查看与使用）"},
			{Key: PermStandardsManage, Label: "标准库管理（上传/解析/编辑/删除）"},
			{Key: PermEvidence, Label: "材料库"},
			{Key: PermAssess, Label: "测评记录"},
			{Key: PermReports, Label: "测评报告（生成与管理）"},
			{Key: PermTemplatesManage, Label: "报告模板管理"},
			{Key: PermAgents, Label: "智能体（查看与使用）"},
			{Key: PermAgentsManage, Label: "智能体管理（新建/编辑/删除）"},
			{Key: PermSkills, Label: "技能（查看与使用）"},
			{Key: PermSkillsManage, Label: "技能管理（新建/删除/重载）"},
		},
	},
	{
		Group: "系统管理",
		Items: []PermissionItem{
			{Key: PermModelConfig, Label: "模型配置"},
			{Key: PermBench, Label: "模型评测（GM-Bench）"},
			{Key: PermSensitive, Label: "脱敏网关"},
			{Key: PermAudit, Label: "审计统计"},
			{Key: PermMCP, Label: "MCP 服务管理"},
		},
	},
}

var allPermissionOrder = func() []string {
	out := make([]string, 0)
	for _, g := range PermissionGroups {
		for _, it := range g.Items {
			out = append(out, it.Key)
		}
	}
	return out
}()

func AllPermissionKeys() []string {
	out := make([]string, len(allPermissionOrder))
	copy(out, allPermissionOrder)
	return out
}

func DefaultUserPermissions() []string {
	return normalizePermissions([]string{
		PermChat, PermProjects, PermAssets, PermStandards, PermEvidence,
		PermAssess, PermReports, PermAgents, PermSkills,
	})
}

func validPermission(key string) bool {
	for _, k := range allPermissionOrder {
		if k == key {
			return true
		}
	}
	return false
}

func normalizePermissions(in []string) []string {
	if in == nil {
		return DefaultUserPermissions()
	}
	want := map[string]bool{}
	for _, k := range in {
		k = strings.TrimSpace(k)
		if validPermission(k) {
			want[k] = true
		}
	}
	out := make([]string, 0, len(want))
	for _, k := range allPermissionOrder {
		if want[k] {
			out = append(out, k)
		}
	}
	return out
}

// HasPermission reports whether role + permissions grant key.
func HasPermission(role string, permissions []string, key string) bool {
	if normalizeRole(role) == RoleAdmin {
		return true
	}
	if key == "" {
		return true
	}
	if key == PermAdmin {
		return false
	}
	if permissions == nil {
		permissions = DefaultUserPermissions()
	}
	for _, k := range permissions {
		if k == key {
			return true
		}
	}
	return false
}
