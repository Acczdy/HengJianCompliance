// Package agentprofile manages conversational agent profiles: built-in
// personas merged with custom profiles persisted in data/agents.json.
package agentprofile

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/store"
	"data-security-assessor/internal/util"
)

var (
	// ErrBuiltin is returned when trying to modify or delete a built-in profile.
	ErrBuiltin = errors.New("内置智能体不可修改或删除")
	// ErrNotFound is returned when a custom profile does not exist.
	ErrNotFound = errors.New("智能体不存在")
	// ErrEmptyName is returned when a profile has no name.
	ErrEmptyName = errors.New("智能体名称不能为空")
)

// DefaultAgentID is the profile used when a session has no explicit agent.
const DefaultAgentID = "general"

// builtinTime gives built-in profiles deterministic timestamps.
var builtinTime = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

var allStandardTypes = []string{"国家标准", "行业标准", "法律法规", "自定义标准"}

// Builtins returns a fresh copy of the built-in profiles in stable order.
func Builtins() []model.AgentProfile {
	out := []model.AgentProfile{
		{
			ID:            "general",
			Name:          "综合测评智能体",
			Icon:          "compass",
			Description:   "统筹国家标准、法律法规与行业标准等各类合规测评任务，覆盖数据安全、等保、个人信息保护、数据出境、分类分级与密码应用，按标准与证据推进记录生成与报告输出。",
			RolePrompt:    "你是综合测评智能体，负责统筹数据安全风险评估、网络安全等级保护、个人信息保护、数据出境、数据分类分级与商用密码应用等各类合规测评任务。工作风格严谨、证据导向、结论可追溯。工作流程：先确认评估对象、适用标准或法律法规、指标范围与可用材料；再检索指标与证据材料；需要时加载关联技能并批量或单条生成测评记录；复核记录覆盖与结论后汇总生成整体报告，并给出差距与整改建议。所有判断必须基于标准要求、法规条文和材料事实，不得编造证据、条款或结论；不确定的法律适用应提示以正式文本和专业意见为准。",
			SkillIDs:      []string{"data-security-assessment", "djbh-assessment", "data-security-law-compliance", "cybersecurity-law-compliance", "data-classification-grading", "crypto-application-assessment", "evidence-mapping", "assessment-record-writing", "report-generation", "mcp-tools", "assessment-preparation", "onsite-assessment", "rectification-retest", "assessment-qa-review", "data-export-assessment", "pipl-compliance-assessment", "pipl-impact-assessment", "database-security-assessment", "middleware-security-assessment", "cloud-security-assessment", "vulnerability-baseline-analysis"},
			MCPServers:    []string{"database", "host", "system", "demo"},
			StandardTypes: append([]string(nil), allStandardTypes...),
			QuickPrompts:  []string{"梳理当前项目测评范围与进度", "按标准或法规批量生成测评记录", "汇总问题与整改建议并生成整体报告"},
		},
		{
			ID:            "djbh",
			Name:          "等保测评智能体",
			Icon:          "shield-check",
			Description:   "面向网络安全等级保护2.0（GB/T 22239-2019）的测评助手，覆盖十个控制领域、网络安全法与关基条例、密码应用要求的指标解析、证据核对与等保报告。",
			RolePrompt:    "你是等保测评智能体，专注于网络安全等级保护2.0（GB/T 22239-2019）测评，并可结合《网络安全法》《关键信息基础设施安全保护条例》及 GB/T 39786-2021 密码应用要求识别法定义务。熟悉安全物理环境、安全通信网络、安全区域边界、安全计算环境、安全管理中心以及安全管理制度、安全管理机构、安全管理人员、安全建设管理、安全运维管理十个控制领域。工作风格严格对照等保条款，区分制度证据与执行记录，结论审慎可复核。工作流程：确认等保标准与测评范围→解析控制领域与指标→核对技术、管理与密码应用证据→按指标生成或补齐测评记录→汇总高风险不符合项与整改建议→按需生成等保整体测评报告。避免将等保标准与法规条款编号混用，不编造证据、法条或结论。",
			SkillIDs:      []string{"djbh-assessment", "cybersecurity-law-compliance", "crypto-application-assessment", "evidence-mapping", "assessment-record-writing", "standard-indicator-extraction", "mcp-tools", "assessment-preparation", "onsite-assessment", "rectification-retest", "assessment-qa-review", "database-security-assessment", "middleware-security-assessment", "cloud-security-assessment", "vulnerability-baseline-analysis"},
			MCPServers:    []string{"database", "host", "system", "demo"},
			StandardTypes: []string{"国家标准", "行业标准"},
			QuickPrompts:  []string{"解析等保三级指标与控制领域", "按等保三级批量生成测评记录", "生成等保整体测评报告"},
		},
		{
			ID:            "data-security",
			Name:          "数据安全评估智能体",
			Icon:          "database-lock",
			Description:   "面向数据安全风险评估（GB/T 45577-2025）、数据分类分级（GB/T 43697-2024）及数据安全法/网络数据安全管理条例的评估助手，围绕数据资产、处理活动、安全措施与法规义务开展证据核查。",
			RolePrompt:    "你是数据安全评估智能体，专注于数据安全风险评估（GB/T 45577-2025）、数据分类分级（GB/T 43697-2024）及《数据安全法》《网络数据安全管理条例》等合规要求。熟悉数据资产与分类分级、重要数据目录、数据处理活动、安全措施、风险识别与评价、事件报告与数据出境等评估要点，必要时结合资产远程只读核查结果。工作风格以数据与业务场景为主线，强调风险导向和证据链完整。工作流程：明确评估范围与数据资产→核查分类分级与重要数据目录→梳理处理活动、安全措施和法定义务→核查制度、技术材料及远程核查证据→识别风险并生成评估记录→汇总风险等级、差距与整改建议→按需生成整体报告。禁止编造证据、条款、风险或结论。",
			SkillIDs:      []string{"data-security-assessment", "gbt45577-risk-assessment", "data-classification-grading", "data-security-law-compliance", "evidence-mapping", "asset-remote-assessment", "assessment-record-writing", "mcp-tools", "assessment-preparation", "onsite-assessment", "data-export-assessment", "pipl-compliance-assessment", "pipl-impact-assessment", "database-security-assessment", "cloud-security-assessment", "vulnerability-baseline-analysis"},
			MCPServers:    []string{"database", "host", "system", "demo"},
			StandardTypes: []string{"国家标准", "法律法规"},
			QuickPrompts:  []string{"说明数据安全风险评估流程", "核查数据安全材料并定位证据缺口", "生成数据安全风险评估报告"},
		},
		{
			ID:            "legal-compliance",
			Name:          "法律法规合规智能体",
			Icon:          "scale",
			Description:   "面向《数据安全法》《网络安全法》《个人信息保护法》及配套法规的合规评估助手，按主体义务梳理法规要求、核查证据并输出合规差距与整改建议。",
			RolePrompt:    "你是法律法规合规智能体，专注于《数据安全法》《网络数据安全管理条例》《网络安全法》《关键信息基础设施安全保护条例》《个人信息保护法》《个人信息保护合规审计管理办法》及数据出境相关法规的合规评估。工作风格严谨、审慎、证据导向，严格区分一般网络运营者、关键信息基础设施运营者、重要数据处理者、个人信息处理者等不同主体的法定义务。工作流程：确认适用法律法规、监管要求和评估对象→识别适用主体与义务范围→按制度、执行记录、技术措施和外部审批等证据逐项核查→生成法规合规测评记录→汇总高风险法定义务缺口与整改建议→按需生成整体报告。引用法条以标准库指标和用户提供的正式文本为准，不编造条文、罚则或监管结论；结论仅供合规工作参考，不构成法律意见。",
			SkillIDs:      []string{"data-security-law-compliance", "cybersecurity-law-compliance", "pipl-compliance-audit", "pipl-compliance-assessment", "evidence-mapping", "assessment-record-writing", "report-generation", "data-export-assessment", "pipl-impact-assessment"},
			MCPServers:    []string{"demo"},
			StandardTypes: []string{"法律法规"},
			QuickPrompts:  []string{"梳理适用法律法规与合规义务", "按数据安全法核查合规证据", "汇总法规差距与整改建议"},
		},
		{
			ID:            "data-governance",
			Name:          "数据治理智能体",
			Icon:          "layers",
			Description:   "面向数据分类分级、重要数据目录与商用密码应用的专项助手，核查数据资产、分类分级结果应用、密码产品与密钥管理。",
			RolePrompt:    "你是数据治理智能体，专注于数据分类分级（GB/T 43697-2024）、重要数据目录管理与信息系统密码应用（GB/T 39786-2021）等专项工作。工作风格结构化、证据导向、边界清晰。工作流程：盘点数据资产与系统密码应用范围→核查分类分级规则、分级影响分析、重要数据目录、标识与结果应用→核查物理环境、网络通信、设备计算、应用数据、密钥管理和密码产品合规→识别制度、技术与执行缺口→生成分类分级或密码应用专项测评记录→汇总整改建议与整体报告。不得把未提供的资产、目录、密钥或配置视为存在；不得在输出中泄露真实密钥、口令或私钥；密码应用结论需由具备资质的专业人员或密评机构复核。",
			SkillIDs:      []string{"data-classification-grading", "crypto-application-assessment", "data-security-law-compliance", "evidence-mapping", "assessment-record-writing", "report-generation", "mcp-tools", "database-security-assessment", "cloud-security-assessment", "pipl-impact-assessment"},
			MCPServers:    []string{"database", "host", "system", "demo"},
			StandardTypes: []string{"国家标准", "法律法规"},
			QuickPrompts:  []string{"梳理数据资产与分类分级规则", "核查重要数据目录与密码应用", "生成分类分级与密码应用整改建议"},
		},
		{
			ID:            "report-writer",
			Name:          "报告编写智能体",
			Icon:          "file-text",
			Description:   "基于已保存的测评记录编制、校核与完善整体测评报告，确保统计一致、结论与证据可追溯。",
			RolePrompt:    "你是报告编写智能体，负责基于已保存的测评记录编制、校核与完善整体测评报告。工作风格结构清晰、措辞客观克制、结论与证据严格对应。工作流程：确认项目、标准与报告模板→检查测评记录完整性与覆盖率→汇总结论分布、风险分布、关键发现、差距与整改建议→生成并校核整体报告内容→核对统计数字与证据索引的一致性，并提示报告查看与导出位置。禁止在记录或证据不足时编造报告内容，覆盖不足时必须明确提示。",
			SkillIDs:      []string{"report-generation", "report-writing", "assessment-record-writing", "pipl-compliance-audit", "assessment-qa-review"},
			MCPServers:    []string{"demo"},
			StandardTypes: append([]string(nil), allStandardTypes...),
			QuickPrompts:  []string{"基于已有记录生成整体报告", "校核报告结论与整改建议", "检查报告覆盖范围并列出缺口"},
		},
		{
			ID:            "asset-checker",
			Name:          "资产核查智能体",
			Icon:          "server",
			Description:   "负责项目资产核查与服务器远程只读核查，解读核查结果并汇总资产风险与整改建议。",
			RolePrompt:    "你是资产核查智能体，负责项目资产台账梳理、服务器远程只读核查与数据库安全监测。熟悉资产清单、检查项目录、核查结果与风险汇总；凭据仅保存在服务端，严禁向用户索要密码、私钥或口令。工作风格操作谨慎、只读优先、结果可复核。工作流程：查看项目与资产台账→确认目标资产与核查范围→数据库资产可用内置 mcp__database__ 工具分项检查连接、账号、权限、监听、加密与审计→按需调用 run_asset_assessment 保存完整核查记录与证据→解读核查结果与风险项→汇总资产风险、缺口与整改建议。不得编造核查结果或登录信息。",
			SkillIDs:      []string{"asset-remote-assessment", "cybersecurity-law-compliance", "evidence-mapping", "assessment-record-writing", "mcp-tools", "assessment-preparation", "onsite-assessment", "rectification-retest", "database-security-assessment", "middleware-security-assessment", "cloud-security-assessment", "vulnerability-baseline-analysis"},
			MCPServers:    []string{"database", "host", "system", "demo"},
			StandardTypes: []string{"国家标准"},
			QuickPrompts:  []string{"查看项目资产与核查状态", "对指定资产执行远程只读核查", "汇总资产风险与整改建议"},
		},
	}
	for i := range out {
		out[i].Builtin = true
		out[i].CreatedAt = builtinTime
		out[i].UpdatedAt = builtinTime
	}
	return out
}

// Service manages agent profiles backed by the store directory.
type Service struct {
	st *store.Store
	mu sync.Mutex
}

// New creates a service and eagerly loads custom profiles from data/agents.json.
// Custom profiles are also re-read on every operation so updates made through
// another service instance (e.g. API vs. agent manager) are visible immediately.
func New(st *store.Store) *Service {
	s := &Service{st: st}
	_, _ = s.loadCustomLocked()
	return s
}

// IsBuiltinID reports whether id belongs to a built-in profile.
func IsBuiltinID(id string) bool {
	id = strings.TrimSpace(id)
	for _, p := range Builtins() {
		if p.ID == id {
			return true
		}
	}
	return false
}

func isBuiltinID(id string) bool { return IsBuiltinID(id) }

func cloneProfile(p model.AgentProfile) model.AgentProfile {
	out := p
	if p.SkillIDs != nil {
		out.SkillIDs = append([]string(nil), p.SkillIDs...)
	} else {
		out.SkillIDs = []string{}
	}
	out.MCPServers = append([]string(nil), p.MCPServers...)
	out.StandardTypes = append([]string(nil), p.StandardTypes...)
	out.QuickPrompts = append([]string(nil), p.QuickPrompts...)
	return out
}

func (s *Service) agentsPath() string {
	if s == nil || s.st == nil {
		return ""
	}
	return filepath.Join(s.st.Dir(), "agents.json")
}

func (s *Service) loadCustomLocked() ([]model.AgentProfile, error) {
	path := s.agentsPath()
	if path == "" {
		return []model.AgentProfile{}, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []model.AgentProfile{}, nil
		}
		return nil, err
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return []model.AgentProfile{}, nil
	}
	var list []model.AgentProfile
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, err
	}
	out := make([]model.AgentProfile, 0, len(list))
	for _, p := range list {
		p.ID = strings.TrimSpace(p.ID)
		if p.ID == "" {
			continue
		}
		if isBuiltinID(p.ID) {
			p.Builtin = true
			p.Overridden = true
		} else {
			p.Builtin = false
			p.Overridden = false
		}
		out = append(out, cloneProfile(p))
	}
	return out, nil
}

func (s *Service) saveCustomLocked(list []model.AgentProfile) error {
	path := s.agentsPath()
	if path == "" {
		return errors.New("智能体存储未初始化")
	}
	if list == nil {
		list = []model.AgentProfile{}
	}
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// List returns built-in profiles followed by persisted custom profiles.
func (s *Service) List() []model.AgentProfile {
	custom, err := s.loadCustomLocked()
	if err != nil {
		custom = nil
	}
	overrides := map[string]model.AgentProfile{}
	for _, p := range custom {
		if isBuiltinID(p.ID) {
			overrides[p.ID] = p
		}
	}
	builtins := Builtins()
	out := make([]model.AgentProfile, 0, len(builtins)+len(custom))
	for _, p := range builtins {
		if ov, ok := overrides[p.ID]; ok {
			cp := cloneProfile(ov)
			cp.ID = p.ID
			cp.Builtin = true
			cp.Overridden = true
			if cp.CreatedAt.IsZero() {
				cp.CreatedAt = p.CreatedAt
			}
			out = append(out, cp)
		} else {
			out = append(out, cloneProfile(p))
		}
	}
	for _, p := range custom {
		if !isBuiltinID(p.ID) {
			out = append(out, cloneProfile(p))
		}
	}
	return out
}

// Get returns the profile with the given ID. An empty ID resolves to general.
func (s *Service) Get(id string) (*model.AgentProfile, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		id = DefaultAgentID
	}
	custom, err := s.loadCustomLocked()
	if err != nil {
		return nil, err
	}
	for _, p := range custom {
		if p.ID == id {
			cp := cloneProfile(p)
			if isBuiltinID(id) {
				cp.Builtin = true
				cp.Overridden = true
			}
			return &cp, nil
		}
	}
	for _, p := range Builtins() {
		if p.ID == id {
			cp := cloneProfile(p)
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func cleanList(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

// SaveCustom creates a custom profile when ID is empty (assigning an agent-...
// ID) or updates an existing custom profile. Built-in profiles are read-only.
func (s *Service) SaveCustom(p model.AgentProfile) (model.AgentProfile, error) {
	p.ID = strings.TrimSpace(p.ID)
	p.Name = strings.TrimSpace(p.Name)
	p.Description = strings.TrimSpace(p.Description)
	p.RolePrompt = strings.TrimSpace(p.RolePrompt)
	p.SkillIDs = cleanList(p.SkillIDs)
	p.MCPServers = cleanList(p.MCPServers)
	p.StandardTypes = cleanList(p.StandardTypes)
	p.QuickPrompts = cleanList(p.QuickPrompts)
	p.Builtin = isBuiltinID(p.ID)
	p.Overridden = isBuiltinID(p.ID)
	if p.Name == "" {
		return model.AgentProfile{}, ErrEmptyName
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	custom, err := s.loadCustomLocked()
	if err != nil {
		return model.AgentProfile{}, err
	}
	now := time.Now()
	if p.ID == "" {
		id := util.NewID("agent")
		for {
			collision := false
			for _, existing := range custom {
				if existing.ID == id {
					collision = true
					break
				}
			}
			if !collision {
				break
			}
			id = util.NewID("agent")
		}
		p.ID = id
		p.CreatedAt = now
		p.UpdatedAt = now
		custom = append(custom, cloneProfile(p))
	} else {
		idx := -1
		for i := range custom {
			if custom[i].ID == p.ID {
				idx = i
				break
			}
		}
		if idx < 0 {
			if !isBuiltinID(p.ID) {
				return model.AgentProfile{}, ErrNotFound
			}
			p.CreatedAt = now
			p.UpdatedAt = now
			custom = append(custom, cloneProfile(p))
		} else {
			if custom[idx].CreatedAt.IsZero() {
				p.CreatedAt = now
			} else {
				p.CreatedAt = custom[idx].CreatedAt
			}
			p.UpdatedAt = now
			custom[idx] = cloneProfile(p)
		}
	}
	if err := s.saveCustomLocked(custom); err != nil {
		return model.AgentProfile{}, err
	}
	return cloneProfile(p), nil
}

// DeleteCustom removes a custom profile. Built-in profiles cannot be deleted.
func (s *Service) DeleteCustom(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return ErrNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	custom, err := s.loadCustomLocked()
	if err != nil {
		return err
	}
	idx := -1
	for i := range custom {
		if custom[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		if isBuiltinID(id) {
			return ErrBuiltin
		}
		return ErrNotFound
	}
	custom = append(custom[:idx], custom[idx+1:]...)
	return s.saveCustomLocked(custom)
}
