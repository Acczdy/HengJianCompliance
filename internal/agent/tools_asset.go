package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/norma/tool"

	"data-security-assessor/internal/asset"
	"data-security-assessor/internal/gateway"
	"data-security-assessor/internal/model"
	"data-security-assessor/internal/sensitive"
	"data-security-assessor/internal/util"
)

// assetMasker returns a helper that masks text for the given asset using the
// local gateway and the effective policy. When the gateway is unavailable it
// falls back to the rule-based sensitive layer.
func (m *Manager) assetMasker(asset *model.Asset, projectID string) (func(string) string, sensitive.Policy) {
	policy := m.policyForProject(projectID)
	mask := func(s string) string {
		if s == "" {
			return s
		}
		if m.gw != nil {
			out, _ := m.gw.MaskText(s, asset, policy)
			return out
		}
		out, _ := sensitive.MaskTextWithPolicy(s, policy)
		return out
	}
	return mask, policy
}

func (m *Manager) assetView(a model.Asset, policy sensitive.Policy) gateway.AssetView {
	if m.gw != nil {
		return m.gw.ViewForAI(a, policy)
	}
	return gateway.AssetView{
		AssetID:  a.ID,
		Name:     a.Name,
		Host:     a.Host,
		Port:     a.Port,
		OS:       a.OS,
		Username: a.Username,
	}
}

func (m *Manager) toolListAssets(defaultProjectID, owner string) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "list_assets",
		Description: "列出项目资产中的服务器资产及其测评结果状态（未测评/测评中/符合/部分符合/不符合/测评异常）、上次失败原因（last_error）、最近一次核查统计与当前进度。Linux 资产使用 SSH（默认 22）；Windows 资产默认端口 3389（RDP），通过本地采集脚本核查。当用户要求查看服务器资产、了解哪些主机尚未测评、或准备对服务器做远程核查时使用。返回的 host/username 为本地脱敏网关别名（如 host-xxx、user-xxx），credential_ref 为凭据引用（如 cred-xxx），用于后续调用 run_asset_assessment；绝不会返回真实主机地址、用户名、密码、私钥或口令。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"project_id": map[string]any{"type": "string", "description": "可选，项目 ID；当前会话绑定项目时默认使用项目，不传且未绑定时列出全部项目资产"},
			},
		},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: allowAll,
		Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			if m.assetSvc == nil {
				return tool.Errorf("资产服务未初始化"), nil
			}
			var in struct {
				ProjectID string `json:"project_id"`
			}
			_ = json.Unmarshal(raw, &in)
			projectID := strings.TrimSpace(in.ProjectID)
			if projectID == "" {
				projectID = defaultProjectID
			}
			if projectID != "" && !m.canAccessProject(owner, projectID) {
				return tool.Errorf("未找到项目或无权访问: " + projectID), nil
			}
			items, err := m.assetSvc.ListLedger(projectID)
			if err != nil {
				return tool.Errorf("读取资产清单失败: " + err.Error()), nil
			}
			type assetOut struct {
				AssetID          string         `json:"asset_id"`
				Name             string         `json:"name"`
				ProjectID        string         `json:"project_id,omitempty"`
				ProjectName      string         `json:"project_name,omitempty"`
				AssessmentStatus string         `json:"assessment_status"`
				Running          bool           `json:"running"`
				Progress         int            `json:"progress"`
				Total            int            `json:"total"`
				Completed        int            `json:"completed"`
				Passed           int            `json:"passed"`
				Warnings         int            `json:"warnings"`
				Failed           int            `json:"failed"`
				Errors           int            `json:"errors"`
				CurrentCheck     string         `json:"current_check,omitempty"`
				LastRunID        string         `json:"last_run_id,omitempty"`
				LastCheckedAt    *time.Time     `json:"last_checked_at,omitempty"`
				LastError        string         `json:"last_error,omitempty"`
				OS               string         `json:"os"`
				Port             int            `json:"port"`
				AssetType        string         `json:"asset_type,omitempty"`
				DBType           string         `json:"db_type,omitempty"`
				Environment      string         `json:"environment,omitempty"`
				Owner            string         `json:"owner,omitempty"`
				Department       string         `json:"department,omitempty"`
				Criticality      string         `json:"criticality,omitempty"`
				Tags             []string       `json:"tags,omitempty"`
				Enabled          bool           `json:"enabled"`
				Host             string         `json:"host,omitempty"`
				Username         string         `json:"username,omitempty"`
				CredentialRef    string         `json:"credential_ref,omitempty"`
				Masked           bool           `json:"masked"`
				HasCredential    bool           `json:"has_credential"`
				RiskCounts       map[string]int `json:"risk_counts,omitempty"`
			}
			byStatus := map[string]int{}
			out := make([]assetOut, 0, len(items))
			for _, it := range items {
				if !m.canAccessProject(owner, it.ProjectID) {
					continue
				}
				byStatus[it.AssessmentStatus]++
				policy := m.policyForProject(it.ProjectID)
				view := m.assetView(it.Asset, policy)
				port := view.Port
				if port <= 0 {
					port = it.Port
				}
				out = append(out, assetOut{
					AssetID:          it.ID,
					Name:             it.Name,
					ProjectID:        it.ProjectID,
					ProjectName:      it.ProjectName,
					AssessmentStatus: it.AssessmentStatus,
					Running:          it.Running,
					Progress:         it.Progress,
					Total:            it.Total,
					Completed:        it.Completed,
					Passed:           it.Passed,
					Warnings:         it.Warnings,
					Failed:           it.Failed,
					Errors:           it.Errors,
					CurrentCheck:     it.CurrentCheck,
					LastRunID:        it.LastRunID,
					LastCheckedAt:    it.LastCheckedAt,
					LastError:        it.LastError,
					OS:               it.OS,
					Port:             port,
					AssetType:        it.AssetType,
					DBType:           it.DBType,
					Environment:      it.Environment,
					Owner:            it.Owner,
					Department:       it.Department,
					Criticality:      it.Criticality,
					Tags:             it.Tags,
					Enabled:          it.Enabled,
					Host:             view.Host,
					Username:         view.Username,
					CredentialRef:    view.CredentialRef,
					Masked:           view.Masked,
					HasCredential:    it.HasPassword || it.HasPrivateKey,
					RiskCounts:       it.RiskCounts,
				})
			}
			return jsonResult(map[string]any{
				"project_id":       projectID,
				"assets":           out,
				"total":            len(out),
				"assets_by_status": byStatus,
				"note":             "资产凭据仅保存在服务端，不会返回；host/username/credential_ref 为本地脱敏网关别名（可直接传给 run_asset_assessment 的 asset_id 或 alias），服务端会本地解析为真实资产。Linux 服务器使用 SSH，Windows 使用 RDP 本地采集，数据库资产（asset_type=database，db_type=mysql/postgresql/redis/mongodb）直接连接数据库执行只读核查；核查结果会自动作为证据材料入库（source=remote_check）。",
			}), nil
		},
	})
}

func (m *Manager) toolGetAssetCheckCatalog() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "get_asset_check_catalog",
		Description: "获取资产检查项目录（标题、类别、标准参考、风险等级）。支持 Linux/Windows 主机检查，以及数据库资产检查（asset_type=database，db_type=mysql/postgresql/redis/mongodb）。检查项全部为内置只读白名单，不支持任意自定义命令；执行前可用本工具确认 check_ids。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"os":         map[string]any{"type": "string", "description": "操作系统：linux（默认）或 windows"},
				"asset_type": map[string]any{"type": "string", "description": "可选，资产类型；database 时返回数据库直连检查项"},
				"db_type":    map[string]any{"type": "string", "description": "可选，数据库类型：mysql、postgresql、redis、mongodb"},
			},
		},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: allowAll,
		Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			if m.assetSvc == nil {
				return tool.Errorf("资产服务未初始化"), nil
			}
			var in struct {
				OS        string `json:"os"`
				AssetType string `json:"asset_type"`
				DBType    string `json:"db_type"`
			}
			_ = json.Unmarshal(raw, &in)
			osName := strings.ToLower(strings.TrimSpace(in.OS))
			if osName != "windows" {
				osName = "linux"
			}
			checks := asset.CatalogForAssetType(in.AssetType, osName, in.DBType)
			resp := map[string]any{"os": osName, "checks": checks, "total": len(checks)}
			if strings.EqualFold(strings.TrimSpace(in.AssetType), "database") {
				resp["asset_type"] = "database"
				resp["db_type"] = strings.ToLower(strings.TrimSpace(in.DBType))
			}
			return jsonResult(resp), nil
		},
	})
}

func checkResultStatusText(status string) string {
	switch status {
	case "pass":
		return "通过"
	case "warn":
		return "警告"
	case "fail":
		return "不符合"
	case "error":
		return "执行异常"
	default:
		return "信息"
	}
}

func (m *Manager) toolRunAssetAssessment(defaultProjectID, owner string) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "run_asset_assessment",
		Description: "对资产清单中的服务器或数据库执行同步只读核查（内置白名单检查项，不执行任意命令）。Linux 服务器通过 SSH 按资产端口执行；数据库资产（asset_type=database，db_type=mysql/postgresql/redis/mongodb）通过数据库协议直连执行账号、监听、加密、审计等只读检查；Windows 服务器默认端口 3389（RDP），调用本工具会返回 RDP 本地采集指引。返回综合结论（符合/部分符合/不符合/测评异常）、各检查项状态与摘要，并自动将脱敏后的核查结果作为证据材料（source=remote_check）入库并关联到项目材料。asset_id 可传资产 ID，也可传 list_assets 返回的网关别名（host-xxx / user-xxx / cred-xxx），服务端会在本地解析为真实资产。核查完成后可继续调用 generate_standard_records 基于项目材料（含本次核查证据）生成测评记录，再生成整体报告。凭据只在服务端使用，不会返回，也不要在对话中向用户索要密码或私钥。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"asset_id":   map[string]any{"type": "string", "description": "资产 ID（来自 list_assets）或网关别名（host-xxx / user-xxx / cred-xxx）"},
				"alias":      map[string]any{"type": "string", "description": "可选，资产网关别名（来自 list_assets 的 host/username/credential_ref），可与 asset_id 二选一"},
				"check_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选，限定执行的检查项 ID（来自 get_asset_check_catalog）；不传则执行该操作系统全部检查项"},
				"project_id": map[string]any{"type": "string", "description": "可选，项目 ID；仅当资产未绑定项目时作为默认归属"},
			},
		},
		ReadOnly:    func(json.RawMessage) bool { return false },
		Concurrent:  func(json.RawMessage) bool { return false },
		Permissions: allowAll,
		Run: func(ctx context.Context, raw json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
			if m.assetSvc == nil {
				return tool.Errorf("资产服务未初始化"), nil
			}
			var in struct {
				AssetID   string   `json:"asset_id"`
				Alias     string   `json:"alias"`
				CheckIDs  []string `json:"check_ids"`
				ProjectID string   `json:"project_id"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return tool.Errorf("参数解析失败: " + err.Error()), nil
			}
			ref := strings.TrimSpace(in.AssetID)
			if ref == "" {
				ref = strings.TrimSpace(in.Alias)
			}
			if ref == "" {
				return tool.Errorf("asset_id 或 alias 不能为空（可先调用 list_assets 查看资产与别名）"), nil
			}
			var resolved *model.Asset
			var resolveErr error
			if m.gw != nil {
				resolved, resolveErr = m.gw.Resolve(ref)
			}
			if resolved == nil {
				a, err := m.store.GetAsset(ref)
				if err != nil {
					if resolveErr != nil {
						err = resolveErr
					}
					return tool.Errorf("未找到资产: " + ref + "（可先调用 list_assets 查看可用资产或别名）: " + err.Error()), nil
				}
				resolved = a
			}
			a := *resolved
			if strings.TrimSpace(a.ProjectID) != "" && !m.canAccessProject(owner, a.ProjectID) {
				return tool.Errorf("未找到资产或无权访问: " + ref), nil
			}
			if strings.TrimSpace(a.ProjectID) == "" {
				pid := strings.TrimSpace(in.ProjectID)
				if pid == "" {
					pid = defaultProjectID
				}
				if pid != "" {
					if !m.canAccessProject(owner, pid) {
						return tool.Errorf("未找到项目或无权访问: " + pid), nil
					}
					a.ProjectID = pid
					if p, perr := m.store.GetProject(pid); perr == nil {
						a.ProjectName = p.Name
					}
				} else if !m.fullDataAccess(owner) {
					return tool.Errorf("资产未绑定项目，无法核查"), nil
				}
			}
			if strings.EqualFold(strings.TrimSpace(a.OS), "windows") && !strings.EqualFold(strings.TrimSpace(a.AssetType), "database") {
				return jsonResult(map[string]any{
					"asset_id":     a.ID,
					"asset_name":   a.Name,
					"project_id":   a.ProjectID,
					"project_name": a.ProjectName,
					"status":       "needs_local_collector",
					"mode":         "local_collector",
					"conclusion":   "未核查",
					"total":        len(m.assetSvc.CatalogForAsset(a)),
					"completed":    0,
					"passed":       0,
					"warnings":     0,
					"failed":       0,
					"errors":       0,
					"results":      []any{},
					"message":      "Windows 资产默认端口 3389（RDP）。请到“资产核查”或项目工作台点击该资产的“开始核查”，下载 windows-check-collector.ps1，通过 RDP 登录目标机以管理员 PowerShell 运行，再上传桌面生成的 windows-check-result.json；系统会自动生成核查记录、结论与证据。",
				}), nil
			}
			if tc != nil && tc.Emit != nil {
				tc.Emit(tool.ProgressInfo{Message: fmt.Sprintf("开始对资产 %s 执行只读核查（共 %d 项检查）", a.Name, len(m.assetSvc.CatalogForAsset(a)))})
			}
			run, runErr := m.assetSvc.RunAssetAssessmentWithProgress(ctx, a, in.CheckIDs, nil, "ai", func(r *model.AssetCheckRun) {
				if tc == nil || tc.Emit == nil || r == nil || r.Status == "failed" || r.Status == "canceled" {
					return
				}
				if len(r.Results) > 0 && r.Results[len(r.Results)-1].CheckID == r.CurrentCheckID {
					last := r.Results[len(r.Results)-1]
					tc.Emit(tool.ProgressInfo{Message: fmt.Sprintf("已完成 %d/%d：%s（%s）", r.Completed, r.Total, last.Title, checkResultStatusText(last.Status))})
				} else if r.CurrentCheckTitle != "" {
					tc.Emit(tool.ProgressInfo{Message: fmt.Sprintf("正在检查 %d/%d：%s", r.Completed+1, r.Total, r.CurrentCheckTitle)})
				}
			})
			if runErr != nil {
				return tool.Errorf("远程核查失败: " + runErr.Error()), nil
			}
			if tc != nil && tc.Emit != nil && run != nil {
				tc.Emit(tool.ProgressInfo{Message: fmt.Sprintf("远程核查结束：%s（%s）", a.Name, run.Conclusion)})
			}
			mask, _ := m.assetMasker(&a, run.ProjectID)
			type resultOut struct {
				CheckID      string `json:"check_id"`
				Title        string `json:"title"`
				Category     string `json:"category,omitempty"`
				StandardHint string `json:"standard_hint,omitempty"`
				Status       string `json:"status"`
				Severity     string `json:"severity"`
				Summary      string `json:"summary"`
				Output       string `json:"output,omitempty"`
				DurationMs   int64  `json:"duration_ms,omitempty"`
			}
			results := make([]resultOut, 0, len(run.Results))
			for _, r := range run.Results {
				results = append(results, resultOut{
					CheckID: r.CheckID, Title: r.Title, Category: r.Category, StandardHint: r.StandardHint,
					Status: r.Status, Severity: r.Severity, Summary: mask(r.Summary),
					Output: util.TruncateRunes(strings.TrimSpace(mask(r.Output)), 2000), DurationMs: r.DurationMs,
				})
			}
			message := "远程只读核查完成，结果已保存并自动作为证据材料（source=remote_check）入库；可基于项目材料调用 generate_standard_records 生成/补齐测评记录。"
			if run.Status == "failed" {
				message = "远程核查未能完成（连接或认证失败），已记录为测评异常；请检查资产核查中的地址、端口与凭据配置。"
			}
			if run.Status == "canceled" {
				message = "远程核查已被用户停止，已取消本次任务；可稍后重新发起核查。"
			}
			return jsonResult(map[string]any{
				"run_id":          run.ID,
				"asset_id":        run.AssetID,
				"asset_name":      run.AssetName,
				"project_id":      run.ProjectID,
				"project_name":    run.ProjectName,
				"status":          run.Status,
				"conclusion":      run.Conclusion,
				"risk_level":      run.RiskLevel,
				"trigger":         run.Trigger,
				"sanitized":       run.Sanitized,
				"total":           run.Total,
				"completed":       run.Completed,
				"passed":          run.Passed,
				"warnings":        run.Warnings,
				"failed":          run.Failed,
				"errors":          run.Errors,
				"evidence_doc_id": run.EvidenceDocID,
				"error":           mask(run.Error),
				"started_at":      run.StartedAt.Format(time.RFC3339),
				"results":         results,
				"message":         message,
			}), nil
		},
	})
}

func (m *Manager) toolListAssetRuns(defaultProjectID, owner string) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "list_asset_runs",
		Description: "查询历史远程核查记录摘要，可按 asset_id 与 project_id 过滤。返回 run_id、资产、综合结论、状态统计、是否脱敏、证据文档 ID 与时间，便于引用最近一次核查结果或对比历史。摘要不包含真实主机地址与凭据。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"asset_id":   map[string]any{"type": "string", "description": "可选，资产 ID 或网关别名"},
				"project_id": map[string]any{"type": "string", "description": "可选，项目 ID；未指定 asset_id 且会话绑定项目时默认使用项目"},
				"limit":      map[string]any{"type": "integer", "description": "返回数量，默认 20，最大 200"},
			},
		},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: allowAll,
		Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			if m.assetSvc == nil {
				return tool.Errorf("资产服务未初始化"), nil
			}
			var in struct {
				AssetID   string `json:"asset_id"`
				ProjectID string `json:"project_id"`
				Limit     int    `json:"limit"`
			}
			_ = json.Unmarshal(raw, &in)
			projectID := strings.TrimSpace(in.ProjectID)
			assetID := strings.TrimSpace(in.AssetID)
			if assetID != "" && m.gw != nil {
				if a, err := m.gw.Resolve(assetID); err == nil && a != nil {
					assetID = a.ID
				}
			}
			if projectID == "" && assetID == "" {
				projectID = defaultProjectID
			}
			if projectID != "" && !m.canAccessProject(owner, projectID) {
				return tool.Errorf("未找到项目或无权访问: " + projectID), nil
			}
			if assetID != "" {
				if a, aerr := m.store.GetAsset(assetID); aerr != nil || !m.canAccessProject(owner, a.ProjectID) {
					return tool.Errorf("未找到资产或无权访问: " + assetID), nil
				}
			}
			runs, err := m.assetSvc.ListRuns(projectID, assetID, in.Limit)
			if err != nil {
				return tool.Errorf("读取远程核查记录失败: " + err.Error()), nil
			}
			assetsByID := map[string]*model.Asset{}
			assetFor := func(id string) *model.Asset {
				if a, ok := assetsByID[id]; ok {
					return a
				}
				a, err := m.store.GetAsset(id)
				if err != nil {
					assetsByID[id] = nil
					return nil
				}
				assetsByID[id] = a
				return a
			}
			type runItem struct {
				ID                string `json:"id"`
				AssetID           string `json:"asset_id"`
				AssetName         string `json:"asset_name,omitempty"`
				ProjectID         string `json:"project_id,omitempty"`
				Status            string `json:"status"`
				Trigger           string `json:"trigger,omitempty"`
				Sanitized         bool   `json:"sanitized"`
				Total             int    `json:"total"`
				Completed         int    `json:"completed"`
				Passed            int    `json:"passed"`
				Warnings          int    `json:"warnings"`
				Failed            int    `json:"failed"`
				Errors            int    `json:"errors"`
				Conclusion        string `json:"conclusion,omitempty"`
				RiskLevel         string `json:"risk_level,omitempty"`
				EvidenceDocID     string `json:"evidence_doc_id,omitempty"`
				Error             string `json:"error,omitempty"`
				CurrentCheckTitle string `json:"current_check_title,omitempty"`
				StartedAt         string `json:"started_at"`
				FinishedAt        string `json:"finished_at,omitempty"`
			}
			out := make([]runItem, 0, len(runs))
			for _, r := range runs {
				if !m.canAccessProject(owner, r.ProjectID) {
					continue
				}
				asset := assetFor(r.AssetID)
				if asset == nil && strings.TrimSpace(r.AssetHost) != "" {
					asset = &model.Asset{ID: r.AssetID, Name: r.AssetName, Host: r.AssetHost}
				}
				mask, _ := m.assetMasker(asset, r.ProjectID)
				item := runItem{
					ID: r.ID, AssetID: r.AssetID, AssetName: r.AssetName, ProjectID: r.ProjectID,
					Status: r.Status, Trigger: r.Trigger, Sanitized: r.Sanitized,
					Total: r.Total, Completed: r.Completed, Passed: r.Passed, Warnings: r.Warnings,
					Failed: r.Failed, Errors: r.Errors, Conclusion: r.Conclusion, RiskLevel: r.RiskLevel,
					EvidenceDocID: r.EvidenceDocID, Error: mask(r.Error), CurrentCheckTitle: r.CurrentCheckTitle,
					StartedAt: r.StartedAt.Format(time.RFC3339),
				}
				if r.FinishedAt != nil {
					item.FinishedAt = r.FinishedAt.Format(time.RFC3339)
				}
				out = append(out, item)
			}
			return jsonResult(map[string]any{"runs": out, "total": len(out)}), nil
		},
	})
}

func (m *Manager) toolGetAssetRun(owner string) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "get_asset_run",
		Description: "读取某次远程核查记录的完整结果，包括每个检查项的状态、风险等级、中文摘要、脱敏后的输出片段与证据文档 ID。asset_host 为本地网关别名（启用脱敏时），不会返回真实主机地址或凭据。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"run_id": map[string]any{"type": "string", "description": "远程核查记录 ID（来自 list_asset_runs 或 run_asset_assessment）"},
			},
			"required": []any{"run_id"},
		},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: allowAll,
		Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			if m.assetSvc == nil {
				return tool.Errorf("资产服务未初始化"), nil
			}
			var in struct {
				RunID string `json:"run_id"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return tool.Errorf("参数解析失败: " + err.Error()), nil
			}
			run, err := m.assetSvc.GetRun(strings.TrimSpace(in.RunID))
			if err != nil {
				return tool.Errorf("未找到远程核查记录: " + in.RunID), nil
			}
			if run.ProjectID != "" {
				if !m.canAccessProject(owner, run.ProjectID) {
					return tool.Errorf("未找到远程核查记录: " + in.RunID), nil
				}
			} else if asset, aerr := m.store.GetAsset(run.AssetID); aerr == nil && !m.canAccessProject(owner, asset.ProjectID) {
				return tool.Errorf("未找到远程核查记录: " + in.RunID), nil
			}
			var a *model.Asset
			if asset, aerr := m.store.GetAsset(run.AssetID); aerr == nil {
				a = asset
			}
			policy := m.policyForProject(run.ProjectID)
			if a == nil && strings.TrimSpace(run.AssetHost) != "" {
				a = &model.Asset{ID: run.AssetID, Name: run.AssetName, Host: run.AssetHost}
			}
			mask, _ := m.assetMasker(a, run.ProjectID)
			out := *run
			if a != nil && (a.Username != "" || m.gw != nil) {
				view := m.assetView(*a, policy)
				out.AssetHost = view.Host
			} else {
				out.AssetHost = mask(run.AssetHost)
			}
			out.Error = mask(run.Error)
			out.Results = make([]model.AssetCheckResult, len(run.Results))
			for i, r := range run.Results {
				r.Summary = mask(r.Summary)
				r.Output = mask(r.Output)
				out.Results[i] = r
			}
			return jsonResult(out), nil
		},
	})
}
