package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"

	"data-security-assessor/internal/assess"
	"data-security-assessor/internal/model"
	"data-security-assessor/internal/report"
	"data-security-assessor/internal/util"
)

func jsonResult(v any) tool.Result {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return tool.Errorf("序列化结果失败: " + err.Error())
	}
	return tool.Text(string(b))
}

func allowAll(context.Context, json.RawMessage, permission.Context) permission.Decision {
	return permission.Allowed()
}

func (m *Manager) buildTools(prov llm.Provider, pc model.ProviderConfig, projectID, standardID, owner string) []tool.CoreTool {
	return []tool.CoreTool{
		m.toolListStandards(),
		m.toolListProjects(owner),
		m.toolGetIndicators(),
		m.toolGetAssessmentTemplate(),
		m.toolListEvidence(owner),
		m.toolSearchEvidence(owner),
		m.toolGetEvidence(owner),
		m.toolGenerateRecord(prov, pc, projectID, owner),
		m.toolGenerateStandardRecords(prov, pc, projectID, owner),
		m.toolSaveRecord(pc, projectID, owner),
		m.toolListRecords(owner),
		m.toolGetRecord(owner),
		m.toolListReportTemplates(owner),
		m.toolListReports(projectID, owner),
		m.toolGenerateProjectReport(projectID, standardID, owner),
		m.toolListAssets(projectID, owner),
		m.toolGetAssetCheckCatalog(),
		m.toolRunAssetAssessment(projectID, owner),
		m.toolListAssetRuns(projectID, owner),
		m.toolGetAssetRun(owner),
	}
}

func (m *Manager) toolListProjects(owner string) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "list_projects",
		Description: "列出测评项目及其绑定的标准、材料数量和记录统计。当用户要求按项目测评或查看项目时使用；如果当前会话已绑定项目，系统上下文会给出 project_id，生成记录时工具会自动带上该 project_id。",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{}},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: allowAll,
		Run: func(_ context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			list := m.accessibleProjects(owner)
			if list == nil {
				return tool.Errorf("读取项目失败"), nil
			}
			recs, _ := m.store.ListRecords()
			sessions, _ := m.store.ListSessions()
			recCount := map[string]int{}
			for _, r := range recs {
				recCount[r.ProjectID]++
			}
			sessCount := map[string]int{}
			for _, se := range sessions {
				sessCount[se.ProjectID]++
			}
			type item struct {
				ID           string `json:"id"`
				Name         string `json:"name"`
				Description  string `json:"description,omitempty"`
				StandardID   string `json:"standard_id,omitempty"`
				StandardName string `json:"standard_name,omitempty"`
				DocCount     int    `json:"doc_count"`
				RecordCount  int    `json:"record_count"`
				SessionCount int    `json:"session_count"`
				UpdatedAt    string `json:"updated_at"`
			}
			out := make([]item, 0, len(list))
			for _, p := range list {
				out = append(out, item{ID: p.ID, Name: p.Name, Description: p.Description, StandardID: p.StandardID, StandardName: p.StandardName, DocCount: len(p.DocIDs), RecordCount: recCount[p.ID], SessionCount: sessCount[p.ID], UpdatedAt: p.UpdatedAt.Format(time.RFC3339)})
			}
			return jsonResult(map[string]any{"projects": out, "total": len(out)}), nil
		},
	})
}

func (m *Manager) toolListStandards() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "list_standards",
		Description: "列出标准库中的标准及其指标数量。标准包括系统内置标准（builtin=true，不可修改）和用户上传的标准（builtin=false）。生成测评记录前先用它确认 standard_id。",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: allowAll,
		Run: func(_ context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			list, err := m.store.ListStandards()
			if err != nil {
				return tool.Errorf("读取标准库失败: " + err.Error()), nil
			}
			type item struct {
				ID             string `json:"id"`
				Name           string `json:"name"`
				IndicatorCount int    `json:"indicator_count"`
				Chars          int    `json:"chars"`
				Builtin        bool   `json:"builtin"`
				StandardType   string `json:"standard_type,omitempty"`
				Source         string `json:"source,omitempty"`
				Version        string `json:"version,omitempty"`
				Description    string `json:"description,omitempty"`
				CreatedAt      string `json:"created_at"`
			}
			out := make([]item, 0, len(list))
			for _, s := range list {
				out = append(out, item{ID: s.ID, Name: s.Name, IndicatorCount: s.IndicatorCount, Chars: s.Chars, Builtin: s.Builtin, StandardType: s.StandardType, Source: s.Source, Version: s.Version, Description: s.Description, CreatedAt: s.CreatedAt.Format(time.RFC3339)})
			}
			return jsonResult(map[string]any{"standards": out, "total": len(out)}), nil
		},
	})
}

func (m *Manager) toolGetAssessmentTemplate() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "get_assessment_template",
		Description: "获取正式测评记录的标准模板（Markdown，包含基本信息、测评指标与要求、测评方法、测评内容与证据、测评结论、存在问题、整改建议、证据索引等章节）。当用户询问测评记录模板、格式或需要按模板输出记录时使用。",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: allowAll,
		Run: func(_ context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			return jsonResult(map[string]any{"content": assess.RecordTemplate()}), nil
		},
	})
}

func (m *Manager) toolGetIndicators() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "get_indicators",
		Description: "获取指定标准的测评指标列表，可按关键词过滤并分页。返回指标 id、条款号、名称、要求原文、测评方法、证据要求等。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"standard_id": map[string]any{"type": "string", "description": "标准 ID（来自 list_standards）"},
				"query":       map[string]any{"type": "string", "description": "可选关键词，匹配条款号、名称、要求原文"},
				"offset":      map[string]any{"type": "integer", "description": "分页偏移，默认 0"},
				"limit":       map[string]any{"type": "integer", "description": "返回数量，默认 50，最大 200"},
			},
			"required": []any{"standard_id"},
		},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: allowAll,
		Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var in struct {
				StandardID string `json:"standard_id"`
				Query      string `json:"query"`
				Offset     int    `json:"offset"`
				Limit      int    `json:"limit"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return tool.Errorf("参数解析失败: " + err.Error()), nil
			}
			st, err := m.store.GetStandard(in.StandardID)
			if err != nil {
				return tool.Errorf("未找到标准: " + in.StandardID), nil
			}
			q := strings.ToLower(strings.TrimSpace(in.Query))
			filtered := make([]model.Indicator, 0, len(st.Indicators))
			for _, ind := range st.Indicators {
				if q == "" || strings.Contains(strings.ToLower(ind.Clause+" "+ind.Title+" "+ind.Requirement+" "+ind.Category), q) {
					filtered = append(filtered, ind)
				}
			}
			if in.Offset < 0 {
				in.Offset = 0
			}
			if in.Limit <= 0 {
				in.Limit = 50
			}
			if in.Limit > 200 {
				in.Limit = 200
			}
			end := in.Offset + in.Limit
			if end > len(filtered) {
				end = len(filtered)
			}
			page := []model.Indicator{}
			if in.Offset < len(filtered) {
				page = filtered[in.Offset:end]
			}
			return jsonResult(map[string]any{
				"standard_id": st.ID,
				"standard":    st.Name,
				"total":       len(filtered),
				"offset":      in.Offset,
				"indicators":  page,
			}), nil
		},
	})
}

func (m *Manager) toolListEvidence(owner string) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "list_evidence",
		Description: "列出材料库中已上传的制度文档、技术材料及其片段数量。",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{}},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: allowAll,
		Run: func(_ context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			list, err := m.store.ListEvidence()
			if err != nil {
				return tool.Errorf("读取材料库失败: " + err.Error()), nil
			}
			out := make([]model.EvidenceMeta, 0, len(list))
			for i := range list {
				if m.canAccessEvidence(owner, &list[i]) {
					out = append(out, list[i])
				}
			}
			return jsonResult(map[string]any{"documents": out, "total": len(out)}), nil
		},
	})
}

func (m *Manager) toolSearchEvidence(owner string) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "search_evidence",
		Description: "按关键词检索已上传材料中的证据片段，使用中文二元分词与 BM25 排序。生成测评记录或核对证据时使用。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"query":   map[string]any{"type": "string", "description": "检索关键词，可直接使用指标名称和要求原文"},
				"top_k":   map[string]any{"type": "integer", "description": "返回片段数，默认 6，最大 20"},
				"doc_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选，限定检索的材料 ID"},
			},
			"required": []any{"query"},
		},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: allowAll,
		Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var in struct {
				Query  string   `json:"query"`
				TopK   int      `json:"top_k"`
				DocIDs []string `json:"doc_ids"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return tool.Errorf("参数解析失败: " + err.Error()), nil
			}
			if in.TopK <= 0 {
				in.TopK = 6
			}
			if in.TopK > 20 {
				in.TopK = 20
			}
			if !m.fullDataAccess(owner) {
				allowed := m.allowedEvidenceIDs(owner)
				if len(allowed) == 0 {
					return jsonResult(map[string]any{"query": in.Query, "hits": []any{}, "total": 0}), nil
				}
				if len(in.DocIDs) > 0 {
					filtered := make([]string, 0, len(in.DocIDs))
					for _, id := range in.DocIDs {
						if allowed[strings.TrimSpace(id)] {
							filtered = append(filtered, strings.TrimSpace(id))
						}
					}
					if len(filtered) == 0 {
						return jsonResult(map[string]any{"query": in.Query, "hits": []any{}, "total": 0}), nil
					}
					in.DocIDs = filtered
				} else {
					ids := make([]string, 0, len(allowed))
					for id := range allowed {
						ids = append(ids, id)
					}
					in.DocIDs = ids
				}
			}
			hits := m.retr.Search(in.Query, in.DocIDs, in.TopK)
			type hitOut struct {
				Ref        string  `json:"ref"`
				DocID      string  `json:"doc_id"`
				DocName    string  `json:"doc_name"`
				ChunkIndex int     `json:"chunk_index"`
				Score      float64 `json:"score"`
				Text       string  `json:"text"`
			}
			out := make([]hitOut, 0, len(hits))
			for i, h := range hits {
				out = append(out, hitOut{
					Ref:        fmt.Sprintf("E%d", i+1),
					DocID:      h.DocID,
					DocName:    h.DocName,
					ChunkIndex: h.ChunkIndex,
					Score:      h.Score,
					Text:       util.TruncateRunes(strings.TrimSpace(h.Text), 1500),
				})
			}
			return jsonResult(map[string]any{"query": in.Query, "hits": out, "total": len(out)}), nil
		},
	})
}

func (m *Manager) toolGetEvidence(owner string) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "get_evidence_document",
		Description: "读取某份材料文档的正文片段，用于核对上下文。可按字符偏移与长度分页。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"doc_id": map[string]any{"type": "string", "description": "材料 ID"},
				"offset": map[string]any{"type": "integer", "description": "起始字符偏移，默认 0"},
				"limit":  map[string]any{"type": "integer", "description": "读取字符数，默认 12000，最大 30000"},
			},
			"required": []any{"doc_id"},
		},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: allowAll,
		Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var in struct {
				DocID  string `json:"doc_id"`
				Offset int    `json:"offset"`
				Limit  int    `json:"limit"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return tool.Errorf("参数解析失败: " + err.Error()), nil
			}
			doc, err := m.store.GetEvidence(in.DocID)
			if err != nil || !m.canAccessEvidence(owner, &doc.EvidenceMeta) {
				return tool.Errorf("未找到材料: " + in.DocID), nil
			}
			if in.Offset < 0 {
				in.Offset = 0
			}
			if in.Limit <= 0 {
				in.Limit = 12000
			}
			if in.Limit > 30000 {
				in.Limit = 30000
			}
			r := []rune(doc.Text)
			if in.Offset > len(r) {
				in.Offset = len(r)
			}
			end := in.Offset + in.Limit
			if end > len(r) {
				end = len(r)
			}
			return jsonResult(map[string]any{
				"doc_id":     doc.ID,
				"doc_name":   doc.Name,
				"total":      len(r),
				"offset":     in.Offset,
				"text":       string(r[in.Offset:end]),
				"truncated":  end < len(r),
				"updated_at": doc.UpdatedAt.Format(time.RFC3339),
			}), nil
		},
	})
}

func (m *Manager) toolGenerateRecord(prov llm.Provider, pc model.ProviderConfig, defaultProjectID, owner string) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "generate_assessment_record",
		Description: "根据指定标准中的单个指标和已上传材料，自动检索证据、调用模型生成结构化测评记录并保存入库。仅用于单条指标；需要批量生成某标准全部或多个指标的记录时请使用 generate_standard_records。内置标准与上传标准均可使用。若当前会话属于某个项目，记录会自动归入该项目。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"project_id":   map[string]any{"type": "string", "description": "可选，项目 ID；当前会话绑定项目时默认使用项目"},
				"standard_id":  map[string]any{"type": "string", "description": "标准 ID"},
				"indicator_id": map[string]any{"type": "string", "description": "指标 ID"},
				"doc_ids":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选，限定使用的材料 ID"},
				"top_k":        map[string]any{"type": "integer", "description": "检索证据片段数量，默认 8"},
				"instructions": map[string]any{"type": "string", "description": "可选，额外的测评要求或关注点"},
			},
			"required": []any{"standard_id", "indicator_id"},
		},
		ReadOnly:    func(json.RawMessage) bool { return false },
		Concurrent:  func(json.RawMessage) bool { return false },
		Permissions: allowAll,
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var in assess.GenerateRequest
			if err := json.Unmarshal(raw, &in); err != nil {
				return tool.Errorf("参数解析失败: " + err.Error()), nil
			}
			if strings.TrimSpace(in.ProjectID) == "" {
				in.ProjectID = defaultProjectID
			}
			if in.ProjectID != "" && !m.canAccessProject(owner, in.ProjectID) {
				return tool.Errorf("未找到项目或无权访问: " + in.ProjectID), nil
			}
			in.OwnerID = owner
			in.DocIDs = m.scopeEvidenceIDs(owner, in.DocIDs, in.ProjectID)
			rec, err := m.assess.GenerateWithProvider(ctx, prov, pc, in)
			if err != nil {
				return tool.Errorf("生成测评记录失败: " + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"record_id":       rec.ID,
				"project_id":      rec.ProjectID,
				"project_name":    rec.ProjectName,
				"standard_id":     rec.StandardID,
				"indicator_id":    rec.IndicatorID,
				"clause":          rec.Clause,
				"title":           rec.IndicatorTitle,
				"conclusion":      rec.Conclusion,
				"risk_level":      rec.RiskLevel,
				"analysis":        rec.Analysis,
				"gaps":            rec.Gaps,
				"recommendations": rec.Recommendations,
				"record_text":     rec.RecordText,
				"saved":           true,
			}), nil
		},
	})
}

func (m *Manager) toolGenerateStandardRecords(prov llm.Provider, pc model.ProviderConfig, defaultProjectID, owner string) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "generate_standard_records",
		Description: "批量生成某个标准下多条指标的测评记录并逐条保存入库，适用于一次性处理整个标准或指定多个指标。可通过 indicator_ids 限定指标、通过 only_missing 仅补生成尚无记录的指标。内置标准和用户上传标准均支持。若当前会话绑定项目，会自动归入该项目；记录按模板保存，支持进度推送。单条生成请使用 generate_assessment_record。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"project_id":    map[string]any{"type": "string", "description": "可选，项目 ID；当前会话绑定项目时默认使用项目"},
				"standard_id":   map[string]any{"type": "string", "description": "标准 ID（来自 list_standards）；若提供了项目且项目已绑定标准，可不填"},
				"indicator_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选，限定要生成的指标 ID 列表；不传则处理该标准全部指标"},
				"doc_ids":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选，限定使用的材料 ID；不传时若绑定了项目则使用项目材料"},
				"top_k":         map[string]any{"type": "integer", "description": "每条指标检索证据片段数量，默认 8"},
				"only_missing":  map[string]any{"type": "boolean", "description": "可选，为 true 时跳过已有测评记录的指标（用于中断后续跑/补齐）"},
				"instructions":  map[string]any{"type": "string", "description": "可选，额外的测评要求或关注点"},
			},
		},
		ReadOnly:    func(json.RawMessage) bool { return false },
		Concurrent:  func(json.RawMessage) bool { return false },
		Permissions: allowAll,
		Run: func(ctx context.Context, raw json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
			var in assess.BatchRequest
			if err := json.Unmarshal(raw, &in); err != nil {
				return tool.Errorf("参数解析失败: " + err.Error()), nil
			}
			if strings.TrimSpace(in.ProjectID) == "" {
				in.ProjectID = defaultProjectID
			}
			if strings.TrimSpace(in.StandardID) == "" && strings.TrimSpace(in.ProjectID) == "" {
				return tool.Errorf("standard_id 不能为空；如果当前会话绑定项目，可直接指定 project_id"), nil
			}
			if in.ProjectID != "" && !m.canAccessProject(owner, in.ProjectID) {
				return tool.Errorf("未找到项目或无权访问: " + in.ProjectID), nil
			}
			in.OwnerID = owner
			in.DocIDs = m.scopeEvidenceIDs(owner, in.DocIDs, in.ProjectID)
			res, err := m.assess.GenerateBatch(ctx, prov, pc, in, func(done, total int, ind model.Indicator, rec *model.AssessmentRecord, genErr error) {
				if tc == nil || tc.Emit == nil {
					return
				}
				if done == 0 {
					tc.Emit(tool.ProgressInfo{Message: fmt.Sprintf("开始批量生成：共 %d 条指标（并发处理，完成后自动保存）", total)})
					return
				}
				if genErr != nil {
					tc.Emit(tool.ProgressInfo{Message: fmt.Sprintf("失败 %d/%d：%s %s — %s", done, total, ind.Clause, ind.Title, genErr.Error())})
					return
				}
				conclusion := ""
				if rec != nil {
					conclusion = rec.Conclusion
				}
				tc.Emit(tool.ProgressInfo{Message: fmt.Sprintf("已完成 %d/%d：%s %s — %s", done, total, ind.Clause, ind.Title, conclusion)})
			})
			if err != nil {
				if res != nil {
					return jsonResult(map[string]any{
						"standard_id":   res.StandardID,
						"standard_name": res.StandardName,
						"project_id":    res.ProjectID,
						"project_name":  res.ProjectName,
						"total":         res.Total,
						"succeeded":     res.Succeeded,
						"failed":        res.Failed,
						"records":       res.Records,
						"errors":        res.Errors,
						"interrupted":   true,
						"message":       "批量生成被中断，已完成的记录已保存；可使用 only_missing=true 继续生成未完成指标",
					}), nil
				}
				return tool.Errorf("批量生成失败: " + err.Error()), nil
			}
			return jsonResult(res), nil
		},
	})
}

func (m *Manager) toolSaveRecord(pc model.ProviderConfig, defaultProjectID, owner string) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "save_assessment_record",
		Description: "保存或更新一条人工整理的结构化测评记录。仅在你已经形成明确结论和分析时使用；常规生成请使用 generate_assessment_record。当前会话绑定项目时记录自动归入项目。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"project_id":      map[string]any{"type": "string", "description": "可选，项目 ID；当前会话绑定项目时默认使用项目"},
				"standard_id":     map[string]any{"type": "string"},
				"indicator_id":    map[string]any{"type": "string"},
				"conclusion":      map[string]any{"type": "string", "description": "符合 | 部分符合 | 不符合 | 不适用"},
				"risk_level":      map[string]any{"type": "string", "description": "高 | 中 | 低"},
				"analysis":        map[string]any{"type": "string"},
				"evidence":        map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
				"gaps":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"recommendations": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"record_text":     map[string]any{"type": "string"},
			},
			"required": []any{"standard_id", "indicator_id", "conclusion", "analysis"},
		},
		ReadOnly:    func(json.RawMessage) bool { return false },
		Concurrent:  func(json.RawMessage) bool { return false },
		Permissions: allowAll,
		Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var in struct {
				ProjectID       string              `json:"project_id"`
				StandardID      string              `json:"standard_id"`
				IndicatorID     string              `json:"indicator_id"`
				Conclusion      string              `json:"conclusion"`
				RiskLevel       string              `json:"risk_level"`
				Analysis        string              `json:"analysis"`
				Evidence        []model.EvidenceRef `json:"evidence"`
				Gaps            []string            `json:"gaps"`
				Recommendations []string            `json:"recommendations"`
				RecordText      string              `json:"record_text"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return tool.Errorf("参数解析失败: " + err.Error()), nil
			}
			if strings.TrimSpace(in.ProjectID) == "" {
				in.ProjectID = defaultProjectID
			}
			projectName := ""
			if in.ProjectID != "" {
				if p, perr := m.store.GetProject(in.ProjectID); perr == nil && m.canAccessProject(owner, in.ProjectID) {
					projectName = p.Name
				} else {
					return tool.Errorf("未找到项目或无权访问: " + in.ProjectID), nil
				}
			}
			st, err := m.store.GetStandard(in.StandardID)
			if err != nil {
				return tool.Errorf("未找到标准: " + in.StandardID), nil
			}
			var ind *model.Indicator
			for i := range st.Indicators {
				if st.Indicators[i].ID == in.IndicatorID {
					ind = &st.Indicators[i]
					break
				}
			}
			if ind == nil {
				return tool.Errorf("未找到指标: " + in.IndicatorID), nil
			}
			rec := &model.AssessmentRecord{
				OwnerID:         owner,
				ProjectID:       in.ProjectID,
				ProjectName:     projectName,
				StandardID:      st.ID,
				StandardName:    st.Name,
				IndicatorID:     ind.ID,
				IndicatorTitle:  ind.Title,
				Clause:          ind.Clause,
				Requirement:     ind.Requirement,
				Conclusion:      in.Conclusion,
				RiskLevel:       in.RiskLevel,
				Analysis:        in.Analysis,
				Evidence:        in.Evidence,
				Gaps:            in.Gaps,
				Recommendations: in.Recommendations,
				RecordText:      in.RecordText,
				Model:           pc.Model,
				Provider:        pc.Name,
			}
			if existing, e := m.store.FindRecordInProjectForOwner(in.ProjectID, st.ID, ind.ID, owner); e == nil {
				rec.ID = existing.ID
				rec.CreatedAt = existing.CreatedAt
				if existing.OwnerID != "" {
					rec.OwnerID = existing.OwnerID
				}
			}
			if err := m.store.SaveRecord(rec); err != nil {
				return tool.Errorf("保存失败: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"record_id": rec.ID, "saved": true, "conclusion": rec.Conclusion}), nil
		},
	})
}

func (m *Manager) toolListRecords(owner string) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "list_assessment_records",
		Description: "查询已保存的测评记录摘要，可按项目、标准或指标过滤。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"project_id":   map[string]any{"type": "string"},
				"standard_id":  map[string]any{"type": "string"},
				"indicator_id": map[string]any{"type": "string"},
				"limit":        map[string]any{"type": "integer"},
			},
		},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: allowAll,
		Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var in struct {
				ProjectID   string `json:"project_id"`
				StandardID  string `json:"standard_id"`
				IndicatorID string `json:"indicator_id"`
				Limit       int    `json:"limit"`
			}
			_ = json.Unmarshal(raw, &in)
			if in.Limit <= 0 {
				in.Limit = 50
			}
			if in.Limit > 500 {
				in.Limit = 500
			}
			list, err := m.store.ListRecords()
			if err != nil {
				return tool.Errorf("读取记录失败: " + err.Error()), nil
			}
			type item struct {
				ID             string `json:"id"`
				ProjectID      string `json:"project_id,omitempty"`
				ProjectName    string `json:"project_name,omitempty"`
				StandardID     string `json:"standard_id"`
				StandardName   string `json:"standard_name"`
				IndicatorID    string `json:"indicator_id"`
				Clause         string `json:"clause"`
				IndicatorTitle string `json:"indicator_title"`
				Conclusion     string `json:"conclusion"`
				RiskLevel      string `json:"risk_level"`
				UpdatedAt      string `json:"updated_at"`
			}
			var out []item
			for i := range list {
				r := list[i]
				if !m.canAccessRecord(owner, &r) {
					continue
				}
				if in.ProjectID != "" && r.ProjectID != in.ProjectID {
					continue
				}
				if in.StandardID != "" && r.StandardID != in.StandardID {
					continue
				}
				if in.IndicatorID != "" && r.IndicatorID != in.IndicatorID {
					continue
				}
				out = append(out, item{ID: r.ID, ProjectID: r.ProjectID, ProjectName: r.ProjectName, StandardID: r.StandardID, StandardName: r.StandardName, IndicatorID: r.IndicatorID, Clause: r.Clause, IndicatorTitle: r.IndicatorTitle, Conclusion: r.Conclusion, RiskLevel: r.RiskLevel, UpdatedAt: r.UpdatedAt.Format(time.RFC3339)})
				if len(out) >= in.Limit {
					break
				}
			}
			return jsonResult(map[string]any{"records": out, "total": len(out)}), nil
		},
	})
}

func (m *Manager) toolGetRecord(owner string) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "get_assessment_record",
		Description: "读取一条测评记录的完整内容，包括证据引用、差距、建议和测评记录正文。",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"record_id": map[string]any{"type": "string"}},
			"required":   []any{"record_id"},
		},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: allowAll,
		Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var in struct {
				RecordID string `json:"record_id"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return tool.Errorf("参数解析失败: " + err.Error()), nil
			}
			rec, err := m.store.GetRecord(in.RecordID)
			if err != nil || !m.canAccessRecord(owner, rec) {
				return tool.Errorf("未找到记录: " + in.RecordID), nil
			}
			return jsonResult(rec), nil
		},
	})
}

func (m *Manager) toolListReportTemplates(owner string) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "list_report_templates",
		Description: "列出可用的整体测评报告模板（Markdown 模板），返回 id、名称、说明、是否内置及模板内容长度。生成整体报告前可用它确认 template_id；不指定时默认使用 builtin-report-standard（完整版），另有 builtin-report-djbh（等级保护风格）、builtin-report-brief（简洁版）、builtin-report-djbh-level1/2/3（一/二/三级等保模板），以及 builtin-report-gbt45577/gbt43697/gbt39786/pipl/pipl-audit/data-security-law/cybersecurity-law/crossborder 等各测评类型模板；生成时可按项目绑定标准选择。",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{}},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: allowAll,
		Run: func(_ context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			list, err := m.store.ListReportTemplates()
			if err != nil {
				return tool.Errorf("读取报告模板失败: " + err.Error()), nil
			}
			type item struct {
				ID            string `json:"id"`
				Name          string `json:"name"`
				Description   string `json:"description,omitempty"`
				Builtin       bool   `json:"builtin"`
				ContentLength int    `json:"content_length"`
			}
			out := make([]item, 0, len(list))
			for i := range list {
				t := list[i]
				if !m.canAccessTemplate(owner, &t) {
					continue
				}
				out = append(out, item{
					ID:            t.ID,
					Name:          t.Name,
					Description:   t.Description,
					Builtin:       t.Builtin,
					ContentLength: len([]rune(t.Content)),
				})
			}
			return jsonResult(map[string]any{"templates": out, "total": len(out)}), nil
		},
	})
}

func (m *Manager) toolListReports(defaultProjectID, owner string) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "list_reports",
		Description: "查询已生成的整体测评报告摘要列表，可按 project_id 过滤（未指定时默认当前会话项目，若无项目则列出全部报告）。返回报告 id、标题、项目、标准、报告模板、记录数、结论分布、风险统计与更新时间，便于在聊天中引用已生成的报告。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"project_id": map[string]any{"type": "string", "description": "可选，项目 ID；当前会话绑定项目时默认使用项目"},
			},
		},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: allowAll,
		Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var in struct {
				ProjectID string `json:"project_id"`
			}
			_ = json.Unmarshal(raw, &in)
			projectID := strings.TrimSpace(in.ProjectID)
			if projectID == "" {
				projectID = defaultProjectID
			}
			list, err := m.store.ListReports()
			if err != nil {
				return tool.Errorf("读取报告失败: " + err.Error()), nil
			}
			type item struct {
				ID                  string         `json:"id"`
				Title               string         `json:"title"`
				ProjectID           string         `json:"project_id,omitempty"`
				ProjectName         string         `json:"project_name,omitempty"`
				StandardID          string         `json:"standard_id,omitempty"`
				StandardName        string         `json:"standard_name,omitempty"`
				TemplateID          string         `json:"template_id"`
				TemplateName        string         `json:"template_name"`
				RecordCount         int            `json:"record_count"`
				RecordsByConclusion map[string]int `json:"records_by_conclusion"`
				RiskCounts          map[string]int `json:"risk_counts"`
				UpdatedAt           string         `json:"updated_at"`
			}
			out := make([]item, 0)
			for i := range list {
				r := list[i]
				if !m.canAccessReport(owner, &r) {
					continue
				}
				if projectID != "" && r.ProjectID != projectID {
					continue
				}
				out = append(out, item{
					ID:                  r.ID,
					Title:               r.Title,
					ProjectID:           r.ProjectID,
					ProjectName:         r.ProjectName,
					StandardID:          r.StandardID,
					StandardName:        r.StandardName,
					TemplateID:          r.TemplateID,
					TemplateName:        r.TemplateName,
					RecordCount:         r.RecordCount,
					RecordsByConclusion: r.RecordsByConclusion,
					RiskCounts:          r.RiskCounts,
					UpdatedAt:           r.UpdatedAt.Format(time.RFC3339),
				})
			}
			return jsonResult(map[string]any{"reports": out, "total": len(out)}), nil
		},
	})
}

func (m *Manager) toolGenerateProjectReport(defaultProjectID, defaultStandardID, owner string) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "generate_project_report",
		Description: "根据已保存的测评记录生成最终的整体测评报告（完整 Markdown 报告）并保存入库。注意：它生成的是面向整体的最终报告（汇总所有指标记录、统计结论与风险、主要问题、差距与整改建议、证据索引），不是单条指标测评记录；单条记录请使用 generate_assessment_record，批量记录请使用 generate_standard_records。当用户要求生成报告、整体报告、汇总报告、评估报告或导出报告时使用本工具，且需先生成测评记录。默认汇总当前项目（或指定 project_id）的全部测评记录并按标准指标顺序组织；未绑定项目时按 standard_id 汇总无项目的标准测评记录。可指定 template_id（默认 builtin-report-standard，完整版；另有 builtin-report-djbh 等保风格、builtin-report-brief 简洁版、builtin-report-djbh-level1/2/3 分等级等保模板，以及 gbt45577、gbt43697、gbt39786、pipl、pipl-audit、data-security-law、cybersecurity-law、crossborder 专用模板）以及 title、report_date。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"project_id":  map[string]any{"type": "string", "description": "可选，项目 ID；当前会话绑定项目时默认使用项目"},
				"standard_id": map[string]any{"type": "string", "description": "可选，标准 ID；当前会话绑定标准时默认使用该标准（仅在无项目时生效，有项目时自动使用项目绑定的标准）"},
				"template_id": map[string]any{"type": "string", "description": "可选，报告模板 ID（来自 list_report_templates），默认 builtin-report-standard"},
				"title":       map[string]any{"type": "string", "description": "可选，报告标题；默认使用项目名称或标准名称 + 测评报告"},
				"report_date": map[string]any{"type": "string", "description": "可选，报告日期，格式 YYYY-MM-DD；默认当天"},
			},
		},
		ReadOnly:    func(json.RawMessage) bool { return false },
		Concurrent:  func(json.RawMessage) bool { return false },
		Permissions: allowAll,
		Run: func(_ context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var in report.GenerateReportRequest
			if err := json.Unmarshal(raw, &in); err != nil {
				return tool.Errorf("参数解析失败: " + err.Error()), nil
			}
			if strings.TrimSpace(in.ProjectID) == "" {
				in.ProjectID = defaultProjectID
			}
			if strings.TrimSpace(in.StandardID) == "" {
				in.StandardID = defaultStandardID
			}
			if strings.TrimSpace(in.TemplateID) == "" {
				in.TemplateID = report.DefaultTemplateID
			}
			if in.ProjectID != "" && !m.canAccessProject(owner, in.ProjectID) {
				return tool.Errorf("未找到项目或无权访问: " + in.ProjectID), nil
			}
			if m.store != nil {
				if tpl, terr := m.store.GetReportTemplate(in.TemplateID); terr != nil || !m.canAccessTemplate(owner, tpl) {
					return tool.Errorf("所选报告模板不存在或无权使用: " + in.TemplateID), nil
				}
			}
			if m.reportSvc == nil {
				return tool.Errorf("报告服务未初始化"), nil
			}
			if !m.fullDataAccess(owner) {
				in.OwnerID = owner
			}
			rpt, err := m.reportSvc.Generate(in)
			if err != nil {
				return tool.Errorf("生成整体报告失败: " + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"report_id":             rpt.ID,
				"title":                 rpt.Title,
				"project_name":          rpt.ProjectName,
				"standard_name":         rpt.StandardName,
				"template_name":         rpt.TemplateName,
				"record_count":          rpt.RecordCount,
				"records_by_conclusion": rpt.RecordsByConclusion,
				"risk_counts":           rpt.RiskCounts,
				"saved":                 true,
				"message":               "整体报告已生成并保存，可在报告页面查看、编辑和导出",
			}), nil
		},
	})
}
