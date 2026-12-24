package api

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/report"
	"data-security-assessor/internal/util"
)

func (s *Server) handleListReportTemplates(w http.ResponseWriter, r *http.Request) {
	list, err := s.report.ListTemplates()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取报告模板失败: "+err.Error())
		return
	}
	sc := s.scope(r)
	out := make([]model.ReportTemplate, 0, len(list))
	for i := range list {
		if s.templateVisible(&list[i], sc) {
			out = append(out, list[i])
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"templates": out, "total": len(out)})
}

func (s *Server) handleCreateReportTemplate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Content     string `json:"content"`
	}
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	tpl, err := s.report.CreateTemplateWithOwner(in.Name, in.Description, in.Content, s.scope(r).User)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"template": tpl})
}

func (s *Server) handleGetReportTemplate(w http.ResponseWriter, r *http.Request) {
	tpl, err := s.report.GetTemplate(r.PathValue("id"))
	if err != nil || !s.templateVisible(tpl, s.scope(r)) {
		if err != nil && !errors.Is(err, report.ErrTemplateNotFound) {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeError(w, http.StatusNotFound, "未找到报告模板")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"template": tpl})
}

func (s *Server) handleUpdateReportTemplate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sc := s.scope(r)
	cur, curErr := s.report.GetTemplate(id)
	if curErr != nil || !s.templateVisible(cur, sc) {
		writeError(w, http.StatusNotFound, "未找到报告模板")
		return
	}
	if cur.Builtin && !sc.Bypass && !sc.Admin {
		writeError(w, http.StatusForbidden, "仅管理员可以修改内置报告模板")
		return
	}
	var in struct {
		Name        *string `json:"name"`
		Description *string `json:"description"`
		Content     *string `json:"content"`
	}
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	tpl, err := s.report.UpdateTemplate(id, in.Name, in.Description, in.Content)
	if err != nil {
		if errors.Is(err, report.ErrTemplateNotFound) {
			writeError(w, http.StatusNotFound, "未找到报告模板")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"template": tpl})
}

func (s *Server) handleDeleteReportTemplate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sc := s.scope(r)
	tpl, err := s.report.GetTemplate(id)
	if err != nil || !s.templateVisible(tpl, sc) {
		if err != nil && !errors.Is(err, report.ErrTemplateNotFound) {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeError(w, http.StatusNotFound, "未找到报告模板")
		return
	}
	if err := s.report.DeleteTemplate(id); err != nil {
		if errors.Is(err, report.ErrTemplateBuiltin) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if errors.Is(err, report.ErrTemplateNotFound) {
			writeError(w, http.StatusNotFound, "未找到报告模板")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type reportSummary struct {
	ID                  string         `json:"id"`
	Title               string         `json:"title"`
	ProjectID           string         `json:"project_id"`
	ProjectName         string         `json:"project_name"`
	StandardID          string         `json:"standard_id"`
	StandardName        string         `json:"standard_name"`
	TemplateID          string         `json:"template_id"`
	TemplateName        string         `json:"template_name"`
	RecordCount         int            `json:"record_count"`
	RecordsByConclusion map[string]int `json:"records_by_conclusion"`
	RiskCounts          map[string]int `json:"risk_counts"`
	CreatedAt           time.Time      `json:"created_at"`
	UpdatedAt           time.Time      `json:"updated_at"`
}

func toReportSummary(rpt model.Report) reportSummary {
	return reportSummary{
		ID:                  rpt.ID,
		Title:               rpt.Title,
		ProjectID:           rpt.ProjectID,
		ProjectName:         rpt.ProjectName,
		StandardID:          rpt.StandardID,
		StandardName:        rpt.StandardName,
		TemplateID:          rpt.TemplateID,
		TemplateName:        rpt.TemplateName,
		RecordCount:         rpt.RecordCount,
		RecordsByConclusion: rpt.RecordsByConclusion,
		RiskCounts:          rpt.RiskCounts,
		CreatedAt:           rpt.CreatedAt,
		UpdatedAt:           rpt.UpdatedAt,
	}
}

func (s *Server) handleListReports(w http.ResponseWriter, r *http.Request) {
	projectID := strings.TrimSpace(r.URL.Query().Get("project_id"))
	standardID := strings.TrimSpace(r.URL.Query().Get("standard_id"))
	list, err := s.report.ListReports()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取报告失败: "+err.Error())
		return
	}
	sc := s.scope(r)
	if projectID != "" && !s.projectAccessible(projectID, sc) {
		writeJSON(w, http.StatusOK, map[string]any{"reports": []reportSummary{}, "total": 0})
		return
	}
	out := make([]reportSummary, 0, len(list))
	for i := range list {
		rpt := list[i]
		if !s.reportVisible(&rpt, sc) {
			continue
		}
		if projectID != "" && rpt.ProjectID != projectID {
			continue
		}
		if standardID != "" && rpt.StandardID != standardID {
			continue
		}
		out = append(out, toReportSummary(rpt))
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": out, "total": len(out)})
}

func (s *Server) handleGetReport(w http.ResponseWriter, r *http.Request) {
	rpt, err := s.report.GetReport(r.PathValue("id"))
	if err != nil || !s.reportVisible(rpt, s.scope(r)) {
		if err != nil && !errors.Is(err, report.ErrReportNotFound) {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeError(w, http.StatusNotFound, "未找到报告")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"report": rpt})
}

func (s *Server) handleGenerateReport(w http.ResponseWriter, r *http.Request) {
	var in report.GenerateReportRequest
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	sc := s.scope(r)
	if in.ProjectID != "" && !s.projectAccessible(in.ProjectID, sc) {
		writeError(w, http.StatusNotFound, "未找到项目或无权访问")
		return
	}
	if strings.TrimSpace(in.TemplateID) != "" && !s.canUseTemplate(in.TemplateID, sc) {
		writeError(w, http.StatusBadRequest, "所选报告模板不存在或无权使用")
		return
	}
	if !sc.Bypass && !sc.Admin {
		in.OwnerID = sc.User
	}
	rpt, err := s.report.Generate(in)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"report": rpt})
}

func (s *Server) handleUpdateReport(w http.ResponseWriter, r *http.Request) {
	if cur, err := s.report.GetReport(r.PathValue("id")); err != nil || !s.reportVisible(cur, s.scope(r)) {
		writeError(w, http.StatusNotFound, "未找到报告")
		return
	}
	var in struct {
		Title   *string `json:"title"`
		Content *string `json:"content"`
	}
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	rpt, err := s.report.UpdateReport(r.PathValue("id"), in.Title, in.Content)
	if err != nil {
		if errors.Is(err, report.ErrReportNotFound) {
			writeError(w, http.StatusNotFound, "未找到报告")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"report": rpt})
}

func (s *Server) handleDeleteReport(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if cur, err := s.report.GetReport(id); err != nil || !s.reportVisible(cur, s.scope(r)) {
		writeError(w, http.StatusNotFound, "未找到报告")
		return
	}
	if err := s.report.DeleteReport(id); err != nil {
		if errors.Is(err, report.ErrReportNotFound) {
			writeError(w, http.StatusNotFound, "未找到报告")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleExportReport(w http.ResponseWriter, r *http.Request) {
	rpt, err := s.report.GetReport(r.PathValue("id"))
	if err != nil || !s.reportVisible(rpt, s.scope(r)) {
		if err != nil && !errors.Is(err, report.ErrReportNotFound) {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeError(w, http.StatusNotFound, "未找到报告")
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "md"
	}
	baseName := strings.TrimSpace(rpt.Title)
	if baseName == "" {
		baseName = "测评报告"
	}
	baseName = strings.TrimSuffix(baseName, ".md")
	baseName = strings.TrimSuffix(baseName, ".html")
	baseName = strings.TrimSuffix(baseName, ".docx")
	safe := util.SafeFilename(baseName)
	if strings.TrimSpace(safe) == "" || safe == "file" {
		safe = "report"
	}
	switch format {
	case "md", "markdown":
		filename := safe + ".md"
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=\"report.md\"; filename*=UTF-8''"+url.PathEscape(filename))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(rpt.Content))
	case "html", "htm":
		data, err := report.RenderHTML(rpt.Title, rpt.Content)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		filename := safe + ".html"
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", "inline; filename=\"report.html\"; filename*=UTF-8''"+url.PathEscape(filename))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	case "docx", "word":
		data, err := report.RenderDOCX(rpt.Title, rpt.Content)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		filename := safe + ".docx"
		w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
		w.Header().Set("Content-Disposition", "attachment; filename=\"report.docx\"; filename*=UTF-8''"+url.PathEscape(filename))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	default:
		writeError(w, http.StatusBadRequest, "不支持的导出格式: "+format)
	}
}
