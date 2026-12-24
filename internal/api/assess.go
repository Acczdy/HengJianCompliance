package api

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"data-security-assessor/internal/assess"
	"data-security-assessor/internal/model"
	"data-security-assessor/internal/util"
)

func (s *Server) handleListRecords(w http.ResponseWriter, r *http.Request) {
	projectID := r.URL.Query().Get("project_id")
	standardID := r.URL.Query().Get("standard_id")
	indicatorID := r.URL.Query().Get("indicator_id")
	list, err := s.store.ListRecords()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sc := s.scope(r)
	if projectID != "" && !s.projectAccessible(projectID, sc) {
		writeJSON(w, http.StatusOK, map[string]any{"records": []model.AssessmentRecord{}, "total": 0})
		return
	}
	out := make([]model.AssessmentRecord, 0, len(list))
	for _, rec := range list {
		if !s.recordVisible(&rec, sc) {
			continue
		}
		if projectID != "" && rec.ProjectID != projectID {
			continue
		}
		if standardID != "" && rec.StandardID != standardID {
			continue
		}
		if indicatorID != "" && rec.IndicatorID != indicatorID {
			continue
		}
		out = append(out, rec)
	}
	writeJSON(w, http.StatusOK, map[string]any{"records": out, "total": len(out)})
}

func (s *Server) handleGetRecord(w http.ResponseWriter, r *http.Request) {
	rec, err := s.store.GetRecord(r.PathValue("id"))
	if err != nil || !s.recordVisible(rec, s.scope(r)) {
		writeError(w, http.StatusNotFound, "未找到测评记录")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"record": rec})
}

func (s *Server) handleUpdateRecord(w http.ResponseWriter, r *http.Request) {
	rec, err := s.store.GetRecord(r.PathValue("id"))
	if err != nil || !s.recordVisible(rec, s.scope(r)) {
		writeError(w, http.StatusNotFound, "未找到测评记录")
		return
	}
	var in struct {
		Conclusion      *string             `json:"conclusion"`
		RiskLevel       *string             `json:"risk_level"`
		Analysis        *string             `json:"analysis"`
		Evidence        []model.EvidenceRef `json:"evidence"`
		Gaps            []string            `json:"gaps"`
		Recommendations []string            `json:"recommendations"`
		RecordText      *string             `json:"record_text"`
	}
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if in.Conclusion != nil {
		c := strings.TrimSpace(*in.Conclusion)
		switch c {
		case "符合", "部分符合", "不符合", "不适用":
			rec.Conclusion = c
		default:
			writeError(w, http.StatusBadRequest, "测评结论只能是：符合、部分符合、不符合、不适用")
			return
		}
	}
	if in.RiskLevel != nil {
		rec.RiskLevel = strings.TrimSpace(*in.RiskLevel)
	}
	if in.Analysis != nil {
		rec.Analysis = *in.Analysis
	}
	if in.Evidence != nil {
		rec.Evidence = in.Evidence
	}
	if in.Gaps != nil {
		rec.Gaps = in.Gaps
	}
	if in.Recommendations != nil {
		rec.Recommendations = in.Recommendations
	}
	if in.RecordText != nil {
		rec.RecordText = *in.RecordText
	}
	if err := s.store.SaveRecord(rec); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"record": rec})
}

func (s *Server) handleDeleteRecord(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if rec, err := s.store.GetRecord(id); err != nil || !s.recordVisible(rec, s.scope(r)) {
		writeError(w, http.StatusNotFound, "未找到测评记录")
		return
	}
	if err := s.store.DeleteRecord(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleGenerate(w http.ResponseWriter, r *http.Request) {
	var in assess.GenerateRequest
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	sc := s.scope(r)
	in.OwnerID = sc.User
	if in.ProjectID != "" && !s.projectAccessible(in.ProjectID, sc) {
		writeError(w, http.StatusNotFound, "未找到项目或无权访问")
		return
	}
	in.DocIDs = s.scopeDocIDs(in.DocIDs, in.ProjectID, sc)
	rec, err := s.assess.Generate(r.Context(), in)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"record": rec})
}

type generateAllRequest struct {
	ProjectID    string   `json:"project_id"`
	StandardID   string   `json:"standard_id"`
	IndicatorIDs []string `json:"indicator_ids"`
	DocIDs       []string `json:"doc_ids"`
	TopK         int      `json:"top_k"`
	ProviderID   string   `json:"provider_id"`
	Instructions string   `json:"instructions"`
	OnlyMissing  bool     `json:"only_missing"`
}

func (s *Server) handleGenerateAll(w http.ResponseWriter, r *http.Request) {
	var in generateAllRequest
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	sc := s.scope(r)
	projectID := strings.TrimSpace(in.ProjectID)
	var project *model.Project
	if projectID != "" {
		p, perr := s.store.GetProject(projectID)
		if perr != nil || !s.projectVisible(p, sc) {
			writeError(w, http.StatusNotFound, "未找到项目或无权访问")
			return
		}
		project = p
		if strings.TrimSpace(in.StandardID) == "" {
			in.StandardID = p.StandardID
		}
		if len(in.DocIDs) == 0 {
			in.DocIDs = p.DocIDs
		}
	}
	in.DocIDs = s.scopeDocIDs(in.DocIDs, projectID, sc)
	st, err := s.store.GetStandard(in.StandardID)
	if err != nil {
		writeError(w, http.StatusNotFound, "未找到标准")
		return
	}
	prov, pc, err := s.llm.Build(in.ProviderID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Count target indicators for the initial SSE progress event.
	indicators := st.Indicators
	if len(in.IndicatorIDs) > 0 {
		want := map[string]bool{}
		for _, id := range in.IndicatorIDs {
			want[id] = true
		}
		filtered := make([]model.Indicator, 0, len(indicators))
		for _, ind := range indicators {
			if want[ind.ID] {
				filtered = append(filtered, ind)
			}
		}
		indicators = filtered
	}
	if in.OnlyMissing {
		existing := map[string]bool{}
		if recs, e := s.store.ListRecords(); e == nil {
			for _, rec := range recs {
				if rec.StandardID != st.ID || rec.ProjectID != projectID || !s.recordVisible(&rec, sc) {
					continue
				}
				existing[rec.IndicatorID] = true
			}
		}
		filtered := make([]model.Indicator, 0, len(indicators))
		for _, ind := range indicators {
			if !existing[ind.ID] {
				filtered = append(filtered, ind)
			}
		}
		indicators = filtered
	}
	stream, err := newSSE(w)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	total := len(indicators)
	startEvent := map[string]any{
		"type": "start", "total": total, "standard_id": st.ID, "standard_name": st.Name, "model": pc.Model,
	}
	if project != nil {
		startEvent["project_id"] = project.ID
		startEvent["project_name"] = project.Name
	}
	_ = stream.send(startEvent)
	succeeded, failed := 0, 0
	res, batchErr := s.assess.GenerateBatch(r.Context(), prov, pc, assess.BatchRequest{
		OwnerID:      sc.User,
		ProjectID:    projectID,
		StandardID:   st.ID,
		IndicatorIDs: in.IndicatorIDs,
		DocIDs:       in.DocIDs,
		TopK:         in.TopK,
		OnlyMissing:  in.OnlyMissing,
		Instructions: in.Instructions,
	}, func(done, tot int, ind model.Indicator, rec *model.AssessmentRecord, genErr error) {
		if done == 0 {
			return
		}
		if genErr != nil {
			failed++
			_ = stream.send(map[string]any{
				"type": "indicator_error", "index": done, "total": tot,
				"indicator_id": ind.ID, "clause": ind.Clause, "title": ind.Title, "error": genErr.Error(),
			})
			return
		}
		succeeded++
		_ = stream.send(map[string]any{
			"type": "indicator_done", "index": done, "total": tot,
			"indicator_id": ind.ID, "clause": ind.Clause, "title": ind.Title,
			"record": map[string]any{
				"id": rec.ID, "conclusion": rec.Conclusion, "risk_level": rec.RiskLevel,
				"analysis": util.TruncateRunes(rec.Analysis, 400), "evidence_count": len(rec.Evidence),
				"updated_at": rec.UpdatedAt.Format(time.RFC3339),
			},
		})
	})
	if batchErr != nil && res == nil {
		_ = stream.send(map[string]any{"type": "error", "message": batchErr.Error()})
	}
	doneEvent := map[string]any{"type": "done", "total": total, "succeeded": succeeded, "failed": failed}
	if res != nil {
		doneEvent["succeeded"] = res.Succeeded
		doneEvent["failed"] = res.Failed
		doneEvent["total"] = res.Total
		if res.ProjectID != "" {
			doneEvent["project_id"] = res.ProjectID
			doneEvent["project_name"] = res.ProjectName
		}
		if res.Message != "" {
			doneEvent["message"] = res.Message
		}
	}
	_ = stream.send(doneEvent)
}

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	projectID := r.URL.Query().Get("project_id")
	standardID := r.URL.Query().Get("standard_id")
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "md"
	}
	var project *model.Project
	if projectID != "" {
		p, perr := s.store.GetProject(projectID)
		if perr != nil || !s.projectVisible(p, s.scope(r)) {
			writeError(w, http.StatusNotFound, "未找到项目或无权访问")
			return
		}
		project = p
		if standardID == "" {
			standardID = p.StandardID
		}
	}
	records, err := s.store.ListRecords()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sc := s.scope(r)
	var filtered []model.AssessmentRecord
	for _, rec := range records {
		if !s.recordVisible(&rec, sc) {
			continue
		}
		if projectID != "" && rec.ProjectID != projectID {
			continue
		}
		if standardID == "" || rec.StandardID == standardID {
			filtered = append(filtered, rec)
		}
	}
	if len(filtered) == 0 {
		writeError(w, http.StatusBadRequest, "没有可导出的测评记录")
		return
	}
	var st *model.Standard
	if standardID != "" {
		st, _ = s.store.GetStandard(standardID)
	}
	if project != nil && st != nil {
		copy := *st
		copy.Name = project.Name + "（" + st.Name + "）"
		st = &copy
	}
	data, contentType, filename, err := assess.Export(filtered, st, format)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", "attachment; filename=\"assessment-records."+extOf(format)+"\"; filename*=UTF-8''"+url.PathEscape(filename))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func extOf(format string) string {
	switch strings.ToLower(format) {
	case "markdown":
		return "md"
	case "xlsx":
		return "xlsx"
	case "csv":
		return "csv"
	case "json":
		return "json"
	default:
		return "md"
	}
}
