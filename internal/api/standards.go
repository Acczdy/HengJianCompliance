package api

import (
	"context"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"data-security-assessor/internal/docparse"
	"data-security-assessor/internal/model"
	"data-security-assessor/internal/util"
)

func rejectBuiltinStandard(w http.ResponseWriter, st *model.Standard) bool {
	if st != nil && st.Builtin {
		writeError(w, http.StatusBadRequest, "内置标准不可修改或删除")
		return true
	}
	return false
}

func (s *Server) handleListStandards(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListStandards()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"standards": list})
}

func (s *Server) handleUploadStandard(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(128 << 20); err != nil {
		writeError(w, http.StatusBadRequest, "上传表单解析失败: "+err.Error())
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "缺少文件字段 file")
		return
	}
	defer file.Close()
	if header.Size > 100<<20 {
		writeError(w, http.StatusBadRequest, "文件过大（最大 100MB）")
		return
	}
	if !docparse.IsSupported(header.Filename) {
		writeError(w, http.StatusBadRequest, "不支持的文件类型，支持 PDF、DOCX、XLSX、PPTX、TXT、MD、CSV、JSON、HTML")
		return
	}
	data, err := io.ReadAll(io.LimitReader(file, 100<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "读取文件失败: "+err.Error())
		return
	}
	text, err := docparse.ParseBytes(data, header.Filename)
	if err != nil {
		writeError(w, http.StatusBadRequest, "解析文件失败: "+err.Error())
		return
	}
	id := util.NewID("std")
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		name = strings.TrimSuffix(filepath.Base(header.Filename), filepath.Ext(header.Filename))
	}
	standardType := normalizeStandardType(r.FormValue("standard_type"))
	uploadPath, err := s.store.SaveUpload(id, header.Filename, data)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "保存文件失败: "+err.Error())
		return
	}
	st := &model.Standard{
		StandardMeta: model.StandardMeta{
			ID:           id,
			Name:         name,
			Filename:     filepath.Base(header.Filename),
			Size:         int64(len(data)),
			StandardType: standardType,
		},
		Text:       text,
		Indicators: []model.Indicator{},
	}
	if err := s.store.SaveStandard(st); err != nil {
		s.store.RemoveUpload(uploadPath)
		writeError(w, http.StatusInternalServerError, "保存标准失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"standard": st.StandardMeta,
		"message":  "上传成功，可点击“AI 解析指标”或“规则解析”抽取测评指标",
	})
}

func normalizeStandardType(raw string) string {
	switch strings.TrimSpace(raw) {
	case "国家标准", "行业标准", "法律法规", "自定义标准":
		return strings.TrimSpace(raw)
	default:
		return "自定义标准"
	}
}

func (s *Server) handleGetStandard(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st, err := s.store.GetStandard(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "未找到标准")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"standard": st})
}

func (s *Server) handleDeleteStandard(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if st, err := s.store.GetStandard(id); err == nil && rejectBuiltinStandard(w, st) {
		return
	}
	if err := s.store.DeleteStandard(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.resetAgentSessions()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleExtractIndicators(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if st, err := s.store.GetStandard(id); err != nil {
		writeError(w, http.StatusNotFound, "未找到标准")
		return
	} else if rejectBuiltinStandard(w, st) {
		return
	}
	var in struct {
		Mode       string `json:"mode"`
		ProviderID string `json:"provider_id"`
	}
	_ = readJSONBody(r, &in)
	if in.Mode == "" {
		in.Mode = "ai"
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Minute)
	defer cancel()
	st, result, err := s.assess.ExtractAndSave(ctx, id, in.Mode, in.ProviderID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.resetAgentSessions()
	writeJSON(w, http.StatusOK, map[string]any{
		"standard":   st.StandardMeta,
		"indicators": st.Indicators,
		"mode":       result.Mode,
		"warning":    result.Warning,
		"chunks":     result.Chunks,
		"count":      len(st.Indicators),
	})
}

func (s *Server) handleAddIndicator(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st, err := s.store.GetStandard(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "未找到标准")
		return
	}
	if rejectBuiltinStandard(w, st) {
		return
	}
	var in model.Indicator
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	in.Requirement = strings.TrimSpace(in.Requirement)
	if in.Requirement == "" {
		writeError(w, http.StatusBadRequest, "要求原文不能为空")
		return
	}
	if strings.TrimSpace(in.Title) == "" {
		in.Title = util.TruncateRunes(in.Requirement, 26)
	}
	in.ID = util.NewID("ind")
	in.StandardID = st.ID
	in.Source = "manual"
	in.Order = len(st.Indicators) + 1
	st.Indicators = append(st.Indicators, in)
	if err := s.store.SaveStandard(st); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"indicator": in, "count": len(st.Indicators)})
}

func (s *Server) handleUpdateIndicator(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	indID := r.PathValue("indID")
	st, err := s.store.GetStandard(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "未找到标准")
		return
	}
	if rejectBuiltinStandard(w, st) {
		return
	}
	var in model.Indicator
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	idx := -1
	for i := range st.Indicators {
		if st.Indicators[i].ID == indID {
			idx = i
			break
		}
	}
	if idx < 0 {
		writeError(w, http.StatusNotFound, "未找到指标")
		return
	}
	old := st.Indicators[idx]
	old.Clause = strings.TrimSpace(in.Clause)
	old.Title = strings.TrimSpace(in.Title)
	old.Requirement = strings.TrimSpace(in.Requirement)
	old.TestMethod = strings.TrimSpace(in.TestMethod)
	old.EvidenceRequired = strings.TrimSpace(in.EvidenceRequired)
	old.Category = strings.TrimSpace(in.Category)
	old.Level = strings.TrimSpace(in.Level)
	old.Notes = strings.TrimSpace(in.Notes)
	if old.Requirement == "" {
		writeError(w, http.StatusBadRequest, "要求原文不能为空")
		return
	}
	if old.Title == "" {
		old.Title = util.TruncateRunes(old.Requirement, 26)
	}
	st.Indicators[idx] = old
	if err := s.store.SaveStandard(st); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"indicator": old})
}

func (s *Server) handleDeleteIndicator(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	indID := r.PathValue("indID")
	st, err := s.store.GetStandard(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "未找到标准")
		return
	}
	if rejectBuiltinStandard(w, st) {
		return
	}
	out := st.Indicators[:0]
	found := false
	for _, ind := range st.Indicators {
		if ind.ID == indID {
			found = true
			continue
		}
		out = append(out, ind)
	}
	if !found {
		writeError(w, http.StatusNotFound, "未找到指标")
		return
	}
	for i := range out {
		out[i].Order = i + 1
	}
	st.Indicators = out
	if err := s.store.SaveStandard(st); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.store.DeleteRecordsByIndicator(id, indID)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
