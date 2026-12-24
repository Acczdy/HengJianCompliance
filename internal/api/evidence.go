package api

import (
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"data-security-assessor/internal/docparse"
	"data-security-assessor/internal/model"
	"data-security-assessor/internal/retrieval"
	"data-security-assessor/internal/util"
)

type uploadError struct {
	Filename string `json:"filename"`
	Error    string `json:"error"`
}

var errNoUploadFiles = errors.New("缺少文件字段 files")

func (s *Server) handleListEvidence(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListEvidence()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sc := s.scope(r)
	projectID := strings.TrimSpace(r.URL.Query().Get("project_id"))
	if projectID != "" {
		unbound := projectID == "none" || projectID == "__none__" || projectID == "__unbound__"
		if !unbound && !s.projectAccessible(projectID, sc) {
			writeJSON(w, http.StatusOK, map[string]any{"documents": []model.EvidenceMeta{}, "total": 0})
			return
		}
		filtered := make([]model.EvidenceMeta, 0, len(list))
		for i := range list {
			d := list[i]
			if !s.evidenceVisible(&d, sc) {
				continue
			}
			if unbound {
				if strings.TrimSpace(d.ProjectID) == "" {
					filtered = append(filtered, d)
				}
				continue
			}
			if d.ProjectID == projectID {
				filtered = append(filtered, d)
			}
		}
		list = filtered
	} else {
		filtered := make([]model.EvidenceMeta, 0, len(list))
		for i := range list {
			if s.evidenceVisible(&list[i], sc) {
				filtered = append(filtered, list[i])
			}
		}
		list = filtered
	}
	writeJSON(w, http.StatusOK, map[string]any{"documents": list})
}

func evidenceIDs(docs []model.EvidenceMeta) []string {
	out := make([]string, 0, len(docs))
	for _, d := range docs {
		if id := strings.TrimSpace(d.ID); id != "" {
			out = append(out, id)
		}
	}
	return out
}

// attachDocsToProject appends the given document IDs to a project's DocIDs
// (deduplicated) and saves the project. Returns the updated project.
func (s *Server) attachDocsToProject(projectID string, docIDs []string) (*model.Project, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" || len(docIDs) == 0 {
		if projectID == "" {
			return nil, errors.New("缺少项目")
		}
		if p, err := s.store.GetProject(projectID); err == nil {
			return p, nil
		}
		return nil, errors.New("未找到项目")
	}
	p, err := s.store.GetProject(projectID)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, id := range p.DocIDs {
		seen[id] = true
	}
	changed := false
	for _, id := range docIDs {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		p.DocIDs = append(p.DocIDs, id)
		seen[id] = true
		changed = true
	}
	if !changed {
		return p, nil
	}
	if err := s.store.SaveProject(p); err != nil {
		return nil, err
	}
	return p, nil
}

// detachDocFromProjectsAndSessions removes a document ID from every project
// and session reference after the document is deleted.
func (s *Server) detachDocFromProjectsAndSessions(docID string) {
	if strings.TrimSpace(docID) == "" {
		return
	}
	if projects, err := s.store.ListProjects(); err == nil {
		for _, p := range projects {
			if !containsString(p.DocIDs, docID) {
				continue
			}
			kept := removeString(p.DocIDs, docID)
			p.DocIDs = kept
			_ = s.store.SaveProject(&p)
		}
	}
	if sessions, err := s.store.ListSessions(); err == nil {
		for _, sess := range sessions {
			if !containsString(sess.DocIDs, docID) {
				continue
			}
			sess.DocIDs = removeString(sess.DocIDs, docID)
			_ = s.store.SaveSession(&sess)
		}
	}
}

func containsString(list []string, target string) bool {
	for _, v := range list {
		if v == target {
			return true
		}
	}
	return false
}

func removeString(list []string, target string) []string {
	out := make([]string, 0, len(list))
	for _, v := range list {
		if v != target {
			out = append(out, v)
		}
	}
	return out
}

// ingestEvidenceUpload parses a multipart upload, ingests each document into
// the evidence store and invalidates the retrieval cache. When resetAllSessions
// is true, all agent sessions are reset (document library changed globally);
// otherwise only the retrieval cache is invalidated so callers can reset a
// specific session without disrupting others.
type ingestMeta struct {
	Source    string
	OwnerID   string
	ProjectID string
	SessionID string
}

func (s *Server) ingestEvidenceUpload(r *http.Request, fieldNames []string, resetAllSessions bool, meta ingestMeta) (uploaded []model.EvidenceMeta, errs []uploadError, err error) {
	if err := r.ParseMultipartForm(256 << 20); err != nil {
		return nil, nil, fmt.Errorf("上传表单解析失败: %w", err)
	}
	var headers []*multipart.FileHeader
	for _, field := range fieldNames {
		if hs := r.MultipartForm.File[field]; len(hs) > 0 {
			headers = hs
			break
		}
	}
	if len(headers) == 0 {
		return nil, nil, errNoUploadFiles
	}
	uploaded = make([]model.EvidenceMeta, 0, len(headers))
	errs = []uploadError{}
	for _, fh := range headers {
		if fh.Size > 60<<20 {
			errs = append(errs, uploadError{Filename: fh.Filename, Error: "文件过大（最大 60MB）"})
			continue
		}
		f, openErr := fh.Open()
		if openErr != nil {
			errs = append(errs, uploadError{Filename: fh.Filename, Error: openErr.Error()})
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(f, 60<<20))
		f.Close()
		if readErr != nil {
			errs = append(errs, uploadError{Filename: fh.Filename, Error: readErr.Error()})
			continue
		}
		if !docparse.IsSupported(fh.Filename) {
			errs = append(errs, uploadError{Filename: fh.Filename, Error: "不支持的文件类型"})
			continue
		}
		text, parseErr := docparse.ParseBytes(data, fh.Filename)
		if parseErr != nil {
			errs = append(errs, uploadError{Filename: fh.Filename, Error: parseErr.Error()})
			continue
		}
		id := util.NewID("doc")
		uploadPath, saveErr := s.store.SaveUpload(id, fh.Filename, data)
		if saveErr != nil {
			errs = append(errs, uploadError{Filename: fh.Filename, Error: "保存文件失败: " + saveErr.Error()})
			continue
		}
		name := strings.TrimSuffix(filepath.Base(fh.Filename), filepath.Ext(fh.Filename))
		chunks := retrieval.ChunkText(text, 1000, 120)
		source := meta.Source
		if source == "" {
			source = "material_library"
		}
		doc := &model.EvidenceDoc{
			EvidenceMeta: model.EvidenceMeta{
				ID:        id,
				Name:      name,
				Filename:  filepath.Base(fh.Filename),
				Type:      strings.TrimPrefix(strings.ToLower(filepath.Ext(fh.Filename)), "."),
				Size:      int64(len(data)),
				Source:    source,
				ProjectID: meta.ProjectID,
				SessionID: meta.SessionID,
			},
			Text:   text,
			Chunks: chunks,
		}
		if saveErr := s.store.SaveEvidence(doc); saveErr != nil {
			s.store.RemoveUpload(uploadPath)
			errs = append(errs, uploadError{Filename: fh.Filename, Error: "保存索引失败: " + saveErr.Error()})
			continue
		}
		uploaded = append(uploaded, doc.EvidenceMeta)
	}
	if strings.TrimSpace(meta.ProjectID) != "" && len(uploaded) > 0 {
		if _, aerr := s.attachDocsToProject(meta.ProjectID, evidenceIDs(uploaded)); aerr != nil {
			errs = append(errs, uploadError{Filename: "(project)", Error: "关联项目材料失败: " + aerr.Error()})
		}
	}
	s.retr.Invalidate()
	if resetAllSessions {
		s.resetAgentSessions()
	}
	return uploaded, errs, nil
}

func (s *Server) handleUploadEvidence(w http.ResponseWriter, r *http.Request) {
	projectID := strings.TrimSpace(r.URL.Query().Get("project_id"))
	if err := r.ParseMultipartForm(256 << 20); err != nil {
		writeError(w, http.StatusBadRequest, "上传表单解析失败: "+err.Error())
		return
	}
	if v := strings.TrimSpace(r.FormValue("project_id")); v != "" {
		projectID = v
	}
	if projectID == "" {
		writeError(w, http.StatusBadRequest, "缺少 project_id，请先选择材料归属项目后再上传")
		return
	}
	sc := s.scope(r)
	p, perr := s.store.GetProject(projectID)
	if perr != nil || !s.projectVisible(p, sc) {
		writeError(w, http.StatusBadRequest, "所选项目不存在或无权访问")
		return
	}
	uploaded, errs, err := s.ingestEvidenceUpload(r, []string{"files", "file"}, true, ingestMeta{Source: "material_library", OwnerID: sc.User, ProjectID: p.ID})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	updated, aerr := s.attachDocsToProject(p.ID, evidenceIDs(uploaded))
	resp := map[string]any{"uploaded": uploaded, "errors": errs, "total": len(uploaded), "project_id": p.ID}
	if aerr == nil && updated != nil {
		resp["project"] = updated
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleGetEvidence(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	doc, err := s.store.GetEvidence(id)
	if err != nil || !s.evidenceVisible(&doc.EvidenceMeta, s.scope(r)) {
		writeError(w, http.StatusNotFound, "未找到材料")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"document": doc})
}

func (s *Server) handleDeleteEvidence(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	doc, err := s.store.GetEvidence(id)
	if err != nil || !s.evidenceVisible(&doc.EvidenceMeta, s.scope(r)) {
		writeError(w, http.StatusNotFound, "未找到材料")
		return
	}
	if err := s.store.DeleteEvidence(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.detachDocFromProjectsAndSessions(id)
	s.retr.Invalidate()
	s.resetAgentSessions()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleBatchDeleteEvidence(w http.ResponseWriter, r *http.Request) {
	var in struct {
		IDs []string `json:"ids"`
	}
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	ids := make([]string, 0, len(in.IDs))
	seen := make(map[string]bool, len(in.IDs))
	for _, raw := range in.IDs {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		writeError(w, http.StatusBadRequest, "ids 不能为空")
		return
	}
	sc := s.scope(r)
	deleted := 0
	var firstErr error
	for _, id := range ids {
		if doc, gerr := s.store.GetEvidence(id); gerr == nil && !s.evidenceVisible(&doc.EvidenceMeta, sc) {
			continue
		}
		if err := s.store.DeleteEvidence(id); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		deleted++
		s.detachDocFromProjectsAndSessions(id)
	}
	s.retr.Invalidate()
	s.resetAgentSessions()
	if firstErr != nil {
		writeError(w, http.StatusInternalServerError, firstErr.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": deleted})
}

func (s *Server) handleSearchEvidence(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Query  string   `json:"query"`
		TopK   int      `json:"top_k"`
		DocIDs []string `json:"doc_ids"`
	}
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if strings.TrimSpace(in.Query) == "" {
		writeError(w, http.StatusBadRequest, "query 不能为空")
		return
	}
	sc := s.scope(r)
	allowed := s.accessibleEvidenceIDs(sc)
	if len(allowed) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"hits": []any{}, "total": 0})
		return
	}
	if len(in.DocIDs) > 0 {
		filtered := make([]string, 0, len(in.DocIDs))
		for _, id := range in.DocIDs {
			id = strings.TrimSpace(id)
			if allowed[id] {
				filtered = append(filtered, id)
			}
		}
		if len(filtered) == 0 {
			writeJSON(w, http.StatusOK, map[string]any{"hits": []any{}, "total": 0})
			return
		}
		in.DocIDs = filtered
	} else {
		in.DocIDs = make([]string, 0, len(allowed))
		for id := range allowed {
			in.DocIDs = append(in.DocIDs, id)
		}
	}
	hits := s.retr.Search(in.Query, in.DocIDs, in.TopK)
	writeJSON(w, http.StatusOK, map[string]any{"hits": hits, "total": len(hits)})
}
