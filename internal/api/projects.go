package api

import (
	"net/http"
	"strings"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/sensitive"
)

func (s *Server) projectSummary(p model.Project, sc dataScope) model.ProjectSummary {
	sum := model.ProjectSummary{
		Project:             p,
		RecordsByConclusion: map[string]int{"符合": 0, "部分符合": 0, "不符合": 0, "不适用": 0},
	}
	docs, _ := s.store.ListEvidence()
	validDocs := map[string]bool{}
	for _, d := range docs {
		validDocs[d.ID] = true
	}
	for _, id := range p.DocIDs {
		if validDocs[id] {
			sum.EvidenceCount++
		}
	}
	if recs, err := s.store.ListRecords(); err == nil {
		for _, r := range recs {
			if r.ProjectID == p.ID {
				sum.RecordCount++
				sum.RecordsByConclusion[r.Conclusion]++
			}
		}
	}
	if sessions, err := s.store.ListSessions(); err == nil {
		for i := range sessions {
			sess := sessions[i]
			if sess.ProjectID == p.ID && s.sessionVisible(&sess, sc) {
				sum.SessionCount++
			}
		}
	}
	if s.asset != nil {
		if items, err := s.asset.ListLedger(p.ID); err == nil {
			sum.AssetCount = len(items)
			if len(items) > 0 {
				by := map[string]int{}
				for _, it := range items {
					by[it.AssessmentStatus]++
				}
				sum.AssetsByStatus = by
			}
		}
	}
	return sum
}

func (s *Server) handleListProjects(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(r)
	list := s.accessibleProjects(sc)
	out := make([]model.ProjectSummary, 0, len(list))
	for _, p := range list {
		out = append(out, s.projectSummary(p, sc))
	}
	writeJSON(w, http.StatusOK, map[string]any{"projects": out, "total": len(out), "current_user": sc.User, "is_admin": sc.Admin})
}

func (s *Server) handleCreateProject(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		StandardID  string   `json:"standard_id"`
		DocIDs      []string `json:"doc_ids"`
	}
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "项目名称不能为空")
		return
	}
	sc := s.scope(r)
	p := &model.Project{
		OwnerID:     sc.User,
		Name:        name,
		Description: strings.TrimSpace(in.Description),
		StandardID:  strings.TrimSpace(in.StandardID),
		DocIDs:      in.DocIDs,
	}
	if p.StandardID != "" {
		st, err := s.store.GetStandard(p.StandardID)
		if err != nil {
			writeError(w, http.StatusBadRequest, "所选标准不存在")
			return
		}
		p.StandardName = st.Name
	}
	p.DocIDs = s.filterEvidenceIDsScoped(p.DocIDs, sc)
	if err := s.store.SaveProject(p); err != nil {
		writeError(w, http.StatusInternalServerError, "保存项目失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"project": p, "summary": s.projectSummary(*p, sc)})
}

func (s *Server) handleGetProject(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(r)
	p, err := s.store.GetProject(r.PathValue("id"))
	if err != nil || !s.projectVisible(p, sc) {
		writeError(w, http.StatusNotFound, "未找到项目")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"project": p, "summary": s.projectSummary(*p, sc)})
}

func (s *Server) handleUpdateProject(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(r)
	p, err := s.store.GetProject(r.PathValue("id"))
	if err != nil || !s.projectVisible(p, sc) {
		writeError(w, http.StatusNotFound, "未找到项目")
		return
	}
	var in struct {
		Name        *string  `json:"name"`
		Description *string  `json:"description"`
		StandardID  *string  `json:"standard_id"`
		DocIDs      []string `json:"doc_ids"`
	}
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if in.Name != nil {
		name := strings.TrimSpace(*in.Name)
		if name == "" {
			writeError(w, http.StatusBadRequest, "项目名称不能为空")
			return
		}
		p.Name = name
	}
	if in.Description != nil {
		p.Description = strings.TrimSpace(*in.Description)
	}
	if in.StandardID != nil {
		sid := strings.TrimSpace(*in.StandardID)
		if sid != "" {
			st, err := s.store.GetStandard(sid)
			if err != nil {
				writeError(w, http.StatusBadRequest, "所选标准不存在")
				return
			}
			p.StandardName = st.Name
		} else {
			p.StandardName = ""
		}
		p.StandardID = sid
	}
	if in.DocIDs != nil {
		p.DocIDs = s.filterEvidenceIDsScoped(in.DocIDs, sc)
	}
	if err := s.store.SaveProject(p); err != nil {
		writeError(w, http.StatusInternalServerError, "保存项目失败: "+err.Error())
		return
	}
	s.resetAgentSessions()
	writeJSON(w, http.StatusOK, map[string]any{"project": p, "summary": s.projectSummary(*p, sc)})
}

func (s *Server) handleDeleteProject(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, err := s.store.GetProject(id)
	if err != nil || !s.projectVisible(p, s.scope(r)) {
		writeError(w, http.StatusNotFound, "未找到项目")
		return
	}
	if !s.canManageProject(p, s.scope(r)) {
		writeError(w, http.StatusForbidden, "仅项目所有者可以删除项目")
		return
	}
	if err := s.store.DeleteProject(id); err != nil {
		writeError(w, http.StatusInternalServerError, "删除项目失败: "+err.Error())
		return
	}
	s.resetAgentSessions()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleUploadProjectEvidence(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, err := s.store.GetProject(id)
	if err != nil || !s.projectVisible(p, s.scope(r)) {
		writeError(w, http.StatusNotFound, "未找到项目")
		return
	}
	sc := s.scope(r)
	uploaded, errs, uploadErr := s.ingestEvidenceUpload(r, []string{"files", "file"}, false, ingestMeta{Source: "project", ProjectID: p.ID, OwnerID: sc.User})
	if uploadErr != nil {
		writeError(w, http.StatusBadRequest, uploadErr.Error())
		return
	}
	updated, aerr := s.attachDocsToProject(p.ID, evidenceIDs(uploaded))
	if aerr != nil {
		writeError(w, http.StatusInternalServerError, "更新项目材料失败: "+aerr.Error())
		return
	}
	if updated != nil {
		p = updated
	}
	s.resetAgentSessions()
	writeJSON(w, http.StatusOK, map[string]any{
		"uploaded": uploaded,
		"errors":   errs,
		"total":    len(uploaded),
		"project":  p,
	})
}

func (s *Server) filterEvidenceIDs(ids []string) []string {
	return s.filterEvidenceIDsScoped(ids, dataScope{Bypass: true})
}

func (s *Server) filterEvidenceIDsScoped(ids []string, sc dataScope) []string {
	if len(ids) == 0 {
		return []string{}
	}
	docs, _ := s.store.ListEvidence()
	valid := map[string]bool{}
	for i := range docs {
		if s.evidenceVisible(&docs[i], sc) {
			valid[docs[i].ID] = true
		}
	}
	out := make([]string, 0, len(ids))
	seen := map[string]bool{}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] || !valid[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

func (s *Server) cleanRuleIDs(ids []string) []string {
	if len(ids) == 0 {
		return nil
	}
	known := map[string]bool{}
	if rules, _, _, _, err := s.mergedSensitiveRules(); err == nil {
		for _, r := range rules {
			known[r.ID] = true
		}
	} else {
		for _, r := range sensitive.RuleCatalog() {
			known[r.ID] = true
		}
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] || !known[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (s *Server) handleProjectShareCandidates(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(r)
	writeJSON(w, http.StatusOK, map[string]any{"users": s.shareCandidates(sc)})
}

// handleShareProject replaces the project's shared member list. Only the
// project owner (or an administrator) can manage sharing.
func (s *Server) handleShareProject(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(r)
	p, err := s.store.GetProject(r.PathValue("id"))
	if err != nil || !s.projectVisible(p, sc) {
		writeError(w, http.StatusNotFound, "未找到项目")
		return
	}
	if !s.canManageProject(p, sc) {
		writeError(w, http.StatusForbidden, "仅项目所有者可以管理共享成员")
		return
	}
	var in struct {
		Usernames  []string `json:"usernames"`
		SharedWith []string `json:"shared_with"`
	}
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	raw := in.Usernames
	if len(raw) == 0 {
		raw = in.SharedWith
	}
	validUsers := map[string]string{}
	if s.auth != nil {
		for _, u := range s.auth.ListUsers() {
			if !u.Disabled {
				validUsers[strings.ToLower(u.Username)] = u.Username
			}
		}
	}
	owner := p.OwnerID
	if owner == "" && sc.Admin && sc.User != "" {
		owner = sc.User
	}
	ownerKey := strings.ToLower(owner)
	seen := map[string]bool{}
	shared := make([]string, 0, len(raw))
	for _, name := range raw {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		canonical := name
		if s.auth != nil {
			var ok bool
			canonical, ok = validUsers[strings.ToLower(name)]
			if !ok {
				writeError(w, http.StatusBadRequest, "共享用户不存在或已停用: "+name)
				return
			}
		}
		key := strings.ToLower(canonical)
		if key == ownerKey || seen[key] {
			continue
		}
		seen[key] = true
		shared = append(shared, canonical)
	}
	p.OwnerID = owner
	p.SharedWith = shared
	if err := s.store.SaveProject(p); err != nil {
		writeError(w, http.StatusInternalServerError, "保存共享设置失败: "+err.Error())
		return
	}
	s.resetAgentSessions()
	writeJSON(w, http.StatusOK, map[string]any{"project": p, "summary": s.projectSummary(*p, sc)})
}

// handleUpdateProjectSensitive updates a project's sensitive-data policy:
// mode=inherit clears the project override, on/off sets the override switch,
// and rule_ids (non-empty known rule IDs) customizes the rule subset.
func (s *Server) handleUpdateProjectSensitive(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(r)
	p, err := s.store.GetProject(r.PathValue("id"))
	if err != nil || !s.projectVisible(p, sc) {
		writeError(w, http.StatusNotFound, "未找到项目")
		return
	}
	var in struct {
		Mode    string   `json:"mode"`
		RuleIDs []string `json:"rule_ids"`
	}
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	switch strings.ToLower(strings.TrimSpace(in.Mode)) {
	case "inherit":
		p.SensitiveSanitize = nil
		p.SensitiveRuleIDs = nil
	case "on", "off":
		v := strings.ToLower(strings.TrimSpace(in.Mode)) == "on"
		p.SensitiveSanitize = &v
		p.SensitiveRuleIDs = s.cleanRuleIDs(in.RuleIDs)
	default:
		writeError(w, http.StatusBadRequest, "mode 仅支持 inherit / on / off")
		return
	}
	if err := s.store.SaveProject(p); err != nil {
		writeError(w, http.StatusInternalServerError, "保存项目失败: "+err.Error())
		return
	}
	s.resetAgentSessions()
	writeJSON(w, http.StatusOK, map[string]any{"project": p, "summary": s.projectSummary(*p, sc)})
}
