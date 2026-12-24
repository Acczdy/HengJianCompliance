package api

import (
	"net/http"
	"strings"

	"data-security-assessor/internal/assess"
	"data-security-assessor/internal/model"
)

// handleSessionGraph returns the assessment graph bound to the session's
// project/asset or, for standard-only sessions, the standard indicator graph.
// The graph panel lives inside chat and follows the session binding;
// mode=asset|indicator selects the view for project sessions.
func (s *Server) handleSessionGraph(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	meta, err := s.store.GetSession(id)
	if err != nil || !s.sessionVisible(meta, s.scope(r)) {
		writeError(w, http.StatusNotFound, "未找到会话")
		return
	}
	projectID := strings.TrimSpace(meta.ProjectID)
	standardID := strings.TrimSpace(meta.StandardID)
	if projectID != "" && !s.projectAccessible(projectID, s.scope(r)) {
		writeError(w, http.StatusNotFound, "未找到会话绑定的项目")
		return
	}
	var resp any
	switch {
	case projectID != "":
		mode := strings.TrimSpace(r.URL.Query().Get("mode"))
		resp, err = s.asset.BuildGraph(projectID, meta.AssetID, mode)
	case standardID != "":
		title := strings.TrimSpace(meta.Title)
		if title == "" {
			if st, serr := s.store.GetStandard(standardID); serr == nil {
				title = st.Name
			}
		}
		resp, err = s.asset.BuildStandardGraph(standardID, title)
	default:
		writeError(w, http.StatusBadRequest, "会话未绑定项目或标准，无法加载图谱")
		return
	}
	if err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "未找到") {
			status = http.StatusNotFound
		}
		writeError(w, status, err.Error())
		return
	}
	if g, ok := resp.(*model.GraphResponse); ok && g.Mode == "indicator" && s.assess != nil {
		live := s.assess.LiveIndicatorBatch(projectID, g.StandardID)
		g.BatchID = live.BatchID
		assess.ApplyIndicatorLive(g, live)
	}
	writeJSON(w, http.StatusOK, resp)
}
