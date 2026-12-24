package api

import (
	"net/http"
	"strings"

	"data-security-assessor/internal/assess"
)

func (s *Server) handleGraph(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	projectID := strings.TrimSpace(q.Get("project_id"))
	if projectID == "" {
		writeError(w, http.StatusBadRequest, "缺少 project_id")
		return
	}
	if !s.projectAccessible(projectID, s.scope(r)) {
		writeError(w, http.StatusNotFound, "未找到项目或无权访问")
		return
	}
	assetID := strings.TrimSpace(q.Get("asset_id"))
	mode := strings.TrimSpace(q.Get("mode"))
	resp, err := s.asset.BuildGraph(projectID, assetID, mode)
	if err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "未找到") {
			status = http.StatusNotFound
		}
		writeError(w, status, err.Error())
		return
	}
	if resp.Mode == "indicator" && s.assess != nil {
		live := s.assess.LiveIndicatorBatch(projectID, resp.StandardID)
		resp.BatchID = live.BatchID
		assess.ApplyIndicatorLive(resp, live)
	}
	writeJSON(w, http.StatusOK, resp)
}
