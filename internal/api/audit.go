package api

import (
	"net/http"
	"strconv"
	"strings"

	"data-security-assessor/internal/audit"
	"data-security-assessor/internal/model"
)

func (s *Server) auditService() *audit.Service {
	if s.auditSvc != nil {
		return s.auditSvc
	}
	return audit.New(s.store)
}

func (s *Server) auditEventVisible(ev *model.AuditEvent, sc dataScope) bool {
	if sc.Bypass || sc.Admin {
		return true
	}
	if strings.TrimSpace(ev.ProjectID) != "" {
		return s.projectAccessible(ev.ProjectID, sc)
	}
	if strings.TrimSpace(ev.SessionID) != "" {
		if meta, err := s.store.GetSession(ev.SessionID); err == nil {
			return s.sessionVisible(meta, sc)
		}
	}
	return false
}

func (s *Server) scopedAudit(projectID string, sc dataScope) ([]model.AuditEvent, []model.AssetCheckRun) {
	var events []model.AuditEvent
	if all, err := s.store.ListAuditEvents(); err == nil {
		events = make([]model.AuditEvent, 0, len(all))
		for i := range all {
			if projectID != "" && all[i].ProjectID != projectID {
				continue
			}
			if s.auditEventVisible(&all[i], sc) {
				events = append(events, all[i])
			}
		}
	}
	var runs []model.AssetCheckRun
	if all, err := s.store.ListAssetRuns(); err == nil {
		runs = make([]model.AssetCheckRun, 0, len(all))
		for i := range all {
			if projectID != "" && all[i].ProjectID != projectID {
				continue
			}
			if s.runVisible(&all[i], sc) {
				runs = append(runs, all[i])
			}
		}
	}
	return events, runs
}

func (s *Server) handleAuditStats(w http.ResponseWriter, r *http.Request) {
	projectID := strings.TrimSpace(r.URL.Query().Get("project_id"))
	sc := s.scope(r)
	if projectID != "" && !s.projectAccessible(projectID, sc) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "未找到项目或无权访问"})
		return
	}
	if sc.Bypass || sc.Admin {
		writeJSON(w, http.StatusOK, s.auditService().Stats(projectID))
		return
	}
	events, runs := s.scopedAudit(projectID, sc)
	writeJSON(w, http.StatusOK, audit.AggregateStats(events, runs))
}

func (s *Server) handleAuditVerify(w http.ResponseWriter, r *http.Request) {
	result, err := s.auditService().VerifyIntegrity()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "审计完整性校验失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleAuditEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	projectID := strings.TrimSpace(q.Get("project_id"))
	limit := 100
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > 1000 {
		limit = 1000
	}
	sc := s.scope(r)
	if projectID != "" && !s.projectAccessible(projectID, sc) {
		writeJSON(w, http.StatusOK, map[string]any{"events": []model.AuditEvent{}, "total": 0})
		return
	}
	all := s.auditService().Events(projectID, 0)
	events := make([]model.AuditEvent, 0, len(all))
	for i := range all {
		if s.auditEventVisible(&all[i], sc) {
			events = append(events, all[i])
			if limit > 0 && len(events) >= limit {
				break
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"events": events,
		"total":  len(events),
	})
}
