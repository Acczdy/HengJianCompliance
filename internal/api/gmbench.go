package api

import (
	"net/http"
	"strings"

	"data-security-assessor/internal/gmbench"
)

func (s *Server) benchService() (*gmbench.Service, error) {
	s.benchOnce.Do(func() {
		s.bench, s.benchErr = gmbench.New(s.store, s.llm)
	})
	return s.bench, s.benchErr
}

func (s *Server) handleGMBenchInfo(w http.ResponseWriter, r *http.Request) {
	svc, err := s.benchService()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	providers := make([]map[string]any, 0)
	activeID := ""
	if s.llm != nil {
		cfg := s.llm.Config()
		activeID = cfg.ActiveProviderID
		for _, p := range cfg.Providers {
			providers = append(providers, map[string]any{
				"id": p.ID, "name": p.Name, "model": p.Model, "protocol": p.Protocol,
				"active": p.ID == activeID,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"meta":               svc.Meta(),
		"providers":          providers,
		"active_provider_id": activeID,
		"active_runs":        svc.ActiveCount(),
	})
}

func (s *Server) handleGMBenchListRuns(w http.ResponseWriter, r *http.Request) {
	svc, err := s.benchService()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sc := s.scope(r)
	all := svc.List()
	out := make([]*gmbench.Run, 0, len(all))
	for _, run := range all {
		if sc.ownerVisible(run.OwnerID) {
			out = append(out, run)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": out, "active_runs": svc.ActiveCount()})
}

func (s *Server) handleGMBenchStart(w http.ResponseWriter, r *http.Request) {
	svc, err := s.benchService()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var req gmbench.RunRequest
	if err := readJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数错误: "+err.Error())
		return
	}
	if svc.ActiveCount() > 0 {
		writeError(w, http.StatusConflict, "已有评测正在运行，请等待完成或先停止")
		return
	}
	sc := s.scope(r)
	run, err := svc.Start(sc.User, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, run)
}

func (s *Server) handleGMBenchGet(w http.ResponseWriter, r *http.Request) {
	svc, err := s.benchService()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	run, ok := svc.Get(id)
	if !ok || !s.scope(r).ownerVisible(run.OwnerID) {
		writeError(w, http.StatusNotFound, "评测记录不存在")
		return
	}
	writeJSON(w, http.StatusOK, run)
}

func (s *Server) handleGMBenchStop(w http.ResponseWriter, r *http.Request) {
	svc, err := s.benchService()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	run, ok := svc.Get(id)
	if !ok || !s.scope(r).ownerVisible(run.OwnerID) {
		writeError(w, http.StatusNotFound, "评测记录不存在")
		return
	}
	if !svc.Stop(id) {
		writeError(w, http.StatusBadRequest, "评测已结束")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}
