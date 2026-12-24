package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"

	"data-security-assessor/internal/agentprofile"
	"data-security-assessor/internal/model"
)

func (s *Server) profileService() *agentprofile.Service {
	if s.agents == nil {
		s.agents = agentprofile.New(s.store)
	}
	return s.agents
}

func (s *Server) resetSessionsAfterProfileChange() {
	if s.agent != nil {
		s.resetAgentSessions()
	}
}

func decodeAgentPayload(r *http.Request) (model.AgentProfile, error) {
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return model.AgentProfile{}, err
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return model.AgentProfile{}, errors.New("请求体为空")
	}
	var wrapper struct {
		Agent *model.AgentProfile `json:"agent"`
	}
	if err := json.Unmarshal(body, &wrapper); err == nil && wrapper.Agent != nil {
		return *wrapper.Agent, nil
	}
	var profile model.AgentProfile
	if err := json.Unmarshal(body, &profile); err != nil {
		return model.AgentProfile{}, err
	}
	return profile, nil
}

func agentProfileErrorStatus(err error) int {
	switch {
	case errors.Is(err, agentprofile.ErrBuiltin),
		errors.Is(err, agentprofile.ErrEmptyName):
		return http.StatusBadRequest
	case errors.Is(err, agentprofile.ErrNotFound),
		errors.Is(err, os.ErrNotExist):
		return http.StatusNotFound
	default:
		return http.StatusBadRequest
	}
}

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"agents": s.profileService().List()})
}

func (s *Server) handleCreateAgent(w http.ResponseWriter, r *http.Request) {
	in, err := decodeAgentPayload(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	in.ID = ""
	in.Builtin = false
	saved, err := s.profileService().SaveCustom(in)
	if err != nil {
		writeError(w, agentProfileErrorStatus(err), err.Error())
		return
	}
	s.resetSessionsAfterProfileChange()
	writeJSON(w, http.StatusOK, map[string]any{"agent": saved})
}

func (s *Server) handleUpdateAgent(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "缺少智能体 ID")
		return
	}
	in, err := decodeAgentPayload(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	in.ID = id
	in.Builtin = agentprofile.IsBuiltinID(id)
	saved, err := s.profileService().SaveCustom(in)
	if err != nil {
		writeError(w, agentProfileErrorStatus(err), err.Error())
		return
	}
	s.resetSessionsAfterProfileChange()
	writeJSON(w, http.StatusOK, map[string]any{"agent": saved})
}

func (s *Server) handleDeleteAgent(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "缺少智能体 ID")
		return
	}
	if err := s.profileService().DeleteCustom(id); err != nil {
		status := agentProfileErrorStatus(err)
		if status == http.StatusBadRequest && !errors.Is(err, agentprofile.ErrBuiltin) {
			status = http.StatusInternalServerError
		}
		writeError(w, status, err.Error())
		return
	}
	s.resetSessionsAfterProfileChange()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
