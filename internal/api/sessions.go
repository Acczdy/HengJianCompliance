package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"data-security-assessor/internal/agent"
	"data-security-assessor/internal/agentprofile"
	"data-security-assessor/internal/model"
	"data-security-assessor/internal/util"
)

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListSessions()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sc := s.scope(r)
	out := make([]model.SessionMeta, 0, len(list))
	for i := range list {
		if s.sessionVisible(&list[i], sc) {
			out = append(out, list[i])
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": out})
}

func (s *Server) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Title      string   `json:"title"`
		ProjectID  string   `json:"project_id"`
		AssetID    string   `json:"asset_id"`
		StandardID string   `json:"standard_id"`
		DocIDs     []string `json:"doc_ids"`
		ProviderID string   `json:"provider_id"`
		AgentID    string   `json:"agent_id"`
	}
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	title := strings.TrimSpace(in.Title)
	if title == "" {
		title = "新会话"
	}
	if in.ProviderID != "" {
		if _, err := s.llm.Provider(in.ProviderID); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	agentID := strings.TrimSpace(in.AgentID)
	if agentID == "" {
		agentID = agentprofile.DefaultAgentID
	}
	profile, err := s.profileService().Get(agentID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "所选智能体不存在")
		return
	}
	sc := s.scope(r)
	meta := &model.SessionMeta{
		ID:         util.NewID("sess"),
		OwnerID:    sc.User,
		Title:      title,
		ProjectID:  strings.TrimSpace(in.ProjectID),
		StandardID: strings.TrimSpace(in.StandardID),
		DocIDs:     s.filterEvidenceIDsScoped(in.DocIDs, sc),
		ProviderID: strings.TrimSpace(in.ProviderID),
		AgentID:    profile.ID,
	}
	if meta.ProjectID != "" {
		p, err := s.store.GetProject(meta.ProjectID)
		if err != nil || !s.projectVisible(p, sc) {
			writeError(w, http.StatusBadRequest, "所选项目不存在或无权访问")
			return
		}
		if p.StandardID != "" {
			meta.StandardID = p.StandardID
		}
		if len(p.DocIDs) > 0 {
			meta.DocIDs = append([]string(nil), p.DocIDs...)
		}
	}
	if aid := strings.TrimSpace(in.AssetID); aid != "" {
		if meta.ProjectID == "" {
			writeError(w, http.StatusBadRequest, "绑定资产前请先选择项目")
			return
		}
		a, aerr := s.store.GetAsset(aid)
		if aerr != nil {
			writeError(w, http.StatusBadRequest, "所选资产不存在")
			return
		}
		if a.ProjectID != meta.ProjectID {
			writeError(w, http.StatusBadRequest, "所选资产不属于该项目")
			return
		}
		meta.AssetID = a.ID
	}
	if meta.DocIDs == nil {
		meta.DocIDs = []string{}
	}
	if err := s.store.SaveSession(meta); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"session": meta, "agent": profile})
}

func (s *Server) handleGetSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	meta, err := s.store.GetSession(id)
	if err != nil || !s.sessionVisible(meta, s.scope(r)) {
		writeError(w, http.StatusNotFound, "未找到会话")
		return
	}
	msgs, err := s.agent.History(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取会话历史失败: "+err.Error())
		return
	}
	busy := s.agent.IsBusy(id)
	resp := map[string]any{"session": meta, "messages": msgs, "busy": busy}
	if profile, perr := s.profileService().Get(meta.AgentID); perr == nil {
		resp["agent"] = profile
		resp["agent_id"] = profile.ID
	} else {
		resp["agent_id"] = meta.AgentID
	}
	liveEvents, liveBusy := s.agent.LiveEvents(id)
	if len(liveEvents) > 0 || busy || liveBusy {
		resp["live_events"] = liveEvents
		resp["live_busy"] = liveBusy
	}
	if meta.ProjectID != "" {
		if p, perr := s.store.GetProject(meta.ProjectID); perr == nil {
			resp["project"] = p
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleUpdateSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	meta, err := s.store.GetSession(id)
	if err != nil || !s.sessionVisible(meta, s.scope(r)) {
		writeError(w, http.StatusNotFound, "未找到会话")
		return
	}
	sc := s.scope(r)
	var in struct {
		Title      *string  `json:"title"`
		ProjectID  *string  `json:"project_id"`
		AssetID    *string  `json:"asset_id"`
		StandardID *string  `json:"standard_id"`
		DocIDs     []string `json:"doc_ids"`
		ProviderID *string  `json:"provider_id"`
		AgentID    *string  `json:"agent_id"`
	}
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if in.Title != nil {
		meta.Title = strings.TrimSpace(*in.Title)
	}
	if in.ProviderID != nil {
		meta.ProviderID = strings.TrimSpace(*in.ProviderID)
	}
	if in.AgentID != nil {
		agentID := strings.TrimSpace(*in.AgentID)
		if agentID == "" {
			agentID = agentprofile.DefaultAgentID
		}
		profile, perr := s.profileService().Get(agentID)
		if perr != nil {
			writeError(w, http.StatusBadRequest, "所选智能体不存在")
			return
		}
		meta.AgentID = profile.ID
	}
	if in.ProjectID != nil {
		pid := strings.TrimSpace(*in.ProjectID)
		if pid == "" {
			meta.ProjectID = ""
			// Clearing the project also clears the bound asset.
			meta.AssetID = ""
		} else {
			p, perr := s.store.GetProject(pid)
			if perr != nil || !s.projectVisible(p, sc) {
				writeError(w, http.StatusBadRequest, "所选项目不存在或无权访问")
				return
			}
			projectChanged := meta.ProjectID != p.ID
			meta.ProjectID = p.ID
			if p.StandardID != "" {
				meta.StandardID = p.StandardID
			}
			meta.DocIDs = append([]string(nil), p.DocIDs...)
			if projectChanged && meta.AssetID != "" {
				if a, aerr := s.store.GetAsset(meta.AssetID); aerr != nil || a.ProjectID != p.ID {
					meta.AssetID = ""
				}
			}
		}
	}
	if in.AssetID != nil {
		aid := strings.TrimSpace(*in.AssetID)
		if aid == "" {
			meta.AssetID = ""
		} else {
			if strings.TrimSpace(meta.ProjectID) == "" {
				writeError(w, http.StatusBadRequest, "绑定资产前请先选择项目")
				return
			}
			a, aerr := s.store.GetAsset(aid)
			if aerr != nil {
				writeError(w, http.StatusBadRequest, "所选资产不存在")
				return
			}
			if a.ProjectID != meta.ProjectID {
				writeError(w, http.StatusBadRequest, "所选资产不属于该项目")
				return
			}
			meta.AssetID = a.ID
		}
	}
	if in.StandardID != nil {
		meta.StandardID = strings.TrimSpace(*in.StandardID)
	}
	if in.DocIDs != nil {
		meta.DocIDs = s.filterEvidenceIDsScoped(in.DocIDs, sc)
	}
	// Keep project-level standard/docs in sync when a project-scoped session changes them.
	if meta.ProjectID != "" && (in.StandardID != nil || in.DocIDs != nil) {
		if p, perr := s.store.GetProject(meta.ProjectID); perr == nil {
			if in.StandardID != nil {
				p.StandardID = meta.StandardID
				if meta.StandardID != "" {
					if st, serr := s.store.GetStandard(meta.StandardID); serr == nil {
						p.StandardName = st.Name
					}
				} else {
					p.StandardName = ""
				}
			}
			if in.DocIDs != nil {
				p.DocIDs = append([]string(nil), meta.DocIDs...)
			}
			if serr := s.store.SaveProject(p); serr != nil {
				writeError(w, http.StatusInternalServerError, "同步项目配置失败: "+serr.Error())
				return
			}
		}
	}
	if err := s.store.SaveSession(meta); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.agent.ResetSession(id)
	resp := map[string]any{"session": meta}
	if profile, perr := s.profileService().Get(meta.AgentID); perr == nil {
		resp["agent"] = profile
		resp["agent_id"] = profile.ID
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDeleteSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if meta, err := s.store.GetSession(id); err != nil || !s.sessionVisible(meta, s.scope(r)) {
		writeError(w, http.StatusNotFound, "未找到会话")
		return
	}
	if err := s.agent.DeleteSession(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleChat(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if meta, err := s.store.GetSession(id); err != nil || !s.sessionVisible(meta, s.scope(r)) {
		writeError(w, http.StatusNotFound, "未找到会话")
		return
	}
	if s.agent.IsBusy(id) {
		writeError(w, http.StatusConflict, "该会话正在生成回复，请稍候或先停止当前任务")
		return
	}
	var in struct {
		Message string `json:"message"`
	}
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if strings.TrimSpace(in.Message) == "" {
		writeError(w, http.StatusBadRequest, "消息不能为空")
		return
	}
	stream, err := newSSE(w)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sawError, sawDone := false, false
	err = s.agent.Chat(r.Context(), id, in.Message, func(ev agent.StreamEvent) error {
		if ev.Type == "error" {
			sawError = true
		}
		if ev.Type == "done" {
			sawDone = true
		}
		return stream.send(ev)
	})
	if err != nil {
		if errors.Is(err, agent.ErrBusy) {
			_ = stream.send(map[string]any{"type": "error", "message": err.Error()})
			return
		}
		if !sawError {
			_ = stream.send(map[string]any{"type": "error", "message": err.Error()})
		}
		if !sawDone {
			_ = stream.send(map[string]any{"type": "done", "reason": "error"})
		}
	}
}

// handleSessionStream replays buffered chat events for a session and follows
// the live run until it finishes. It never starts or stops generation.
func (s *Server) handleSessionStream(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if meta, err := s.store.GetSession(id); err != nil || !s.sessionVisible(meta, s.scope(r)) {
		writeError(w, http.StatusNotFound, "未找到会话")
		return
	}
	since := 0
	if raw := strings.TrimSpace(r.URL.Query().Get("since")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			since = n
		}
	}
	stream, err := newSSE(w)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	events, busy := s.agent.LiveEvents(id)
	sent := since
	if sent > len(events) {
		sent = len(events)
	}
	for i := sent; i < len(events); i++ {
		if err := stream.send(events[i]); err != nil {
			return
		}
	}
	sent = len(events)
	if !busy {
		return
	}
	ticker := time.NewTicker(80 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			events, busy = s.agent.LiveEvents(id)
			if sent > len(events) {
				// A new run replaced the buffer; replay it from the start.
				sent = 0
			}
			for i := sent; i < len(events); i++ {
				if err := stream.send(events[i]); err != nil {
					return
				}
			}
			sent = len(events)
			if !busy {
				return
			}
		}
	}
}

func (s *Server) handleUploadSessionEvidence(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	meta, err := s.store.GetSession(id)
	sc := s.scope(r)
	if err != nil || !s.sessionVisible(meta, sc) {
		writeError(w, http.StatusNotFound, "未找到会话")
		return
	}
	if strings.TrimSpace(meta.ProjectID) == "" {
		writeError(w, http.StatusBadRequest, "会话未绑定项目，请先选择项目后再上传材料")
		return
	}
	if !s.projectAccessible(meta.ProjectID, sc) {
		writeError(w, http.StatusForbidden, "当前账号无权访问会话绑定的项目")
		return
	}
	uploaded, errs, err := s.ingestEvidenceUpload(r, []string{"files", "file"}, false, ingestMeta{Source: "chat", ProjectID: meta.ProjectID, SessionID: id, OwnerID: sc.User})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	seen := map[string]bool{}
	for _, docID := range meta.DocIDs {
		seen[docID] = true
	}
	if meta.DocIDs == nil {
		meta.DocIDs = []string{}
	}
	for _, doc := range uploaded {
		if !seen[doc.ID] {
			meta.DocIDs = append(meta.DocIDs, doc.ID)
			seen[doc.ID] = true
		}
	}
	if err := s.store.SaveSession(meta); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp := map[string]any{
		"uploaded": uploaded,
		"errors":   errs,
		"total":    len(uploaded),
		"session":  meta,
	}
	if meta.ProjectID != "" {
		if p, perr := s.attachDocsToProject(meta.ProjectID, evidenceIDs(uploaded)); perr == nil && p != nil {
			resp["project"] = p
		}
	}
	s.agent.ResetSession(id)
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleStopSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if meta, err := s.store.GetSession(id); err != nil || !s.sessionVisible(meta, s.scope(r)) {
		writeError(w, http.StatusNotFound, "未找到会话")
		return
	}
	s.agent.Stop(id)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
