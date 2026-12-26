package api

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"data-security-assessor/internal/agent"
	"data-security-assessor/internal/agentprofile"
	"data-security-assessor/internal/assess"
	"data-security-assessor/internal/asset"
	"data-security-assessor/internal/audit"
	"data-security-assessor/internal/auth"
	"data-security-assessor/internal/gateway"
	"data-security-assessor/internal/gmbench"
	"data-security-assessor/internal/llmprov"
	"data-security-assessor/internal/mcpmanager"
	"data-security-assessor/internal/report"
	"data-security-assessor/internal/retrieval"
	"data-security-assessor/internal/skills"
	"data-security-assessor/internal/store"
	"data-security-assessor/web"
)

type Server struct {
	store     *store.Store
	llm       *llmprov.Manager
	retr      *retrieval.Service
	assess    *assess.Service
	skills    *skills.Manager
	mcp       *mcpmanager.Manager
	agent     *agent.Manager
	agents    *agentprofile.Service
	asset     *asset.Service
	report    *report.Service
	auditSvc  *audit.Service
	auth      *auth.Service
	gw        *gateway.Gateway
	bench     *gmbench.Service
	benchOnce sync.Once
	benchErr  error
	start     time.Time
	mux       *http.ServeMux
}

func New(st *store.Store, lm *llmprov.Manager, retr *retrieval.Service, as *assess.Service, sk *skills.Manager, mc *mcpmanager.Manager, ag *agent.Manager, rs *report.Service, assetSvc *asset.Service) *Server {
	s := &Server{
		store: st, llm: lm, retr: retr, assess: as, skills: sk, mcp: mc, agent: ag, agents: agentprofile.New(st), asset: assetSvc, report: rs,
		auditSvc: audit.New(st), auth: auth.New(st), gw: gateway.New(st),
		start: time.Now(), mux: http.NewServeMux(),
	}
	_, _ = s.benchService()
	if ag != nil {
		ag.SetAdminResolver(func(username string) bool {
			acc, ok := s.auth.User(username)
			return ok && acc.Role == auth.RoleAdmin
		})
	}
	s.routes()
	return s
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("[panic] %s %s: %v", r.Method, r.URL.Path, rec)
				writeError(w, http.StatusInternalServerError, fmt.Sprintf("服务器内部错误: %v", rec))
			}
			log.Printf("%s %s %s", r.Method, r.URL.Path, time.Since(start).Round(time.Millisecond))
		}()
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'")
		if s.auth != nil {
			sess, ok := s.authenticate(r)
			if ok {
				r = r.WithContext(withAuthSession(r.Context(), sess))
			}
			if !ok && !authExemptPath(r.URL.Path) {
				writeError(w, http.StatusUnauthorized, "请先登录")
				return
			}
			if ok && len(requiredPermissions(r)) > 0 {
				allowed := false
				for _, perm := range requiredPermissions(r) {
					if s.auth.HasPermission(sess, perm) {
						allowed = true
						break
					}
				}
				if !allowed {
					writeError(w, http.StatusForbidden, "当前账号无权限执行该操作")
					return
				}
			}
		}
		s.mux.ServeHTTP(w, r)
	})
}

func (s *Server) routes() {
	mux := s.mux

	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/stats", s.handleStats)
	mux.HandleFunc("GET /api/dashboard", s.handleDashboard)

	mux.HandleFunc("GET /api/agents", s.handleListAgents)
	mux.HandleFunc("POST /api/agents", s.handleCreateAgent)
	mux.HandleFunc("PUT /api/agents/{id}", s.handleUpdateAgent)
	mux.HandleFunc("DELETE /api/agents/{id}", s.handleDeleteAgent)

	mux.HandleFunc("GET /api/auth/status", s.handleAuthStatus)
	mux.HandleFunc("POST /api/auth/setup", s.handleAuthSetup)
	mux.HandleFunc("POST /api/auth/login", s.handleAuthLogin)
	mux.HandleFunc("POST /api/auth/logout", s.handleAuthLogout)
	mux.HandleFunc("GET /api/auth/me", s.handleAuthMe)
	mux.HandleFunc("POST /api/auth/password", s.handleAuthPassword)

	mux.HandleFunc("GET /api/users", s.handleListUsers)
	mux.HandleFunc("POST /api/users", s.handleCreateUser)
	mux.HandleFunc("PUT /api/users/{username}", s.handleUpdateUser)
	mux.HandleFunc("DELETE /api/users/{username}", s.handleDeleteUser)

	mux.HandleFunc("GET /api/config", s.handleGetConfig)
	mux.HandleFunc("PUT /api/config", s.handlePutConfig)
	mux.HandleFunc("POST /api/config/test", s.handleTestProvider)
	mux.HandleFunc("POST /api/config/active", s.handleSetActiveProvider)

	mux.HandleFunc("GET /api/sensitive/rules", s.handleSensitiveRules)
	mux.HandleFunc("POST /api/sensitive/rules", s.handleCreateSensitiveRule)
	mux.HandleFunc("POST /api/sensitive/rules/restore", s.handleRestoreSensitiveRules)
	mux.HandleFunc("PUT /api/sensitive/rules/{id}", s.handleUpdateSensitiveRule)
	mux.HandleFunc("DELETE /api/sensitive/rules/{id}", s.handleDeleteSensitiveRule)
	mux.HandleFunc("POST /api/sensitive/preview", s.handleSensitivePreview)
	mux.HandleFunc("GET /api/audit/stats", s.handleAuditStats)
	mux.HandleFunc("GET /api/audit/events", s.handleAuditEvents)
	mux.HandleFunc("GET /api/audit/verify", s.handleAuditVerify)

	mux.HandleFunc("GET /api/skills", s.handleListSkills)
	mux.HandleFunc("POST /api/skills", s.handleAddSkill)
	mux.HandleFunc("PUT /api/skills", s.handleUpdateSkill)
	mux.HandleFunc("DELETE /api/skills", s.handleDeleteSkill)
	mux.HandleFunc("POST /api/skills/reload", s.handleReloadSkills)

	mux.HandleFunc("GET /api/gm-bench/info", s.handleGMBenchInfo)
	mux.HandleFunc("GET /api/gm-bench/runs", s.handleGMBenchListRuns)
	mux.HandleFunc("POST /api/gm-bench/runs", s.handleGMBenchStart)
	mux.HandleFunc("GET /api/gm-bench/runs/{id}", s.handleGMBenchGet)
	mux.HandleFunc("POST /api/gm-bench/runs/{id}/stop", s.handleGMBenchStop)

	mux.HandleFunc("GET /api/mcp", s.handleListMCP)
	mux.HandleFunc("POST /api/mcp", s.handleSaveMCP)
	mux.HandleFunc("PUT /api/mcp/{id}", s.handleSaveMCP)
	mux.HandleFunc("DELETE /api/mcp/{id}", s.handleDeleteMCP)
	mux.HandleFunc("POST /api/mcp/test", s.handleTestMCP)
	mux.HandleFunc("POST /api/mcp/reload", s.handleReloadMCP)

	mux.HandleFunc("GET /api/memory", s.handleListMemory)
	mux.HandleFunc("DELETE /api/memory", s.handleDeleteMemory)

	mux.HandleFunc("GET /api/projects", s.handleListProjects)
	mux.HandleFunc("POST /api/projects", s.handleCreateProject)
	mux.HandleFunc("GET /api/projects/share-candidates", s.handleProjectShareCandidates)
	mux.HandleFunc("GET /api/projects/{id}", s.handleGetProject)
	mux.HandleFunc("PATCH /api/projects/{id}", s.handleUpdateProject)
	mux.HandleFunc("DELETE /api/projects/{id}", s.handleDeleteProject)
	mux.HandleFunc("PUT /api/projects/{id}/sensitive", s.handleUpdateProjectSensitive)
	mux.HandleFunc("PUT /api/projects/{id}/share", s.handleShareProject)
	mux.HandleFunc("POST /api/projects/{id}/upload", s.handleUploadProjectEvidence)

	mux.HandleFunc("GET /api/assets", s.handleListAssets)
	mux.HandleFunc("POST /api/assets", s.handleCreateAsset)
	mux.HandleFunc("POST /api/assets/import", s.handleImportAssets)
	mux.HandleFunc("GET /api/assets/import-template", s.handleAssetImportTemplate)
	mux.HandleFunc("GET /api/assets/windows-collector.ps1", s.handleWindowsCollectorScript)
	mux.HandleFunc("POST /api/assets/{id}/collector-result", s.handleImportWindowsCollectorResult)
	mux.HandleFunc("GET /api/assets/check-catalog", s.handleCheckCatalog)
	mux.HandleFunc("POST /api/assets/assess", s.handleAssessAssets)
	mux.HandleFunc("GET /api/assets/assess/status", s.handleAssessStatus)
	mux.HandleFunc("GET /api/assets/runs", s.handleListAssetRuns)
	mux.HandleFunc("GET /api/assets/runs/{id}", s.handleGetAssetRun)
	mux.HandleFunc("GET /api/assets/{id}", s.handleGetAsset)
	mux.HandleFunc("PUT /api/assets/{id}", s.handleUpdateAsset)
	mux.HandleFunc("PATCH /api/assets/{id}", s.handleUpdateAsset)
	mux.HandleFunc("DELETE /api/assets/{id}", s.handleDeleteAsset)
	mux.HandleFunc("POST /api/assets/{id}/test", s.handleTestAsset)

	mux.HandleFunc("GET /api/graph", s.handleGraph)

	mux.HandleFunc("GET /api/standards", s.handleListStandards)
	mux.HandleFunc("POST /api/standards/upload", s.handleUploadStandard)
	mux.HandleFunc("GET /api/standards/{id}", s.handleGetStandard)
	mux.HandleFunc("DELETE /api/standards/{id}", s.handleDeleteStandard)
	mux.HandleFunc("POST /api/standards/{id}/extract", s.handleExtractIndicators)
	mux.HandleFunc("POST /api/standards/{id}/indicators", s.handleAddIndicator)
	mux.HandleFunc("PUT /api/standards/{id}/indicators/{indID}", s.handleUpdateIndicator)
	mux.HandleFunc("DELETE /api/standards/{id}/indicators/{indID}", s.handleDeleteIndicator)

	mux.HandleFunc("GET /api/evidence", s.handleListEvidence)
	mux.HandleFunc("POST /api/evidence/upload", s.handleUploadEvidence)
	mux.HandleFunc("GET /api/evidence/{id}", s.handleGetEvidence)
	mux.HandleFunc("DELETE /api/evidence/{id}", s.handleDeleteEvidence)
	mux.HandleFunc("POST /api/evidence/search", s.handleSearchEvidence)
	mux.HandleFunc("POST /api/evidence/batch-delete", s.handleBatchDeleteEvidence)

	mux.HandleFunc("GET /api/records", s.handleListRecords)
	mux.HandleFunc("GET /api/records/{id}", s.handleGetRecord)
	mux.HandleFunc("PUT /api/records/{id}", s.handleUpdateRecord)
	mux.HandleFunc("DELETE /api/records/{id}", s.handleDeleteRecord)

	mux.HandleFunc("POST /api/assess/generate", s.handleGenerate)
	mux.HandleFunc("POST /api/assess/generate-all", s.handleGenerateAll)
	mux.HandleFunc("GET /api/assess/export", s.handleExport)

	mux.HandleFunc("GET /api/sessions", s.handleListSessions)
	mux.HandleFunc("POST /api/sessions", s.handleCreateSession)
	mux.HandleFunc("GET /api/sessions/{id}", s.handleGetSession)
	mux.HandleFunc("PATCH /api/sessions/{id}", s.handleUpdateSession)
	mux.HandleFunc("DELETE /api/sessions/{id}", s.handleDeleteSession)
	mux.HandleFunc("POST /api/sessions/{id}/chat", s.handleChat)
	mux.HandleFunc("POST /api/sessions/{id}/stop", s.handleStopSession)
	mux.HandleFunc("POST /api/sessions/{id}/upload", s.handleUploadSessionEvidence)
	mux.HandleFunc("GET /api/sessions/{id}/graph", s.handleSessionGraph)
	mux.HandleFunc("GET /api/sessions/{id}/stream", s.handleSessionStream)

	mux.HandleFunc("GET /api/templates/assessment-record", s.handleGetAssessmentTemplate)

	mux.HandleFunc("GET /api/report-templates", s.handleListReportTemplates)
	mux.HandleFunc("POST /api/report-templates", s.handleCreateReportTemplate)
	mux.HandleFunc("GET /api/report-templates/{id}", s.handleGetReportTemplate)
	mux.HandleFunc("PUT /api/report-templates/{id}", s.handleUpdateReportTemplate)
	mux.HandleFunc("DELETE /api/report-templates/{id}", s.handleDeleteReportTemplate)

	mux.HandleFunc("GET /api/reports", s.handleListReports)
	mux.HandleFunc("POST /api/reports/generate", s.handleGenerateReport)
	mux.HandleFunc("GET /api/reports/{id}", s.handleGetReport)
	mux.HandleFunc("PUT /api/reports/{id}", s.handleUpdateReport)
	mux.HandleFunc("DELETE /api/reports/{id}", s.handleDeleteReport)
	mux.HandleFunc("GET /api/reports/{id}/export", s.handleExportReport)

	fileServer := http.FileServer(http.FS(web.FS))
	mux.Handle("GET /", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeError(w, http.StatusNotFound, "接口不存在")
			return
		}
		fileServer.ServeHTTP(w, r)
	}))
}

// requiredPermissions returns the permission keys (any one grants access) for a request.
func requiredPermissions(r *http.Request) []string {
	p := r.URL.Path
	m := r.Method
	switch {
	case strings.HasPrefix(p, "/api/users"):
		return []string{auth.PermAdmin}
	case p == "/api/config" && m != http.MethodGet:
		return []string{auth.PermModelConfig}
	case p == "/api/config/test" || p == "/api/config/active":
		return []string{auth.PermModelConfig}
	case strings.HasPrefix(p, "/api/gm-bench"):
		return []string{auth.PermBench}
	case strings.HasPrefix(p, "/api/sensitive/"):
		return []string{auth.PermSensitive}
	case strings.HasPrefix(p, "/api/audit/"):
		return []string{auth.PermAudit}
	case p == "/api/skills" && (m == http.MethodPost || m == http.MethodPut || m == http.MethodDelete):
		return []string{auth.PermSkillsManage}
	case p == "/api/skills/reload":
		return []string{auth.PermSkillsManage}
	case strings.HasPrefix(p, "/api/mcp") && m != http.MethodGet:
		return []string{auth.PermMCP}
	case p == "/api/memory" && m == http.MethodDelete:
		return []string{auth.PermModelConfig}
	case p == "/api/standards/upload":
		return []string{auth.PermStandardsManage}
	case strings.HasPrefix(p, "/api/standards/") && m != http.MethodGet:
		return []string{auth.PermStandardsManage}
	case strings.HasPrefix(p, "/api/agents") && m != http.MethodGet:
		return []string{auth.PermAgentsManage}
	case strings.HasPrefix(p, "/api/report-templates") && m != http.MethodGet:
		return []string{auth.PermTemplatesManage}
	case strings.HasPrefix(p, "/api/projects/") && strings.HasSuffix(p, "/sensitive") && m == http.MethodPut:
		return []string{auth.PermSensitive}
	case strings.HasPrefix(p, "/api/projects/") && strings.HasSuffix(p, "/upload") && m == http.MethodPost:
		return []string{auth.PermProjects, auth.PermEvidence}
	case strings.HasPrefix(p, "/api/projects/") && strings.HasSuffix(p, "/share") && m == http.MethodPut:
		return []string{auth.PermProjects}
	case strings.HasPrefix(p, "/api/projects") && m != http.MethodGet:
		return []string{auth.PermProjects}
	case p == "/api/assets/windows-collector.ps1":
		return []string{auth.PermAssets}
	case strings.HasPrefix(p, "/api/assets") && m != http.MethodGet:
		return []string{auth.PermAssets}
	case strings.HasPrefix(p, "/api/evidence"):
		if m == http.MethodGet {
			return nil
		}
		if m == http.MethodDelete {
			return []string{auth.PermEvidence}
		}
		return []string{auth.PermEvidence, auth.PermChat, auth.PermProjects}
	case strings.HasPrefix(p, "/api/assess") && m == http.MethodPost:
		return []string{auth.PermAssess}
	case strings.HasPrefix(p, "/api/reports"):
		if m == http.MethodGet {
			return nil
		}
		return []string{auth.PermReports}
	case strings.HasPrefix(p, "/api/sessions") && m != http.MethodGet:
		return []string{auth.PermChat, auth.PermAssets, auth.PermProjects}
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

func readJSONBody(r *http.Request, v any) error {
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return fmt.Errorf("请求体为空")
	}
	return json.Unmarshal(body, v)
}

type sseStream struct {
	w http.ResponseWriter
	f http.Flusher
}

func newSSE(w http.ResponseWriter) (*sseStream, error) {
	f, ok := w.(http.Flusher)
	if !ok {
		return nil, fmt.Errorf("当前连接不支持流式输出")
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	f.Flush()
	return &sseStream{w: w, f: f}, nil
}

func (s *sseStream) send(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(s.w, "data: %s\n\n", b); err != nil {
		return err
	}
	s.f.Flush()
	return nil
}
