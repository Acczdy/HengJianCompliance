package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"data-security-assessor/internal/auth"
	"data-security-assessor/internal/llmprov"
	"data-security-assessor/internal/model"
	"data-security-assessor/internal/store"
)

func newSecurityAccessServer(t *testing.T) (*Server, *store.Store) {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	lm, err := llmprov.New(st)
	if err != nil {
		t.Fatal(err)
	}
	pc := model.ProviderConfig{
		ID: "prov-secret", Name: "内部网关", Protocol: "openai",
		BaseURL: "http://172.16.1.1:13425/v1", APIKey: "sk-secret-provider-key", Model: "secret-model",
	}
	if err := lm.SaveConfig(model.AppConfig{ActiveProviderID: pc.ID, Providers: []model.ProviderConfig{pc}}); err != nil {
		t.Fatal(err)
	}
	s := &Server{store: st, llm: lm, auth: auth.New(st), mux: http.NewServeMux()}
	s.routes()
	return s, st
}

func securityUserLogin(t *testing.T, s *Server, username, password string) string {
	t.Helper()
	code, raw, res := authRequest(t, s, "POST", "/api/auth/login", map[string]any{
		"username": username, "password": password, "accepted_disclaimer": true,
	}, "", "")
	if code != http.StatusOK {
		t.Fatalf("login %s: code=%d body=%s", username, code, raw)
	}
	return sessionTokenFromResponse(t, res)
}

func TestRestrictedUserCannotReadConfigOrMCP(t *testing.T) {
	s, _ := newSecurityAccessServer(t)
	code, raw, res := authRequest(t, s, "POST", "/api/auth/setup", map[string]any{
		"username": "admin", "password": "Password1", "confirm_password": "Password1", "accepted_disclaimer": true,
	}, "", "")
	if code != http.StatusOK {
		t.Fatalf("setup: %d %s", code, raw)
	}
	adminToken := sessionTokenFromResponse(t, res)
	for _, u := range []map[string]any{
		{"username": "reviewer1", "password": "Reviewer1", "role": "user", "permissions": []string{"projects", "standards", "evidence", "agents", "skills", "audit"}},
		{"username": "assessor1", "password": "Assessor1", "role": "user", "permissions": []string{"chat", "projects", "assets", "standards", "evidence", "assess", "reports", "agents", "skills"}},
	} {
		code, raw, _ = authRequest(t, s, "POST", "/api/users", u, adminToken, "")
		if code != http.StatusOK {
			t.Fatalf("create user %v: %d %s", u["username"], code, raw)
		}
	}
	reviewer := securityUserLogin(t, s, "reviewer1", "Reviewer1")
	assessor := securityUserLogin(t, s, "assessor1", "Assessor1")

	if code, raw, _ := authRequest(t, s, "GET", "/api/config", nil, reviewer, ""); code != http.StatusForbidden {
		t.Fatalf("reviewer GET /api/config: code=%d body=%s", code, raw)
	}
	if code, raw, _ := authRequest(t, s, "GET", "/api/config/test", nil, reviewer, ""); code != http.StatusForbidden && code != http.StatusMethodNotAllowed {
		t.Fatalf("reviewer GET /api/config/test: code=%d body=%s", code, raw)
	}
	if code, raw, _ := authRequest(t, s, "GET", "/api/mcp", nil, reviewer, ""); code != http.StatusForbidden {
		t.Fatalf("reviewer GET /api/mcp: code=%d body=%s", code, raw)
	}

	if code, raw, _ := authRequest(t, s, "GET", "/api/runtime-config", nil, reviewer, ""); code != http.StatusForbidden {
		t.Fatalf("reviewer runtime-config should be denied: code=%d body=%s", code, raw)
	}
	// Minimal runtime config is available to chat/assessment users but must not
	// expose gateway URLs, credentials, tuning parameters or masking rule IDs.
	code, raw, _ = authRequest(t, s, "GET", "/api/runtime-config", nil, assessor, "")
	if code != http.StatusOK {
		t.Fatalf("assessor runtime-config: code=%d body=%s", code, raw)
	}
	body := string(raw)
	if !strings.Contains(body, `"secret-model"`) || !strings.Contains(body, `"内部网关"`) {
		t.Fatalf("runtime-config missing model display fields: %s", body)
	}
	for _, forbidden := range []string{"172.16.1.1", "sk-secret-provider-key", "base_url", "api_key", "sensitive_rule_ids", "temperature", "max_tokens"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("runtime-config leaked %q: %s", forbidden, body)
		}
	}
	var rc struct {
		Providers []map[string]any `json:"providers"`
	}
	if err := json.Unmarshal(raw, &rc); err != nil || len(rc.Providers) != 1 {
		t.Fatalf("runtime-config providers wrong: %v %s", err, raw)
	}

	// Health is public but only reveals provider/model to callers allowed to see model info.
	code, raw, _ = authRequest(t, s, "GET", "/api/health", nil, reviewer, "")
	if code != http.StatusOK || strings.Contains(string(raw), `"provider"`) || strings.Contains(string(raw), `"model"`) {
		t.Fatalf("reviewer health leaked provider/model: %d %s", code, raw)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), `"provider"`) || strings.Contains(w.Body.String(), `"model"`) {
		t.Fatalf("anonymous health leaked provider/model: %d %s", w.Code, w.Body.String())
	}
	code, raw, _ = authRequest(t, s, "GET", "/api/health", nil, adminToken, "")
	if code != http.StatusOK || !strings.Contains(string(raw), `"provider":"内部网关"`) || !strings.Contains(string(raw), `"secret-model"`) {
		t.Fatalf("authenticated health missing provider/model: %d %s", code, raw)
	}
}

func TestSessionsRequireChatPermissionOnEveryEndpoint(t *testing.T) {
	s, st := newSecurityAccessServer(t)
	code, raw, res := authRequest(t, s, "POST", "/api/auth/setup", map[string]any{
		"username": "admin", "password": "Password1", "confirm_password": "Password1", "accepted_disclaimer": true,
	}, "", "")
	if code != http.StatusOK {
		t.Fatalf("setup: %d %s", code, raw)
	}
	adminToken := sessionTokenFromResponse(t, res)
	for _, u := range []map[string]any{
		{"username": "reviewer1", "password": "Reviewer1", "role": "user", "permissions": []string{"projects", "standards", "evidence", "agents", "skills", "audit"}},
		{"username": "chatonly", "password": "Chatonly1", "role": "user", "permissions": []string{"chat"}},
	} {
		code, raw, _ := authRequest(t, s, "POST", "/api/users", u, adminToken, "")
		if code != http.StatusOK {
			t.Fatalf("create user %v: %d %s", u["username"], code, raw)
		}
	}
	reviewer := securityUserLogin(t, s, "reviewer1", "Reviewer1")
	chatOnly := securityUserLogin(t, s, "chatonly", "Chatonly1")

	if code, _, _ := authRequest(t, s, "POST", "/api/sessions", map[string]any{"title": "probe"}, reviewer, ""); code != http.StatusForbidden {
		t.Fatalf("reviewer POST /api/sessions code=%d", code)
	}
	if code, _, _ := authRequest(t, s, "GET", "/api/sessions", nil, reviewer, ""); code != http.StatusForbidden {
		t.Fatalf("reviewer GET /api/sessions code=%d", code)
	}
	meta := &model.SessionMeta{ID: "sess-reviewer-probe", OwnerID: "reviewer1", Title: "probe"}
	if err := st.SaveSession(meta); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/sessions/sess-reviewer-probe", nil},
		{http.MethodPatch, "/api/sessions/sess-reviewer-probe", map[string]any{"title": "x"}},
		{http.MethodDelete, "/api/sessions/sess-reviewer-probe", nil},
		{http.MethodPost, "/api/sessions/sess-reviewer-probe/chat", map[string]any{"message": "hi"}},
		{http.MethodPost, "/api/sessions/sess-reviewer-probe/stop", map[string]any{}},
		{http.MethodPost, "/api/sessions/sess-reviewer-probe/upload", nil},
		{http.MethodGet, "/api/sessions/sess-reviewer-probe/graph", nil},
		{http.MethodGet, "/api/sessions/sess-reviewer-probe/stream", nil},
	}
	for _, tc := range cases {
		if code, raw, _ := authRequest(t, s, tc.method, tc.path, tc.body, reviewer, ""); code != http.StatusForbidden {
			t.Fatalf("reviewer %s %s: code=%d body=%s", tc.method, tc.path, code, raw)
		}
	}

	// A user with chat permission can still create, read and delete sessions.
	code, raw, _ = authRequest(t, s, "POST", "/api/sessions", map[string]any{"title": "chat ok"}, chatOnly, "")
	if code != http.StatusOK {
		t.Fatalf("chat-only create session: %d %s", code, raw)
	}
	var created struct {
		Session model.SessionMeta `json:"session"`
	}
	if err := json.Unmarshal(raw, &created); err != nil || created.Session.ID == "" {
		t.Fatalf("create session response: %v %s", err, raw)
	}
	if code, raw, _ := authRequest(t, s, "GET", "/api/sessions", nil, chatOnly, ""); code != http.StatusOK || !strings.Contains(string(raw), created.Session.ID) {
		t.Fatalf("chat-only list sessions: %d %s", code, raw)
	}
}
