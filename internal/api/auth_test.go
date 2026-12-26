package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"data-security-assessor/internal/auth"
	"data-security-assessor/internal/store"
)

func newAuthAPIServer(t *testing.T) *Server {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{store: st, auth: auth.New(st), mux: http.NewServeMux()}
	s.routes()
	return s
}

func authRequest(t *testing.T, s *Server, method, path string, body any, cookie, bearer string) (int, []byte, *http.Response) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != "" {
		req.Header.Set("Cookie", auth.SessionCookieName+"="+cookie)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	res := w.Result()
	defer res.Body.Close()
	return res.StatusCode, w.Body.Bytes(), res
}

func sessionTokenFromResponse(t *testing.T, res *http.Response) string {
	t.Helper()
	for _, c := range res.Cookies() {
		if c.Name == auth.SessionCookieName {
			if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Secure {
				t.Fatalf("cookie attributes wrong: %+v", c)
			}
			if c.MaxAge != int(auth.SessionTTL.Seconds()) {
				t.Fatalf("cookie max-age = %d", c.MaxAge)
			}
			return c.Value
		}
	}
	t.Fatal("session cookie missing")
	return ""
}

func TestAuthAPIFlow(t *testing.T) {
	s := newAuthAPIServer(t)

	// Health is public and reports the bumped version.
	if code, raw, _ := authRequest(t, s, "GET", "/api/health", nil, "", ""); code != http.StatusOK || !strings.Contains(string(raw), `"1.2.3"`) {
		t.Fatalf("health wrong: code=%d body=%s", code, raw)
	}
	// Protected API rejects anonymous access.
	if code, raw, _ := authRequest(t, s, "GET", "/api/projects", nil, "", ""); code != http.StatusUnauthorized || !strings.Contains(string(raw), "请先登录") {
		t.Fatalf("anonymous projects: code=%d body=%s", code, raw)
	}

	// Status before setup.
	code, raw, _ := authRequest(t, s, "GET", "/api/auth/status", nil, "", "")
	if code != http.StatusOK {
		t.Fatalf("status code = %d body=%s", code, raw)
	}
	var status struct {
		SetupRequired bool   `json:"setup_required"`
		Authenticated bool   `json:"authenticated"`
		Username      string `json:"username"`
		Disclaimer    struct {
			Version string `json:"version"`
			Title   string `json:"title"`
			Content string `json:"content"`
		} `json:"disclaimer"`
	}
	if err := json.Unmarshal(raw, &status); err != nil {
		t.Fatal(err)
	}
	if !status.SetupRequired || status.Authenticated {
		t.Fatalf("initial status wrong: %+v", status)
	}
	if status.Disclaimer.Version != "2026-12-24.4" || status.Disclaimer.Title != "使用须知" || status.Disclaimer.Content == "" {
		t.Fatalf("disclaimer wrong: %+v", status.Disclaimer)
	}

	// Setup validation.
	if code, raw, _ := authRequest(t, s, "POST", "/api/auth/setup", map[string]any{
		"username": "admin", "password": "Password1", "confirm_password": "Password1", "accepted_disclaimer": false,
	}, "", ""); code != http.StatusBadRequest || !strings.Contains(string(raw), "请先阅读并同意《使用须知》") {
		t.Fatalf("setup w/o disclaimer: code=%d body=%s", code, raw)
	}
	if code, raw, _ := authRequest(t, s, "POST", "/api/auth/setup", map[string]any{
		"username": "admin", "password": "Password1", "confirm_password": "Password2", "accepted_disclaimer": true,
	}, "", ""); code != http.StatusBadRequest || !strings.Contains(string(raw), "两次输入的密码不一致") {
		t.Fatalf("setup mismatch: code=%d body=%s", code, raw)
	}
	if code, raw, _ := authRequest(t, s, "POST", "/api/auth/setup", map[string]any{
		"username": "admin", "password": "short", "confirm_password": "short", "accepted_disclaimer": true,
	}, "", ""); code != http.StatusBadRequest || !strings.Contains(string(raw), "至少为 8 位") {
		t.Fatalf("setup weak password: code=%d body=%s", code, raw)
	}

	// Successful setup sets cookie and returns user.
	code, raw, res := authRequest(t, s, "POST", "/api/auth/setup", map[string]any{
		"username": "admin", "password": "Password1", "confirm_password": "Password1", "accepted_disclaimer": true,
	}, "", "")
	if code != http.StatusOK || !strings.Contains(string(raw), `"username":"admin"`) || !strings.Contains(string(raw), `"2026-12-24.4"`) {
		t.Fatalf("setup failed: code=%d body=%s", code, raw)
	}
	token := sessionTokenFromResponse(t, res)

	// Second setup rejected.
	if code, raw, _ := authRequest(t, s, "POST", "/api/auth/setup", map[string]any{
		"username": "admin2", "password": "Password2", "confirm_password": "Password2", "accepted_disclaimer": true,
	}, "", ""); code != http.StatusBadRequest || !strings.Contains(string(raw), "已初始化") {
		t.Fatalf("second setup: code=%d body=%s", code, raw)
	}

	// Status with cookie.
	code, raw, _ = authRequest(t, s, "GET", "/api/auth/status", nil, token, "")
	if code != http.StatusOK || !strings.Contains(string(raw), `"authenticated":true`) || !strings.Contains(string(raw), `"username":"admin"`) {
		t.Fatalf("authenticated status: code=%d body=%s", code, raw)
	}
	// Protected API with cookie.
	if code, raw, _ := authRequest(t, s, "GET", "/api/projects", nil, token, ""); code != http.StatusOK {
		t.Fatalf("projects with cookie: code=%d body=%s", code, raw)
	}
	// Me via cookie.
	code, raw, _ = authRequest(t, s, "GET", "/api/auth/me", nil, token, "")
	if code != http.StatusOK || !strings.Contains(string(raw), `"username":"admin"`) || !strings.Contains(string(raw), `"role":"admin"`) || !strings.Contains(string(raw), `"disclaimer_version":"2026-12-24.4"`) || !strings.Contains(string(raw), `"accepted_at"`) {
		t.Fatalf("me wrong: code=%d body=%s", code, raw)
	}
	// Me without login -> 401.
	if code, _, _ := authRequest(t, s, "GET", "/api/auth/me", nil, "", ""); code != http.StatusUnauthorized {
		t.Fatalf("anonymous me code = %d", code)
	}
	// Me via Bearer token.
	if code, raw, _ := authRequest(t, s, "GET", "/api/auth/me", nil, "", token); code != http.StatusOK || !strings.Contains(string(raw), `"username":"admin"`) {
		t.Fatalf("me bearer: code=%d body=%s", code, raw)
	}

	// Logout clears cookie and invalidates the token.
	code, raw, res = authRequest(t, s, "POST", "/api/auth/logout", map[string]any{}, token, "")
	if code != http.StatusOK || !strings.Contains(string(raw), `"ok":true`) {
		t.Fatalf("logout: code=%d body=%s", code, raw)
	}
	cleared := false
	for _, c := range res.Cookies() {
		if c.Name == auth.SessionCookieName && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatal("logout should clear session cookie")
	}
	if code, _, _ := authRequest(t, s, "GET", "/api/auth/me", nil, token, ""); code != http.StatusUnauthorized {
		t.Fatalf("me after logout code = %d", code)
	}

	// Login validation.
	if code, raw, _ := authRequest(t, s, "POST", "/api/auth/login", map[string]any{
		"username": "admin", "password": "Password1", "accepted_disclaimer": false,
	}, "", ""); code != http.StatusBadRequest || !strings.Contains(string(raw), "请先阅读并同意《使用须知》") {
		t.Fatalf("login w/o disclaimer: code=%d body=%s", code, raw)
	}
	if code, raw, _ := authRequest(t, s, "POST", "/api/auth/login", map[string]any{
		"username": "admin", "password": "WrongPass1", "accepted_disclaimer": true,
	}, "", ""); code != http.StatusUnauthorized || !strings.Contains(string(raw), "用户名或密码错误") {
		t.Fatalf("login wrong creds: code=%d body=%s", code, raw)
	}
	code, raw, res = authRequest(t, s, "POST", "/api/auth/login", map[string]any{
		"username": "admin", "password": "Password1", "accepted_disclaimer": true,
	}, "", "")
	if code != http.StatusOK || !strings.Contains(string(raw), `"username":"admin"`) {
		t.Fatalf("login failed: code=%d body=%s", code, raw)
	}
	token1 := sessionTokenFromResponse(t, res)
	_, _, res = authRequest(t, s, "POST", "/api/auth/login", map[string]any{
		"username": "admin", "password": "Password1", "accepted_disclaimer": true,
	}, "", "")
	token2 := sessionTokenFromResponse(t, res)

	// Password change.
	if code, raw, _ := authRequest(t, s, "POST", "/api/auth/password", map[string]any{
		"old_password": "WrongOld1", "new_password": "NewPassword2",
	}, token1, ""); code != http.StatusBadRequest || !strings.Contains(string(raw), "原密码错误") {
		t.Fatalf("password wrong old: code=%d body=%s", code, raw)
	}
	if code, raw, _ := authRequest(t, s, "POST", "/api/auth/password", map[string]any{
		"old_password": "Password1", "new_password": "short",
	}, token1, ""); code != http.StatusBadRequest || !strings.Contains(string(raw), "至少为 8 位") {
		t.Fatalf("password weak new: code=%d body=%s", code, raw)
	}
	if code, raw, _ := authRequest(t, s, "POST", "/api/auth/password", map[string]any{
		"old_password": "Password1", "new_password": "NewPassword2",
	}, "", ""); code != http.StatusUnauthorized {
		t.Fatalf("password anonymous: code=%d body=%s", code, raw)
	}
	if code, raw, _ := authRequest(t, s, "POST", "/api/auth/password", map[string]any{
		"old_password": "Password1", "new_password": "NewPassword2",
	}, token1, ""); code != http.StatusOK || !strings.Contains(string(raw), `"ok":true`) {
		t.Fatalf("password change failed: code=%d body=%s", code, raw)
	}
	if code, _, _ := authRequest(t, s, "GET", "/api/auth/me", nil, token1, ""); code != http.StatusOK {
		t.Fatalf("current session should survive password change: %d", code)
	}
	if code, _, _ := authRequest(t, s, "GET", "/api/auth/me", nil, token2, ""); code != http.StatusUnauthorized {
		t.Fatalf("other session should be revoked: %d", code)
	}
	if code, _, _ := authRequest(t, s, "POST", "/api/auth/login", map[string]any{
		"username": "admin", "password": "Password1", "accepted_disclaimer": true,
	}, "", ""); code != http.StatusUnauthorized {
		t.Fatalf("old password login code = %d", code)
	}
	if code, _, _ := authRequest(t, s, "POST", "/api/auth/login", map[string]any{
		"username": "admin", "password": "NewPassword2", "accepted_disclaimer": true,
	}, "", ""); code != http.StatusOK {
		t.Fatalf("new password login code = %d", code)
	}
}

func TestAuthAPILoginBeforeSetup(t *testing.T) {
	s := newAuthAPIServer(t)
	if code, raw, _ := authRequest(t, s, "POST", "/api/auth/login", map[string]any{
		"username": "admin", "password": "Password1", "accepted_disclaimer": true,
	}, "", ""); code != http.StatusBadRequest || !strings.Contains(string(raw), "请先初始化管理员账号") {
		t.Fatalf("login before setup: code=%d body=%s", code, raw)
	}
	// Logout without session is still ok.
	if code, raw, _ := authRequest(t, s, "POST", "/api/auth/logout", map[string]any{}, "", ""); code != http.StatusOK || !strings.Contains(string(raw), `"ok":true`) {
		t.Fatalf("anonymous logout: code=%d body=%s", code, raw)
	}
}

func TestMultiUserPermissionsAndManagement(t *testing.T) {
	s := newAuthAPIServer(t)
	// Setup initial administrator.
	code, raw, res := authRequest(t, s, "POST", "/api/auth/setup", map[string]any{
		"username": "admin", "password": "Password1", "confirm_password": "Password1", "accepted_disclaimer": true,
	}, "", "")
	if code != http.StatusOK || !strings.Contains(string(raw), `"role":"admin"`) {
		t.Fatalf("setup: code=%d body=%s", code, raw)
	}
	adminToken := sessionTokenFromResponse(t, res)

	// Admin creates a normal user.
	code, raw, _ = authRequest(t, s, "POST", "/api/users", map[string]any{
		"username": "analyst", "password": "Analyst1", "role": "user",
	}, adminToken, "")
	if code != http.StatusOK || !strings.Contains(string(raw), `"username":"analyst"`) || !strings.Contains(string(raw), `"role":"user"`) {
		t.Fatalf("create user: code=%d body=%s", code, raw)
	}
	// Duplicate username rejected (case-insensitive).
	if code, raw, _ := authRequest(t, s, "POST", "/api/users", map[string]any{
		"username": "Analyst", "password": "Analyst1", "role": "user",
	}, adminToken, ""); code != http.StatusBadRequest || !strings.Contains(string(raw), "已存在") {
		t.Fatalf("duplicate user: code=%d body=%s", code, raw)
	}

	// Normal user login does not mention administrator account.
	code, raw, res = authRequest(t, s, "POST", "/api/auth/login", map[string]any{
		"username": "analyst", "password": "Analyst1", "accepted_disclaimer": true,
	}, "", "")
	if code != http.StatusOK || !strings.Contains(string(raw), `"role":"user"`) || !strings.Contains(string(raw), `"username":"analyst"`) {
		t.Fatalf("user login: code=%d body=%s", code, raw)
	}
	userToken := sessionTokenFromResponse(t, res)

	// Normal user can read and work on assessment data.
	for _, path := range []string{"/api/projects", "/api/standards", "/api/evidence", "/api/runtime-config"} {
		if code, raw, _ := authRequest(t, s, "GET", path, nil, userToken, ""); code != http.StatusOK {
			t.Fatalf("normal GET %s: code=%d body=%s", path, code, raw)
		}
	}
	// Normal user is blocked from admin-only APIs.
	adminCases := []struct {
		method string
		path   string
		body   any
	}{
		{"GET", "/api/users", nil},
		{"GET", "/api/config", nil},
		{"GET", "/api/mcp", nil},
		{"POST", "/api/users", map[string]any{"username": "x1", "password": "Password1", "role": "user"}},
		{"PUT", "/api/config", map[string]any{}},
		{"POST", "/api/config/active", map[string]any{"id": "x"}},
		{"POST", "/api/config/test", map[string]any{}},
		{"GET", "/api/audit/stats", nil},
		{"POST", "/api/skills", map[string]any{"name": "x", "instructions": "# x"}},
		{"POST", "/api/standards/upload", nil},
		{"PUT", "/api/projects/missing/sensitive", map[string]any{}},
		{"POST", "/api/mcp/reload", map[string]any{}},
		{"POST", "/api/report-templates", map[string]any{}},
	}
	for _, tc := range adminCases {
		code, raw, _ := authRequest(t, s, tc.method, tc.path, tc.body, userToken, "")
		if code != http.StatusForbidden || !strings.Contains(string(raw), "无权限") {
			t.Fatalf("normal %s %s: code=%d body=%s", tc.method, tc.path, code, raw)
		}
	}

	// Admin can list and manage users.
	code, raw, _ = authRequest(t, s, "GET", "/api/users", nil, adminToken, "")
	if code != http.StatusOK || !strings.Contains(string(raw), `"username":"admin"`) || !strings.Contains(string(raw), `"username":"analyst"`) {
		t.Fatalf("list users: code=%d body=%s", code, raw)
	}
	if code, raw, _ := authRequest(t, s, "PUT", "/api/users/analyst", map[string]any{"disabled": true}, adminToken, ""); code != http.StatusOK {
		t.Fatalf("disable user: code=%d body=%s", code, raw)
	}
	if code, _, _ := authRequest(t, s, "GET", "/api/auth/me", nil, userToken, ""); code != http.StatusUnauthorized {
		t.Fatalf("disabled user session should be rejected: %d", code)
	}
	if code, raw, _ := authRequest(t, s, "POST", "/api/auth/login", map[string]any{
		"username": "analyst", "password": "Analyst1", "accepted_disclaimer": true,
	}, "", ""); code != http.StatusForbidden || !strings.Contains(string(raw), "停用") {
		t.Fatalf("disabled login: code=%d body=%s", code, raw)
	}
	// Admin cannot demote/disable/delete self.
	if code, raw, _ := authRequest(t, s, "PUT", "/api/users/admin", map[string]any{"role": "user"}, adminToken, ""); code != http.StatusBadRequest || !strings.Contains(string(raw), "当前登录") {
		t.Fatalf("self demote: code=%d body=%s", code, raw)
	}
	if code, raw, _ := authRequest(t, s, "DELETE", "/api/users/admin", nil, adminToken, ""); code != http.StatusBadRequest || !strings.Contains(string(raw), "当前登录") {
		t.Fatalf("self delete: code=%d body=%s", code, raw)
	}
	// Admin resets user password and deletes user.
	if code, raw, _ := authRequest(t, s, "PUT", "/api/users/analyst", map[string]any{"disabled": false, "new_password": "Analyst2"}, adminToken, ""); code != http.StatusOK {
		t.Fatalf("reset user: code=%d body=%s", code, raw)
	}
	if code, _, _ := authRequest(t, s, "DELETE", "/api/users/analyst", nil, adminToken, ""); code != http.StatusOK {
		t.Fatalf("delete user: code=%d", code)
	}
}

func TestGranularPermissionsAPI(t *testing.T) {
	s := newAuthAPIServer(t)
	code, _, res := authRequest(t, s, "POST", "/api/auth/setup", map[string]any{
		"username": "admin", "password": "Password1", "confirm_password": "Password1", "accepted_disclaimer": true,
	}, "", "")
	if code != http.StatusOK {
		t.Fatalf("setup failed: %d", code)
	}
	adminToken := sessionTokenFromResponse(t, res)
	// Create a restricted user with chat only.
	code, raw, _ := authRequest(t, s, "POST", "/api/users", map[string]any{
		"username": "limited", "password": "LimitPass1", "role": "user", "permissions": []string{"chat"},
	}, adminToken, "")
	if code != http.StatusOK || !strings.Contains(string(raw), `"permissions":["chat"]`) {
		t.Fatalf("create limited user: code=%d body=%s", code, raw)
	}
	code, raw, res = authRequest(t, s, "POST", "/api/auth/login", map[string]any{
		"username": "limited", "password": "LimitPass1", "accepted_disclaimer": true,
	}, "", "")
	if code != http.StatusOK || !strings.Contains(string(raw), `"permissions":["chat"]`) {
		t.Fatalf("limited login: code=%d body=%s", code, raw)
	}
	limitedToken := sessionTokenFromResponse(t, res)
	// Shared read APIs are available; project writes are denied without projects permission.
	if code, _, _ := authRequest(t, s, "GET", "/api/projects", nil, limitedToken, ""); code != http.StatusOK {
		t.Fatalf("limited GET projects: %d", code)
	}
	if code, raw, _ := authRequest(t, s, "POST", "/api/projects", map[string]any{"name": "x"}, limitedToken, ""); code != http.StatusForbidden || !strings.Contains(string(raw), "无权限") {
		t.Fatalf("limited create project: code=%d body=%s", code, raw)
	}
	if code, raw, _ := authRequest(t, s, "POST", "/api/assets", map[string]any{}, limitedToken, ""); code != http.StatusForbidden || !strings.Contains(string(raw), "无权限") {
		t.Fatalf("limited create asset: code=%d body=%s", code, raw)
	}
	// Grant projects permission; existing session picks up the new permission.
	code, raw, _ = authRequest(t, s, "PUT", "/api/users/limited", map[string]any{
		"permissions": []string{"chat", "projects"},
	}, adminToken, "")
	if code != http.StatusOK || !strings.Contains(string(raw), `"projects"`) {
		t.Fatalf("update permissions: code=%d body=%s", code, raw)
	}
	if code, raw, _ := authRequest(t, s, "POST", "/api/projects", map[string]any{"name": "受限用户项目"}, limitedToken, ""); code == http.StatusForbidden {
		t.Fatalf("granted projects permission still denied: code=%d body=%s", code, raw)
	}
}
