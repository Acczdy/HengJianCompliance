package api

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"data-security-assessor/internal/auth"
)

type authSessionCtxKey struct{}

func withAuthSession(ctx context.Context, sess auth.Session) context.Context {
	return context.WithValue(ctx, authSessionCtxKey{}, sess)
}

func authSessionFromContext(ctx context.Context) (auth.Session, bool) {
	sess, ok := ctx.Value(authSessionCtxKey{}).(auth.Session)
	return sess, ok
}

func authTokenFromRequest(r *http.Request) string {
	if c, err := r.Cookie(auth.SessionCookieName); err == nil && c.Value != "" {
		return c.Value
	}
	if h := strings.TrimSpace(r.Header.Get("Authorization")); h != "" {
		parts := strings.Fields(h)
		if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
			return strings.TrimSpace(parts[1])
		}
	}
	return ""
}

func (s *Server) authenticate(r *http.Request) (auth.Session, bool) {
	if s.auth == nil {
		return auth.Session{}, false
	}
	token := authTokenFromRequest(r)
	if token == "" {
		return auth.Session{}, false
	}
	return s.auth.Validate(token)
}

// authExemptPath reports paths reachable without an authenticated session.
func authExemptPath(path string) bool {
	if !strings.HasPrefix(path, "/api/") {
		return true
	}
	if path == "/api/health" {
		return true
	}
	return strings.HasPrefix(path, "/api/auth/")
}

func secureCookiesEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("HENGJIAN_SECURE_COOKIES"))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func setSessionCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   int(auth.SessionTTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secureCookiesEnabled(),
	})
}

func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secureCookiesEnabled(),
	})
}

func authServiceReady(w http.ResponseWriter, s *Server) bool {
	if s.auth == nil {
		writeError(w, http.StatusInternalServerError, "认证服务未初始化")
		return false
	}
	return true
}

func writeAuthError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, auth.ErrAlreadySetup),
		errors.Is(err, auth.ErrSetupRequired),
		errors.Is(err, auth.ErrDisclaimerNotAccepted),
		errors.Is(err, auth.ErrInvalidUsername),
		errors.Is(err, auth.ErrWeakPassword),
		errors.Is(err, auth.ErrPasswordMismatch),
		errors.Is(err, auth.ErrIncorrectPassword),
		errors.Is(err, auth.ErrUserExists),
		errors.Is(err, auth.ErrInvalidRole),
		errors.Is(err, auth.ErrLastAdmin),
		errors.Is(err, auth.ErrProtectedSelf):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, auth.ErrUserNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, auth.ErrUserDisabled):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, auth.ErrInvalidCredentials):
		writeError(w, http.StatusUnauthorized, err.Error())
	case errors.Is(err, auth.ErrTooManyLoginAttempts):
		writeError(w, http.StatusTooManyRequests, err.Error())
	case errors.Is(err, auth.ErrUnauthenticated):
		writeError(w, http.StatusUnauthorized, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, err.Error())
	}
}

func sessionPermissions(sess auth.Session) []string {
	if sess.Role == auth.RoleAdmin {
		return auth.AllPermissionKeys()
	}
	if sess.Permissions == nil {
		return auth.DefaultUserPermissions()
	}
	return sess.Permissions
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	if !authServiceReady(w, s) {
		return
	}
	resp := map[string]any{
		"setup_required": s.auth.SetupRequired(),
		"authenticated":  false,
		"disclaimer":     auth.CurrentDisclaimer(),
	}
	if sess, ok := authSessionFromContext(r.Context()); ok {
		resp["authenticated"] = true
		resp["username"] = sess.Username
		resp["role"] = sess.Role
		resp["permissions"] = sessionPermissions(sess)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	if !authServiceReady(w, s) {
		return
	}
	var in struct {
		Username           string `json:"username"`
		Password           string `json:"password"`
		ConfirmPassword    string `json:"confirm_password"`
		AcceptedDisclaimer bool   `json:"accepted_disclaimer"`
	}
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if !in.AcceptedDisclaimer {
		writeError(w, http.StatusBadRequest, auth.ErrDisclaimerNotAccepted.Error())
		return
	}
	if in.Password != in.ConfirmPassword {
		writeError(w, http.StatusBadRequest, auth.ErrPasswordMismatch.Error())
		return
	}
	token, err := s.auth.Setup(in.Username, in.Password, in.AcceptedDisclaimer)
	if err != nil {
		writeAuthError(w, err)
		return
	}
	setSessionCookie(w, token)
	username := strings.TrimSpace(in.Username)
	role := auth.RoleAdmin
	if acc, ok := s.auth.User(username); ok {
		username = acc.Username
		role = acc.Role
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user":               map[string]any{"username": username, "role": role, "permissions": auth.AllPermissionKeys()},
		"disclaimer_version": auth.DisclaimerVersion,
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if !authServiceReady(w, s) {
		return
	}
	var in struct {
		Username           string `json:"username"`
		Password           string `json:"password"`
		AcceptedDisclaimer bool   `json:"accepted_disclaimer"`
	}
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	token, err := s.auth.Login(in.Username, in.Password, in.AcceptedDisclaimer)
	if err != nil {
		writeAuthError(w, err)
		return
	}
	setSessionCookie(w, token)
	username := strings.TrimSpace(in.Username)
	role := auth.RoleUser
	if acc, ok := s.auth.User(username); ok {
		username = acc.Username
		role = acc.Role
	}
	userInfo := map[string]any{"username": username, "role": role, "permissions": auth.AllPermissionKeys()}
	if acc, ok := s.auth.User(username); ok {
		if acc.Role == auth.RoleAdmin {
			userInfo["permissions"] = auth.AllPermissionKeys()
		} else if acc.Permissions != nil {
			userInfo["permissions"] = acc.Permissions
		} else {
			userInfo["permissions"] = auth.DefaultUserPermissions()
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user":               userInfo,
		"disclaimer_version": auth.DisclaimerVersion,
	})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if !authServiceReady(w, s) {
		return
	}
	if token := authTokenFromRequest(r); token != "" {
		_ = s.auth.Logout(token)
	}
	clearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	sess, ok := authSessionFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "请先登录")
		return
	}
	acceptedAt := ""
	if !sess.AcceptedAt.IsZero() {
		acceptedAt = sess.AcceptedAt.UTC().Format(time.RFC3339)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"username":           sess.Username,
		"role":               sess.Role,
		"permissions":        sessionPermissions(sess),
		"disclaimer_version": sess.DisclaimerVersion,
		"accepted_at":        acceptedAt,
	})
}

func (s *Server) handleAuthPassword(w http.ResponseWriter, r *http.Request) {
	if !authServiceReady(w, s) {
		return
	}
	sess, ok := authSessionFromContext(r.Context())
	token := authTokenFromRequest(r)
	if !ok || token == "" {
		writeError(w, http.StatusUnauthorized, "请先登录")
		return
	}
	if sess.Username == "" {
		writeError(w, http.StatusUnauthorized, "请先登录")
		return
	}
	var in struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if err := s.auth.ChangePassword(token, in.OldPassword, in.NewPassword); err != nil {
		writeAuthError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
