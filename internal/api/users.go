package api

import (
	"net/http"
	"strings"

	"data-security-assessor/internal/auth"
)

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	if !authServiceReady(w, s) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"users":                    s.auth.ListUsers(),
		"permission_groups":        auth.PermissionGroups,
		"default_user_permissions": auth.DefaultUserPermissions(),
	})
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	if !authServiceReady(w, s) {
		return
	}
	var in struct {
		Username    string   `json:"username"`
		Password    string   `json:"password"`
		Role        string   `json:"role"`
		Permissions []string `json:"permissions"`
	}
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	user, err := s.auth.CreateUserWithPermissions(in.Username, in.Password, in.Role, in.Permissions)
	if err != nil {
		writeAuthError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": user})
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	if !authServiceReady(w, s) {
		return
	}
	actor := ""
	if sess, ok := authSessionFromContext(r.Context()); ok {
		actor = sess.Username
	}
	username := strings.TrimSpace(r.PathValue("username"))
	if username == "" {
		writeError(w, http.StatusBadRequest, "用户名不能为空")
		return
	}
	var in struct {
		Role        *string   `json:"role"`
		Disabled    *bool     `json:"disabled"`
		Password    *string   `json:"password"`
		NewPassword *string   `json:"new_password"`
		Permissions *[]string `json:"permissions"`
	}
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	newPassword := in.NewPassword
	if newPassword == nil {
		newPassword = in.Password
	}
	user, err := s.auth.UpdateUserWithPermissions(actor, username, in.Role, in.Disabled, newPassword, in.Permissions)
	if err != nil {
		writeAuthError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": user})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	if !authServiceReady(w, s) {
		return
	}
	actor := ""
	if sess, ok := authSessionFromContext(r.Context()); ok {
		actor = sess.Username
	}
	username := strings.TrimSpace(r.PathValue("username"))
	if username == "" {
		writeError(w, http.StatusBadRequest, "用户名不能为空")
		return
	}
	if err := s.auth.DeleteUser(actor, username); err != nil {
		writeAuthError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

var _ = auth.RoleAdmin
