package auth

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"data-security-assessor/internal/store"
)

func newTestService(t *testing.T) (*Service, *store.Store) {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return New(st), st
}

func TestHashAndVerifyPassword(t *testing.T) {
	salt, hash, err := HashPassword("CorrectHorse1")
	if err != nil {
		t.Fatal(err)
	}
	if salt == "" || hash == "" {
		t.Fatal("empty salt or hash")
	}
	if !VerifyPassword("CorrectHorse1", salt, hash) {
		t.Fatal("verify should accept correct password")
	}
	if VerifyPassword("CorrectHorse2", salt, hash) {
		t.Fatal("verify should reject wrong password")
	}
	if VerifyPassword("CorrectHorse1", "bad-salt", hash) || VerifyPassword("CorrectHorse1", salt, "bad-hash") {
		t.Fatal("verify should reject malformed salt/hash")
	}
	salt2, hash2, err := HashPassword("CorrectHorse1")
	if err != nil {
		t.Fatal(err)
	}
	if salt2 == salt || hash2 == hash {
		t.Fatal("password hashes must use unique salts")
	}
}

func TestSetupLoginLogoutLifecycle(t *testing.T) {
	svc, st := newTestService(t)
	if !svc.SetupRequired() {
		t.Fatal("fresh service should require setup")
	}
	if _, err := svc.Setup("admin", "Password1", false); !errors.Is(err, ErrDisclaimerNotAccepted) {
		t.Fatalf("setup without disclaimer err = %v", err)
	}
	if _, err := svc.Setup("a", "Password1", true); !errors.Is(err, ErrInvalidUsername) {
		t.Fatalf("short username err = %v", err)
	}
	if _, err := svc.Setup("admin", "short", true); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("weak password err = %v", err)
	}

	token, err := svc.Setup(" admin ", "Password1", true)
	if err != nil {
		t.Fatal(err)
	}
	if token == "" {
		t.Fatal("setup returned empty token")
	}
	if svc.SetupRequired() {
		t.Fatal("setup should not be required after account creation")
	}
	if _, err := svc.Setup("admin2", "Password2", true); !errors.Is(err, ErrAlreadySetup) {
		t.Fatalf("second setup err = %v", err)
	}

	acc, ok := svc.Account()
	if !ok || acc.Username != "admin" {
		t.Fatalf("account wrong: %+v", acc)
	}
	if acc.DisclaimerVersion != DisclaimerVersion || acc.DisclaimerAcceptedAt.IsZero() {
		t.Fatalf("setup should record disclaimer acceptance: %+v", acc)
	}
	if _, err := os.Stat(filepath.Join(st.Dir(), "auth.json")); err != nil {
		t.Fatalf("auth.json missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(st.Dir(), "auth_sessions.json")); err != nil {
		t.Fatalf("auth_sessions.json missing: %v", err)
	}

	sess, ok := svc.Validate(token)
	if !ok {
		t.Fatal("session token should be valid")
	}
	if sess.Username != "admin" || sess.DisclaimerVersion != DisclaimerVersion || sess.AcceptedAt.IsZero() {
		t.Fatalf("session wrong: %+v", sess)
	}
	if !sess.ExpiresAt.After(time.Now().Add(6*24*time.Hour)) || !sess.ExpiresAt.Before(time.Now().Add(8*24*time.Hour)) {
		t.Fatalf("session expiry should be ~7 days: %v", sess.ExpiresAt)
	}

	if _, err := svc.Login("admin", "Password1", false); !errors.Is(err, ErrDisclaimerNotAccepted) {
		t.Fatalf("login without disclaimer err = %v", err)
	}
	if _, err := svc.Login("admin", "WrongPass1", true); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("login wrong password err = %v", err)
	}
	if _, err := svc.Login("other", "Password1", true); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("login wrong username err = %v", err)
	}
	loginToken, err := svc.Login("admin", "Password1", true)
	if err != nil {
		t.Fatal(err)
	}
	if loginToken == token {
		t.Fatal("login should issue a new token")
	}

	// Persistence: a new service instance sees the account and sessions.
	persisted := New(st)
	if persisted.SetupRequired() {
		t.Fatal("persisted account should skip setup")
	}
	if _, ok := persisted.Validate(loginToken); !ok {
		t.Fatal("session should survive service restart")
	}

	if err := svc.Logout(loginToken); err != nil {
		t.Fatal(err)
	}
	if _, ok := svc.Validate(loginToken); ok {
		t.Fatal("logged out token should be invalid")
	}
	if _, ok := svc.Validate(token); !ok {
		t.Fatal("other session should remain valid after logout")
	}
}

func TestChangePasswordRevokesOtherSessions(t *testing.T) {
	svc, _ := newTestService(t)
	if _, err := svc.Setup("admin", "Password1", true); err != nil {
		t.Fatal(err)
	}
	current, err := svc.Login("admin", "Password1", true)
	if err != nil {
		t.Fatal(err)
	}
	other, err := svc.Login("admin", "Password1", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.ChangePassword(current, "WrongOld1", "NewPassword2"); !errors.Is(err, ErrIncorrectPassword) {
		t.Fatalf("wrong old password err = %v", err)
	}
	if err := svc.ChangePassword(current, "Password1", "short"); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("weak new password err = %v", err)
	}
	if err := svc.ChangePassword("unknown-token", "Password1", "NewPassword2"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("unknown token err = %v", err)
	}
	if err := svc.ChangePassword(current, "Password1", "NewPassword2"); err != nil {
		t.Fatal(err)
	}
	if _, ok := svc.Validate(current); !ok {
		t.Fatal("current session should stay valid")
	}
	if _, ok := svc.Validate(other); ok {
		t.Fatal("other sessions should be revoked")
	}
	if _, err := svc.Login("admin", "Password1", true); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("old password login err = %v", err)
	}
	if _, err := svc.Login("admin", "NewPassword2", true); err != nil {
		t.Fatalf("new password login failed: %v", err)
	}
}

func TestEnvBootstrap(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("AUTH_USERNAME", "root")
	t.Setenv("AUTH_PASSWORD", "Bootstrap1")
	svc := New(st)
	if svc.SetupRequired() {
		t.Fatal("env bootstrap should create account")
	}
	if _, err := svc.Login("root", "Bootstrap1", false); !errors.Is(err, ErrDisclaimerNotAccepted) {
		t.Fatalf("bootstrap login without disclaimer err = %v", err)
	}
	token, err := svc.Login("root", "Bootstrap1", true)
	if err != nil {
		t.Fatal(err)
	}
	sess, ok := svc.Validate(token)
	if !ok || sess.Username != "root" {
		t.Fatalf("bootstrap login session wrong: %+v ok=%v", sess, ok)
	}
}

func TestExpiredSessionRejected(t *testing.T) {
	svc, st := newTestService(t)
	if _, err := svc.Setup("admin", "Password1", true); err != nil {
		t.Fatal(err)
	}
	f := sessionsFile{Sessions: map[string]Session{
		"expired-token": {
			Username:          "admin",
			CreatedAt:         time.Now().Add(-8 * 24 * time.Hour),
			ExpiresAt:         time.Now().Add(-time.Hour),
			DisclaimerVersion: DisclaimerVersion,
		},
	}}
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.Dir(), "auth_sessions.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := svc.Validate("expired-token"); ok {
		t.Fatal("expired session should be rejected")
	}
}

func TestLegacyAdministratorMigration(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	salt, hash, err := HashPassword("Password1")
	if err != nil {
		t.Fatal(err)
	}
	legacy := Account{Username: "admin", Salt: salt, Hash: hash, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	b, _ := json.Marshal(legacy)
	if err := os.WriteFile(filepath.Join(st.Dir(), "auth.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	svc := New(st)
	if svc.SetupRequired() {
		t.Fatal("legacy account should not require setup")
	}
	token, err := svc.Login("admin", "Password1", true)
	if err != nil {
		t.Fatalf("legacy login failed: %v", err)
	}
	sess, ok := svc.Validate(token)
	if !ok || sess.Role != RoleAdmin || !svc.IsAdmin(sess) {
		t.Fatalf("legacy account should migrate to admin: %+v", sess)
	}
}

func TestMultiUserLifecycle(t *testing.T) {
	svc, _ := newTestService(t)
	if _, err := svc.Setup("admin", "Password1", true); err != nil {
		t.Fatal(err)
	}
	user, err := svc.CreateUser("analyst", "Analyst1", RoleUser)
	if err != nil || user.Role != RoleUser {
		t.Fatalf("create user: %+v err=%v", user, err)
	}
	if _, err := svc.CreateUser("ANALYST", "Analyst1", RoleUser); !errors.Is(err, ErrUserExists) {
		t.Fatalf("duplicate user err = %v", err)
	}
	userToken, err := svc.Login("analyst", "Analyst1", true)
	if err != nil {
		t.Fatal(err)
	}
	sess, ok := svc.Validate(userToken)
	if !ok || sess.Role != RoleUser || svc.IsAdmin(sess) {
		t.Fatalf("user session role wrong: %+v", sess)
	}
	// Promote, disable, then delete.
	adminRole := RoleAdmin
	if u, err := svc.UpdateUser("admin", "analyst", &adminRole, nil, nil); err != nil || u.Role != RoleAdmin {
		t.Fatalf("promote: %+v err=%v", u, err)
	}
	disabled := true
	if _, err := svc.UpdateUser("admin", "analyst", nil, &disabled, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Login("analyst", "Analyst1", true); !errors.Is(err, ErrUserDisabled) {
		t.Fatalf("disabled login err = %v", err)
	}
	if _, err := svc.UpdateUser("admin", "analyst", nil, &disabled, nil); err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteUser("admin", "analyst"); err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteUser("admin", "admin"); !errors.Is(err, ErrProtectedSelf) {
		t.Fatalf("delete self err = %v", err)
	}
	// Last active administrator is protected.
	userRole := RoleUser
	disabled = false
	_ = userRole
	if _, err := svc.UpdateUser("admin", "admin", &userRole, nil, nil); !errors.Is(err, ErrProtectedSelf) {
		t.Fatalf("demote self err = %v", err)
	}
	other, err := svc.CreateUser("admin2", "Password2", RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	_ = other
	// Logged-in admin2 can demote admin; last admin protection remains for admin2.
	if _, err := svc.UpdateUser("admin2", "admin", &userRole, nil, nil); err != nil {
		t.Fatalf("demote other admin: %v", err)
	}
	if _, err := svc.UpdateUser("admin2", "admin2", &userRole, nil, nil); !errors.Is(err, ErrProtectedSelf) {
		t.Fatalf("demote self should be protected: %v", err)
	}
}
