package auth

import (
	"errors"
	"testing"
	"time"
)

func TestLoginRateLimitLockout(t *testing.T) {
	svc, _ := newTestService(t)
	if _, err := svc.Setup("admin", "Password1", true); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxLoginFailures-1; i++ {
		if _, err := svc.Login("admin", "WrongPass1", true); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d err = %v, want ErrInvalidCredentials", i+1, err)
		}
	}
	if _, err := svc.Login("admin", "WrongPass1", true); !errors.Is(err, ErrTooManyLoginAttempts) {
		t.Fatalf("threshold attempt err = %v, want ErrTooManyLoginAttempts", err)
	}
	if _, err := svc.Login("admin", "Password1", true); !errors.Is(err, ErrTooManyLoginAttempts) {
		t.Fatalf("correct password during lockout err = %v, want ErrTooManyLoginAttempts", err)
	}
	// Simulate lockout expiry; successful login should clear the failure state.
	svc.mu.Lock()
	rec := svc.loginFailures["admin"]
	if rec == nil {
		svc.mu.Unlock()
		t.Fatal("login failure record missing")
	}
	rec.LockedUntil = time.Now().Add(-time.Second)
	svc.mu.Unlock()
	token, err := svc.Login("admin", "Password1", true)
	if err != nil || token == "" {
		t.Fatalf("login after lock expiry failed: %v", err)
	}
	svc.mu.Lock()
	_, remains := svc.loginFailures["admin"]
	svc.mu.Unlock()
	if remains {
		t.Fatal("successful login did not clear failure record")
	}
}
