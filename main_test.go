package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestLoginCreatesSecureAuthenticatedSession(t *testing.T) {
	auth := &authManager{password: "test-password", sessions: make(map[string]time.Time)}
	badReq := httptest.NewRequest("POST", "/login", strings.NewReader(url.Values{"password": {"wrong"}}.Encode()))
	badReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badRec := httptest.NewRecorder()
	auth.login(badRec, badReq)
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong-password status = %d, want %d", badRec.Code, http.StatusUnauthorized)
	}

	req := httptest.NewRequest("POST", "/login", strings.NewReader(url.Values{"password": {"test-password"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	auth.login(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("login status = %d, want %d", rec.Code, http.StatusNoContent)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("got %d cookies, want 1", len(cookies))
	}
	cookie := cookies[0]
	if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie missing security attributes: %#v", cookie)
	}
	authReq := httptest.NewRequest("GET", "/auth", nil)
	authReq.AddCookie(cookie)
	if !auth.authenticated(authReq) {
		t.Fatal("valid session cookie was not authenticated")
	}
}

func TestPasswordIsOptionalUntilConfigured(t *testing.T) {
	auth := &authManager{sessions: make(map[string]time.Time)}
	req := httptest.NewRequest("GET", "/auth", nil)
	required, authenticated := auth.status(req)
	if required || !authenticated {
		t.Fatalf("without a password, required = %t and authenticated = %t; want false and true", required, authenticated)
	}

	session, expires, err := auth.setPassword("new-password")
	if err != nil {
		t.Fatal(err)
	}
	authReq := httptest.NewRequest("GET", "/auth", nil)
	authReq.AddCookie(&http.Cookie{Name: "walkie_session", Value: session})
	required, authenticated = auth.status(authReq)
	if !required || !authenticated || time.Until(expires) <= 0 {
		t.Fatalf("configured password status = (%t, %t), want (true, true)", required, authenticated)
	}
	required, authenticated = auth.status(req)
	if !required || authenticated {
		t.Fatalf("unauthenticated status = (%t, %t), want (true, false)", required, authenticated)
	}
}

func TestPasswordSetupIsRestrictedToHost(t *testing.T) {
	auth := &authManager{sessions: make(map[string]time.Time)}
	h := &hub{clients: make(map[*client]struct{})}
	handler := passwordHandler(auth, h)

	body := url.Values{"password": {"host-password"}}.Encode()
	remoteReq := httptest.NewRequest("POST", "/password", strings.NewReader(body))
	remoteReq.RemoteAddr = "192.0.2.10:1234"
	remoteReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	remoteReq.Header.Set("Origin", "https://example.com")
	remoteRec := httptest.NewRecorder()
	handler.ServeHTTP(remoteRec, remoteReq)
	if remoteRec.Code != http.StatusForbidden {
		t.Fatalf("remote password setup status = %d, want %d", remoteRec.Code, http.StatusForbidden)
	}

	crossOriginReq := httptest.NewRequest("POST", "/password", strings.NewReader(body))
	crossOriginReq.RemoteAddr = "127.0.0.1:1234"
	crossOriginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	crossOriginReq.Header.Set("Origin", "https://attacker.example")
	crossOriginRec := httptest.NewRecorder()
	handler.ServeHTTP(crossOriginRec, crossOriginReq)
	if crossOriginRec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin password setup status = %d, want %d", crossOriginRec.Code, http.StatusForbidden)
	}

	hostReq := httptest.NewRequest("POST", "/password", strings.NewReader(body))
	hostReq.RemoteAddr = "127.0.0.1:1234"
	hostReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	hostReq.Header.Set("Origin", "https://example.com")
	hostRec := httptest.NewRecorder()
	handler.ServeHTTP(hostRec, hostReq)
	if hostRec.Code != http.StatusNoContent {
		t.Fatalf("host password setup status = %d, want %d", hostRec.Code, http.StatusNoContent)
	}
	cookies := hostRec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatal("host password setup did not issue an authenticated session")
	}
	authReq := httptest.NewRequest("GET", "/auth", nil)
	authReq.AddCookie(cookies[0])
	if !auth.authenticated(authReq) {
		t.Fatal("host session from password setup was not authenticated")
	}
}
