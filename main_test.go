package main

import (
	"encoding/base64"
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

func TestNewSessionPasswordIsURLSafe(t *testing.T) {
	password, err := newSessionPassword()
	if err != nil {
		t.Fatal(err)
	}
	token, err := base64.RawURLEncoding.DecodeString(password)
	if err != nil {
		t.Fatalf("generated password is not URL-safe base64: %v", err)
	}
	if len(token) != 18 {
		t.Fatalf("decoded password length = %d, want 18", len(token))
	}
}
