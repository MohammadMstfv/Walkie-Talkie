package main

import (
	"bytes"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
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

func TestLoadOrCreateCertUsesLocalCA(t *testing.T) {
	dir := t.TempDir()
	caCertPath := filepath.Join(dir, "ca.pem")
	caKeyPath := filepath.Join(dir, "ca-key.pem")
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")

	caCert, caKey, _, err := loadOrCreateCA(caCertPath, caKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := loadOrCreateCert(certPath, keyPath, caCert, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := leaf.CheckSignatureFrom(caCert); err != nil {
		t.Fatalf("server certificate is not signed by local CA: %v", err)
	}
	if err := leaf.VerifyHostname("localhost"); err != nil {
		t.Fatalf("server certificate is not valid for localhost: %v", err)
	}

	reloadedCA, _, _, err := loadOrCreateCA(caCertPath, caKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(caCert.Raw, reloadedCA.Raw) {
		t.Fatal("local CA changed when reloaded")
	}
}
