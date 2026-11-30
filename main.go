package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"golang.design/x/hotkey"
)

//go:embed index.html
var indexHTML []byte

type message struct {
	typ  int
	data []byte
}

type client struct {
	conn *websocket.Conn
	role string // "phone" or "laptop"
	send chan message
}

type hub struct {
	mu      sync.Mutex
	clients map[*client]struct{}
	ptt     bool
}

type authManager struct {
	mu       sync.Mutex
	password string
	sessions map[string]time.Time
}

func (a *authManager) authenticated(r *http.Request) bool {
	cookie, err := r.Cookie("walkie_session")
	if err != nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	expires, ok := a.sessions[cookie.Value]
	if !ok {
		return false
	}
	if !time.Now().Before(expires) {
		delete(a.sessions, cookie.Value)
		return false
	}
	return true
}

func (a *authManager) login(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.FormValue("password")), []byte(a.password)) != 1 {
		http.Error(w, "incorrect password", http.StatusUnauthorized)
		return
	}
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		http.Error(w, "could not create session", http.StatusInternalServerError)
		log.Printf("create session token: %v", err)
		return
	}
	session := base64.RawURLEncoding.EncodeToString(token)
	expires := time.Now().Add(12 * time.Hour)
	a.mu.Lock()
	a.sessions[session] = expires
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name:     "walkie_session",
		Value:    session,
		Path:     "/",
		Expires:  expires,
		MaxAge:   12 * 60 * 60,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (h *hub) add(c *client) {
	h.mu.Lock()
	h.clients[c] = struct{}{}
	h.mu.Unlock()
}

func (h *hub) remove(c *client) {
	h.mu.Lock()
	if _, ok := h.clients[c]; ok {
		delete(h.clients, c)
		close(c.send)
	}
	h.mu.Unlock()
}

// broadcast sends to every client with the given role ("" = everyone).
// Slow clients drop frames instead of blocking the others.
func (h *hub) broadcast(toRole string, typ int, data []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.clients {
		if toRole != "" && c.role != toRole {
			continue
		}
		select {
		case c.send <- message{typ, data}:
		default:
		}
	}
}

var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool {
		origin, err := url.Parse(r.Header.Get("Origin"))
		return err == nil && origin.Scheme == "https" && origin.Host == r.Host &&
			origin.User == nil && origin.Path == "" && origin.RawQuery == "" && origin.Fragment == ""
	},
}

func (h *hub) serveWS(w http.ResponseWriter, r *http.Request) {
	role := r.URL.Query().Get("role")
	if role != "phone" && role != "laptop" {
		http.Error(w, "role must be phone or laptop", http.StatusBadRequest)
		return
	}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Println("upgrade:", err)
		return
	}
	c := &client{conn: conn, role: role, send: make(chan message, 64)}
	h.add(c)
	log.Printf("%s connected (%s)", role, r.RemoteAddr)
	defer func() {
		h.remove(c)
		conn.Close()
		log.Printf("%s disconnected (%s)", role, r.RemoteAddr)
	}()

	go func() {
		for m := range c.send {
			if err := conn.WriteMessage(m.typ, m.data); err != nil {
				return
			}
		}
	}()

	other := "laptop"
	if role == "laptop" {
		other = "phone"
	}
	for {
		typ, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		// Audio frames are relayed to the other side. Text from clients is ignored.
		if typ == websocket.BinaryMessage {
			h.broadcast(other, typ, data)
		}
	}
}

func (h *hub) setPTT(on bool) {
	h.mu.Lock()
	if h.ptt == on {
		h.mu.Unlock()
		return
	}
	h.ptt = on
	h.mu.Unlock()
	h.broadcast("", websocket.TextMessage, []byte(fmt.Sprintf(`{"type":"ptt","on":%t}`, on)))
}

// runHotkey makes a global hold-to-talk key. While held, the laptop page
// is told to stream your mic to the phone.
func (h *hub) runHotkey(key hotkey.Key, name string) {
	hk := hotkey.New(nil, key)
	if err := hk.Register(); err != nil {
		log.Printf("could not register hotkey %s: %v", name, err)
		return
	}
	log.Printf("hold %s anywhere to talk to the phone", name)
	for {
		select {
		case <-hk.Keydown():
			h.setPTT(true)
		case <-hk.Keyup():
			h.setPTT(false)
		}
	}
}

func lanIPs() []net.IP {
	var ips []net.IP
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil && !ipn.IP.IsLoopback() {
			ips = append(ips, ipn.IP)
		}
	}
	return ips
}

func readPEMPair(certFile, keyFile string) ([]byte, []byte, bool, error) {
	certPEM, certErr := os.ReadFile(certFile)
	keyPEM, keyErr := os.ReadFile(keyFile)
	if os.IsNotExist(certErr) && os.IsNotExist(keyErr) {
		return nil, nil, true, nil
	}
	if certErr != nil {
		return nil, nil, false, fmt.Errorf("read certificate %s: %w", certFile, certErr)
	}
	if keyErr != nil {
		return nil, nil, false, fmt.Errorf("read private key %s: %w", keyFile, keyErr)
	}
	return certPEM, keyPEM, false, nil
}

func writePEMPair(certFile, keyFile string, certPEM, keyPEM []byte) error {
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(certFile, certPEM, 0o644); err != nil {
		if removeErr := os.Remove(keyFile); removeErr != nil && !os.IsNotExist(removeErr) {
			return fmt.Errorf("write certificate: %v; remove incomplete private key: %w", err, removeErr)
		}
		return err
	}
	return nil
}

func loadOrCreateCA(certFile, keyFile string) (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	certPEM, keyPEM, missing, err := readPEMPair(certFile, keyFile)
	if err != nil {
		return nil, nil, nil, err
	}
	if !missing {
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("load local CA key pair: %w", err)
		}
		cert, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return nil, nil, nil, fmt.Errorf("parse local CA certificate: %w", err)
		}
		key, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
		now := time.Now()
		if !ok || !cert.IsCA || cert.CheckSignatureFrom(cert) != nil ||
			now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return nil, nil, nil, fmt.Errorf("local CA certificate or private key is invalid")
		}
		return cert, key, certPEM, nil
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Walkie-Talkie Local CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := writePEMPair(certFile, keyFile, certPEM, keyPEM); err != nil {
		return nil, nil, nil, fmt.Errorf("save local CA: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	return cert, key, certPEM, nil
}

func serverCertValid(cert, ca *x509.Certificate) bool {
	if cert.CheckSignatureFrom(ca) != nil || time.Now().Before(cert.NotBefore) || time.Now().After(cert.NotAfter) {
		return false
	}
	if cert.VerifyHostname("localhost") != nil {
		return false
	}
	for _, ip := range lanIPs() {
		if cert.VerifyHostname(ip.String()) != nil {
			return false
		}
	}
	return true
}

func loadOrCreateCert(certFile, keyFile string, caCert *x509.Certificate, caKey *ecdsa.PrivateKey) (tls.Certificate, error) {
	certPEM, keyPEM, missing, err := readPEMPair(certFile, keyFile)
	if err != nil {
		return tls.Certificate{}, err
	}
	if !missing {
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("load server certificate key pair: %w", err)
		}
		cert, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("parse server certificate: %w", err)
		}
		if serverCertValid(cert, caCert) {
			pair.Leaf = cert
			return pair, nil
		}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := randomSerial()
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "walkie"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           append([]net.IP{net.ParseIP("127.0.0.1")}, lanIPs()...),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := writePEMPair(certFile, keyFile, certPEM, keyPEM); err != nil {
		return tls.Certificate{}, fmt.Errorf("save server certificate: %w", err)
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}

func randomSerial() (*big.Int, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	return serial, nil
}

func newPassword() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func main() {
	addr := flag.String("addr", ":8443", "listen address")
	flag.Parse()

	password, err := newPassword()
	if err != nil {
		log.Fatal(err)
	}
	configRoot, err := os.UserConfigDir()
	if err != nil {
		log.Fatal(err)
	}
	configDir := filepath.Join(configRoot, "Walkie-Talkie")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		log.Fatal(err)
	}
	caCert, caKey, caPEM, err := loadOrCreateCA(
		filepath.Join(configDir, "walkie-ca.pem"),
		filepath.Join(configDir, "walkie-ca-key.pem"),
	)
	if err != nil {
		log.Fatal(err)
	}
	caFingerprint := sha256.Sum256(caCert.Raw)
	cert, err := loadOrCreateCert(
		filepath.Join(configDir, "walkie-cert.pem"),
		filepath.Join(configDir, "walkie-key.pem"),
		caCert,
		caKey,
	)
	if err != nil {
		log.Fatal(err)
	}

	h := &hub{clients: map[*client]struct{}{}}
	auth := &authManager{password: password, sessions: make(map[string]time.Time)}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(indexHTML)
	})
	mux.HandleFunc("/walkie-ca.crt", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Header().Set("Content-Disposition", `attachment; filename="walkie-ca.crt"`)
		if _, err := w.Write(caPEM); err != nil {
			log.Printf("write CA certificate: %v", err)
		}
	})
	mux.HandleFunc("/login", auth.login)
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !auth.authenticated(r) {
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		if !auth.authenticated(r) {
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		h.serveWS(w, r)
	})

	go h.runHotkey(hotkey.KeyF8, "F8")

	_, port, _ := net.SplitHostPort(*addr)
	fmt.Println()
	fmt.Printf("  On your laptop, open:  https://localhost:%s/?role=laptop\n", port)
	for _, ip := range lanIPs() {
		fmt.Printf("  On the phone, open:    https://%s:%s/\n", ip, port)
	}
	fmt.Printf("  Local CA certificate: https://localhost:%s/walkie-ca.crt\n", port)
	fmt.Printf("  CA SHA-256 fingerprint: %s\n", hex.EncodeToString(caFingerprint[:]))
	fmt.Println("  Install the CA on both devices and verify its fingerprint before using the app.")
	fmt.Printf("  Keep the private CA key private: %s\n", filepath.Join(configDir, "walkie-ca-key.pem"))
	fmt.Printf("  Session password:     %s\n", password)
	fmt.Println()

	srv := &http.Server{
		Addr:      *addr,
		Handler:   mux,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
	}
	log.Fatal(srv.ListenAndServeTLS("", ""))
}
