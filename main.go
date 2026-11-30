package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/base64"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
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
	role string // "user" or "host"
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
	_, authenticated := a.status(r)
	return authenticated
}

func (a *authManager) status(r *http.Request) (bool, bool) {
	cookie, err := r.Cookie("walkie_session")
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.password == "" {
		return false, true
	}
	if err != nil {
		return true, false
	}
	expires, ok := a.sessions[cookie.Value]
	if !ok {
		return true, false
	}
	if !time.Now().Before(expires) {
		delete(a.sessions, cookie.Value)
		return true, false
	}
	return true, true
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
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		http.Error(w, "could not create session", http.StatusInternalServerError)
		log.Printf("create session token: %v", err)
		return
	}
	session := base64.RawURLEncoding.EncodeToString(token)
	expires := time.Now().Add(12 * time.Hour)
	a.mu.Lock()
	if a.password == "" || subtle.ConstantTimeCompare([]byte(r.FormValue("password")), []byte(a.password)) != 1 {
		a.mu.Unlock()
		http.Error(w, "incorrect password", http.StatusUnauthorized)
		return
	}
	a.sessions[session] = expires
	a.mu.Unlock()
	setSessionCookie(w, session, expires)
	w.WriteHeader(http.StatusNoContent)
}

func (a *authManager) setPassword(password string) (string, time.Time, error) {
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		return "", time.Time{}, err
	}
	session := base64.RawURLEncoding.EncodeToString(token)
	expires := time.Now().Add(12 * time.Hour)
	a.mu.Lock()
	a.password = password
	a.sessions = map[string]time.Time{session: expires}
	a.mu.Unlock()
	return session, expires, nil
}

func setSessionCookie(w http.ResponseWriter, session string, expires time.Time) {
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
}

func isHostLocalRequest(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return false
	}
	origin, err := url.Parse(r.Header.Get("Origin"))
	return err == nil && origin.Scheme == "https" && origin.Host == r.Host &&
		origin.User == nil && origin.Path == "" && origin.RawQuery == "" && origin.Fragment == ""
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

func (h *hub) disconnectAll() {
	h.mu.Lock()
	clients := make([]*client, 0, len(h.clients))
	for c := range h.clients {
		clients = append(clients, c)
	}
	h.mu.Unlock()
	for _, c := range clients {
		c.conn.Close()
	}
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
	if role != "user" && role != "host" {
		http.Error(w, "role must be user or host", http.StatusBadRequest)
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

	other := "host"
	if role == "host" {
		other = "user"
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

// runHotkey makes a global hold-to-talk key. While held, the host page
// is told to stream your mic to the user.
func (h *hub) runHotkey(key hotkey.Key, name string) {
	hk := hotkey.New(nil, key)
	if err := hk.Register(); err != nil {
		log.Printf("could not register hotkey %s: %v", name, err)
		return
	}
	log.Printf("hold %s anywhere to talk to the user", name)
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

func openBrowser(target string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", target)
	case "darwin":
		cmd = exec.Command("open", target)
	default:
		cmd = exec.Command("xdg-open", target)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// loadOrCreateCert reuses cert.pem/key.pem so user devices only have to accept
// the certificate warning once. Delete both files if the host's IP changes.
func loadOrCreateCert(certFile, keyFile string) (tls.Certificate, error) {
	if c, err := tls.LoadX509KeyPair(certFile, keyFile); err == nil {
		return c, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "walkie"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           append([]net.IP{net.ParseIP("127.0.0.1")}, lanIPs()...),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certFile, certPEM, 0o644); err != nil {
		return tls.Certificate{}, err
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}

func passwordHandler(auth *authManager, h *hub) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !isHostLocalRequest(r) {
			http.Error(w, "password can only be set from the host device", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1024)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		newPassword := r.FormValue("password")
		if newPassword == "" {
			http.Error(w, "password cannot be empty", http.StatusBadRequest)
			return
		}
		session, expires, err := auth.setPassword(newPassword)
		if err != nil {
			log.Printf("set password: %v", err)
			http.Error(w, "could not set password", http.StatusInternalServerError)
			return
		}
		h.disconnectAll()
		setSessionCookie(w, session, expires)
		w.WriteHeader(http.StatusNoContent)
	}
}

func main() {
	addr := flag.String("addr", ":8443", "listen address")
	password := flag.String("password", "", "optional shared password")
	flag.Parse()

	exePath, err := os.Executable()
	if err != nil {
		log.Fatal("find executable location: ", err)
	}
	appDir := filepath.Dir(exePath)
	cert, err := loadOrCreateCert(filepath.Join(appDir, "cert.pem"), filepath.Join(appDir, "key.pem"))
	if err != nil {
		log.Fatal(err)
	}

	h := &hub{clients: map[*client]struct{}{}}
	auth := &authManager{password: *password, sessions: make(map[string]time.Time)}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(indexHTML)
	})
	mux.HandleFunc("/login", auth.login)
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		required, authenticated := auth.status(r)
		w.Header().Set("X-Password-Required", strconv.FormatBool(required))
		if !authenticated {
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/password", passwordHandler(auth, h))
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		if !auth.authenticated(r) {
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		h.serveWS(w, r)
	})

	go h.runHotkey(hotkey.KeyF8, "F8")

	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal("listen: ", err)
	}
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		log.Fatal("get listening port: ", err)
	}
	hostURL := fmt.Sprintf("https://localhost:%s/?role=host", port)
	fmt.Println()
	fmt.Printf("  On the host, open:     %s\n", hostURL)
	for _, ip := range lanIPs() {
		fmt.Printf("  On a user device, open: https://%s:%s/?role=user\n", ip, port)
	}
	if *password == "" {
		fmt.Println("  Password protection starts off; anyone who can reach the server can connect.")
	} else {
		fmt.Println("  Password protection is enabled.")
	}
	fmt.Println()

	if err := openBrowser(hostURL); err != nil {
		log.Printf("could not open browser: %v", err)
	}

	srv := &http.Server{
		Addr:      *addr,
		Handler:   mux,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
	}
	log.Fatal(srv.ServeTLS(listener, "", ""))
}
