package main

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type Server struct {
	cfg    Config
	store  *Store
	mux    *http.ServeMux
	static fs.FS
}

func NewServer(cfg Config, store *Store) *Server {
	s := &Server{cfg: cfg, store: store, mux: http.NewServeMux()}
	static, _ := fs.Sub(webAssets, "web")
	s.static = static

	s.mux.HandleFunc("GET /api/health", s.handleHealth)
	s.mux.HandleFunc("POST /admin/setup", s.handleSetup)
	s.mux.HandleFunc("POST /admin/login", s.handleLogin)
	s.mux.HandleFunc("POST /admin/logout", s.handleLogout)
	s.mux.HandleFunc("GET /admin/status", s.handleAdminStatus)
	s.mux.HandleFunc("GET /admin/settings", s.handleSettings)
	s.mux.HandleFunc("POST /admin/settings", s.handleSetSettings)
	s.mux.HandleFunc("GET /admin/mcp-key", s.handleMCPKey)
	s.mux.HandleFunc("POST /admin/mcp-key/regenerate", s.handleMCPKeyRegenerate)
	s.mux.HandleFunc("GET /admin/state", s.handleAdminState)
	s.mux.HandleFunc("GET /admin/stats", s.handleAdminStats)
	s.mux.HandleFunc("GET /admin/tokens", s.handleAdminTokens)
	s.mux.HandleFunc("GET /admin/audit", s.handleAdminAudit)
	s.mux.HandleFunc("POST /admin/token", s.handleCreateToken)
	s.mux.HandleFunc("POST /admin/revoke", s.handleRevoke)
	s.mux.HandleFunc("GET /terminal", s.handleTerminalPage)
	s.mux.HandleFunc("GET /term/ws", s.handleTerminalWS)
	s.mux.HandleFunc("/mcp", s.handleMCP)
	s.mux.HandleFunc("GET /xterm/", func(w http.ResponseWriter, r *http.Request) {
		http.FileServer(http.FS(s.static)).ServeHTTP(w, r)
	})
	s.mux.HandleFunc("GET /style.css", s.serveFile("style.css"))
	s.mux.HandleFunc("GET /app.js", s.serveFile("app.js"))
	s.mux.HandleFunc("GET /term.js", s.serveFile("term.js"))
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		s.serveFile("index.html")(w, r)
	})
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	s.mux.ServeHTTP(w, r)
}

func (s *Server) serveFile(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, err := fs.ReadFile(s.static, name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if strings.HasSuffix(name, ".css") {
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
		} else if strings.HasSuffix(name, ".js") {
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		} else {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
		}
		_, _ = w.Write(b)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func readJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 128*1024)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
		return false
	}
	return true
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": appVersion})
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	if s.store.HasAdmin() {
		http.Error(w, "already initialized", http.StatusConflict)
		return
	}
	if !sameOrigin(r) {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if err := s.store.SetupAdmin(req.Password); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	setSessionCookie(w, s.store.CreateSession(), int(s.cfg.SessionTTL.Seconds()))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if s.store.TooManyFailures(ip) {
		http.Error(w, "登录尝试过多，请稍后再试", http.StatusTooManyRequests)
		return
	}
	if !sameOrigin(r) {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if !s.store.VerifyAdmin(req.Password) {
		s.store.RecordFailure(ip)
		http.Error(w, "口令错误", http.StatusUnauthorized)
		return
	}
	s.store.ClearFailures(ip)
	setSessionCookie(w, s.store.CreateSession(), int(s.cfg.SessionTTL.Seconds()))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	s.store.DeleteSession(readSessionCookie(r))
	setSessionCookie(w, "", -1)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAdminStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"configured": s.store.HasAdmin(),
		"logged_in":  s.store.VerifySession(readSessionCookie(r)),
	})
}

func (s *Server) handleAdminState(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version": appVersion,
		"tokens":  s.store.ListTokens(),
		"audit":   s.store.RecentAudit(80),
	})
}

func queryInt(r *http.Request, key string, fallback int) int {
	v := r.URL.Query().Get(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return fallback
	}
	return n
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, s.store.Settings())
}

func (s *Server) handleSetSettings(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) || !sameOrigin(r) {
		return
	}
	var req struct {
		AutoIssue *bool `json:"auto_issue"`
	}
	if !readJSON(w, r, &req) || req.AutoIssue == nil {
		http.Error(w, "auto_issue is required", http.StatusBadRequest)
		return
	}
	if err := s.store.SetAutoIssue(*req.AutoIssue); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, s.store.Settings())
}

func (s *Server) handleMCPKey(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	k := s.store.MCPIdentityKey()
	writeJSON(w, http.StatusOK, map[string]any{
		"key": k.Key, "created_at": k.CreatedAt,
		"endpoint": "http://" + r.Host + "/mcp",
	})
}

func (s *Server) handleMCPKeyRegenerate(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) || !sameOrigin(r) {
		return
	}
	k, err := s.store.RegenerateMCPKey()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"key": k.Key, "created_at": k.CreatedAt,
		"endpoint": "http://" + r.Host + "/mcp",
	})
}

func (s *Server) handleAdminStats(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	st := s.store.Stats()
	st["version"] = appVersion
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleAdminTokens(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	page := queryInt(r, "page", 1)
	size := queryInt(r, "page_size", 20)
	writeJSON(w, http.StatusOK, s.store.TokensPage(page, size, r.URL.Query().Get("q"), r.URL.Query().Get("status")))
}

func (s *Server) handleAdminAudit(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	page := queryInt(r, "page", 1)
	size := queryInt(r, "page_size", 20)
	writeJSON(w, http.StatusOK, s.store.AuditPage(page, size, r.URL.Query().Get("q"), r.URL.Query().Get("result")))
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) || !sameOrigin(r) {
		return
	}
	var req struct {
		Label   string `json:"label"`
		TTL     int    `json:"ttl"`
		MaxUses int    `json:"max_uses"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.TTL <= 0 {
		req.TTL = 3600
	}
	if req.TTL < 60 || req.TTL > 30*24*3600 {
		http.Error(w, "有效期需在 60 秒到 30 天之间", http.StatusBadRequest)
		return
	}
	if req.MaxUses < 0 || req.MaxUses > 100000 {
		http.Error(w, "使用次数非法", http.StatusBadRequest)
		return
	}
	if len(req.Label) > 60 {
		req.Label = req.Label[:60]
	}
	rec, plain, err := s.store.CreateToken(req.Label, req.TTL, req.MaxUses)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token": plain, "id": rec.ID, "expires_at": rec.ExpiresAt.Format(time.RFC3339),
	})
}

func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) || !sameOrigin(r) {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if !readJSON(w, r, &req) || !s.store.RevokeToken(req.ID) {
		http.Error(w, "令牌不存在", http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleTerminalPage(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	s.serveFile("terminal.html")(w, r)
}
