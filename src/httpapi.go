package main

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Server struct {
	cfg        Config
	store      *Store
	mux        *http.ServeMux
	static     fs.FS
	terminalMu sync.Mutex
	terminals  map[string]map[io.Closer]struct{}
}

func NewServer(cfg Config, store *Store) *Server {
	s := &Server{cfg: cfg, store: store, mux: http.NewServeMux(), terminals: make(map[string]map[io.Closer]struct{})}
	static, _ := fs.Sub(webAssets, "web")
	s.static = static

	s.mux.HandleFunc("GET /api/health", s.handleHealth)
	s.mux.HandleFunc("POST /admin/setup", s.handleSetup)
	s.mux.HandleFunc("POST /admin/login", s.handleLogin)
	s.mux.HandleFunc("POST /admin/logout", s.handleLogout)
	s.mux.HandleFunc("POST /admin/password", s.handleChangePassword)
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

func (s *Server) registerTerminal(sessionID string, conn io.Closer) bool {
	s.terminalMu.Lock()
	defer s.terminalMu.Unlock()
	if !s.store.VerifySession(sessionID) {
		return false
	}
	if s.terminals[sessionID] == nil {
		s.terminals[sessionID] = make(map[io.Closer]struct{})
	}
	s.terminals[sessionID][conn] = struct{}{}
	return true
}

func (s *Server) unregisterTerminal(sessionID string, conn io.Closer) {
	s.terminalMu.Lock()
	defer s.terminalMu.Unlock()
	delete(s.terminals[sessionID], conn)
	if len(s.terminals[sessionID]) == 0 {
		delete(s.terminals, sessionID)
	}
}

func (s *Server) closeTerminals(sessionID string) {
	s.terminalMu.Lock()
	defer s.terminalMu.Unlock()
	for conn := range s.terminals[sessionID] {
		_ = conn.Close()
	}
	delete(s.terminals, sessionID)
}

func (s *Server) closeAllTerminals() {
	s.terminalMu.Lock()
	defer s.terminalMu.Unlock()
	for _, terminals := range s.terminals {
		for conn := range terminals {
			_ = conn.Close()
		}
	}
	s.terminals = make(map[string]map[io.Closer]struct{})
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
		http.Error(w, "请求数据格式错误: "+err.Error(), http.StatusBadRequest)
		return false
	}
	return true
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": appVersion})
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	if s.store.HasAdmin() {
		http.Error(w, "管理员口令已设置，无需重复初始化", http.StatusConflict)
		return
	}
	if !s.requireSameOrigin(w, r) {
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
	if !s.requireSameOrigin(w, r) {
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
	if !s.requireSameOrigin(w, r) {
		return
	}
	sessionID := readSessionCookie(r)
	s.store.DeleteSession(sessionID)
	s.closeTerminals(sessionID)
	setSessionCookie(w, "", -1)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) || !s.requireSameOrigin(w, r) {
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if err := s.store.ChangeAdminPassword(req.OldPassword, req.NewPassword); err != nil {
		if errors.Is(err, errWrongPassword) {
			http.Error(w, err.Error(), http.StatusUnauthorized)
		} else {
			http.Error(w, err.Error(), http.StatusBadRequest)
		}
		return
	}
	s.closeAllTerminals()
	// 口令已变，作废所有会话（包括当前这个），前端引导重新登录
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
	if !s.requireAdmin(w, r) || !s.requireSameOrigin(w, r) {
		return
	}
	var req struct {
		AutoIssue *bool `json:"auto_issue"`
		// 白名单操作，四选一：
		TrustedOriginAdd     *string `json:"trusted_origin_add"`
		TrustedOriginRemove  *string `json:"trusted_origin_remove"`
		TrustedOriginEnable  *string `json:"trusted_origin_enable"`
		TrustedOriginDisable *string `json:"trusted_origin_disable"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.AutoIssue == nil && req.TrustedOriginAdd == nil && req.TrustedOriginRemove == nil &&
		req.TrustedOriginEnable == nil && req.TrustedOriginDisable == nil {
		http.Error(w, "缺少要修改的设置项", http.StatusBadRequest)
		return
	}
	if req.TrustedOriginAdd != nil {
		if err := s.store.AddTrustedOrigin(*req.TrustedOriginAdd); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	if req.TrustedOriginRemove != nil {
		if err := s.store.RemoveTrustedOrigin(*req.TrustedOriginRemove); err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, errOriginMissing) {
				status = http.StatusBadRequest
			}
			http.Error(w, err.Error(), status)
			return
		}
	}
	if req.TrustedOriginEnable != nil {
		if err := s.store.SetTrustedOriginDisabled(*req.TrustedOriginEnable, false); err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, errOriginMissing) {
				status = http.StatusBadRequest
			}
			http.Error(w, err.Error(), status)
			return
		}
	}
	if req.TrustedOriginDisable != nil {
		if err := s.store.SetTrustedOriginDisabled(*req.TrustedOriginDisable, true); err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, errOriginMissing) {
				status = http.StatusBadRequest
			}
			http.Error(w, err.Error(), status)
			return
		}
	}
	if req.AutoIssue != nil {
		if err := s.store.SetAutoIssue(*req.AutoIssue); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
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
	if !s.requireAdmin(w, r) || !s.requireSameOrigin(w, r) {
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
	if !s.requireAdmin(w, r) || !s.requireSameOrigin(w, r) {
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
	if !s.requireAdmin(w, r) || !s.requireSameOrigin(w, r) {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	ok, err := s.store.RevokeToken(req.ID)
	if err != nil {
		http.Error(w, "授权状态无法持久化，请检查磁盘空间和应用数据目录权限。", http.StatusInternalServerError)
		return
	}
	if !ok {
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
