package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newTestServer(t *testing.T) (*Server, *Store) {
	t.Helper()
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		DataDir: t.TempDir(), Port: 3078, Bind: "127.0.0.1",
		DefaultTimeout: time.Second, MaxTimeout: 10 * time.Second,
		MaxOutput: 1 << 20, Shell: []string{"/bin/bash", "-l"}, SessionTTL: time.Hour,
	}
	return NewServer(cfg, store), store
}

func fakeRunner(ctx context.Context, command string, timeout time.Duration) ExecResult {
	return ExecResult{OK: true, Stdout: "ran:" + command, ExitCode: 0}
}

func useFakeRunner(t *testing.T) {
	t.Helper()
	old := runCommandFn
	runCommandFn = fakeRunner
	t.Cleanup(func() { runCommandFn = old })
}

func loginAdmin(t *testing.T, s *Server) *http.Cookie {
	t.Helper()
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/admin/setup",
		strings.NewReader(`{"password":"password123"}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("setup failed: %d %s", w.Code, w.Body.String())
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookie {
			return c
		}
	}
	t.Fatal("no session cookie")
	return nil
}

func mcpPost(t *testing.T, s *Server, key, body string) (int, map[string]any) {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+key)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	out := map[string]any{}
	if w.Body.Len() > 0 && strings.HasPrefix(strings.TrimSpace(w.Body.String()), "{") {
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("bad MCP response: %s %v", w.Body.String(), err)
		}
	}
	return w.Code, out
}

func callTool(t *testing.T, s *Server, key, authCode, command string) map[string]any {
	t.Helper()
	args := map[string]any{"command": command, "timeout": 5}
	if authCode != "" {
		args["auth_code"] = authCode
	}
	b, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "exec_command", "arguments": args},
	})
	code, out := mcpPost(t, s, key, string(b))
	if code != http.StatusOK {
		t.Fatalf("tools/call status %d: %v", code, out)
	}
	return out
}

func resultText(out map[string]any) string {
	res, _ := out["result"].(map[string]any)
	content, _ := res["content"].([]any)
	if len(content) == 0 {
		return ""
	}
	item, _ := content[0].(map[string]any)
	text, _ := item["text"].(string)
	return text
}

func isErrorResult(out map[string]any) bool {
	res, _ := out["result"].(map[string]any)
	v, _ := res["isError"].(bool)
	return v
}

func issueToken(t *testing.T, s *Server, cookie *http.Cookie, label string, maxUses int) string {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/admin/token",
		strings.NewReader(fmt.Sprintf(`{"label":%q,"ttl":3600,"max_uses":%d}`, label, maxUses)))
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("create token failed: %d %s", w.Code, w.Body.String())
	}
	var out struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return out.Token
}

func TestTokenLifecycle(t *testing.T) {
	_, store := newTestServer(t)
	rec, plain, err := store.CreateToken("laptop", 3600, 1)
	if err != nil || plain == "" || len(plain) < 30 {
		t.Fatalf("CreateToken failed: %v plain=%q", err, plain)
	}
	if _, ok := store.VerifyToken(plain); !ok {
		t.Fatal("first use should succeed")
	}
	if _, ok := store.VerifyToken(plain); ok {
		t.Fatal("second use should fail (max_uses=1)")
	}
	if !store.RevokeToken(rec.ID) {
		t.Fatal("revoke should succeed")
	}
	if _, ok := store.VerifyToken("garbage"); ok {
		t.Fatal("unknown token should fail")
	}
}

func TestAdminSetupAndSession(t *testing.T) {
	s, store := newTestServer(t)
	cookie := loginAdmin(t, s)
	if !store.HasAdmin() || !store.VerifySession(cookie.Value) {
		t.Fatal("admin/session not created")
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/admin/state", nil)
	r.AddCookie(cookie)
	s.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("admin state status %d", w.Code)
	}
	w = httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/admin/state", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated admin state should be 401, got %d", w.Code)
	}
}

func TestMCPTransportUsesIdentityKey(t *testing.T) {
	s, store := newTestServer(t)
	identity := store.MCPIdentityKey()
	if identity.Key == "" {
		t.Fatal("identity key not generated")
	}
	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`
	if code, _ := mcpPost(t, s, identity.Key, body); code != http.StatusOK {
		t.Fatalf("initialize with identity key -> %d", code)
	}
	_, temp, _ := store.CreateToken("temp", 3600, 0)
	if code, _ := mcpPost(t, s, temp, body); code != http.StatusUnauthorized {
		t.Fatalf("temp token must not authenticate MCP transport, got %d", code)
	}
}

func TestMCPExecRequiresAuthCode(t *testing.T) {
	useFakeRunner(t)
	s, store := newTestServer(t)
	identity := store.MCPIdentityKey()
	_, temp, _ := store.CreateToken("temp", 3600, 0)

	out := callTool(t, s, identity.Key, temp, "echo hi")
	if isErrorResult(out) || !strings.Contains(resultText(out), "ran:echo hi") {
		t.Fatalf("exec with auth_code failed: %v", out)
	}
	out = callTool(t, s, identity.Key, "", "echo hi")
	if !isErrorResult(out) || !strings.Contains(resultText(out), "auth_code") {
		t.Fatalf("missing auth_code should be rejected: %v", out)
	}
	out = callTool(t, s, identity.Key, "bad-token", "echo hi")
	if !isErrorResult(out) {
		t.Fatalf("invalid auth_code should be rejected: %v", out)
	}
}

func TestMCPLifecycle(t *testing.T) {
	useFakeRunner(t)
	s, store := newTestServer(t)
	identity := store.MCPIdentityKey()
	_, temp, _ := store.CreateToken("temp", 3600, 0)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`))
	r.Header.Set("Authorization", "Bearer "+identity.Key)
	r.Header.Set("Accept", "application/json, text/event-stream")
	s.ServeHTTP(w, r)
	if w.Code != http.StatusOK || w.Header().Get("Mcp-Session-Id") == "" {
		t.Fatalf("initialize failed: %d %s", w.Code, w.Body.String())
	}
	_, list := mcpPost(t, s, identity.Key, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if !strings.Contains(fmt.Sprint(list), "exec_command") || !strings.Contains(fmt.Sprint(list), "auth_code") {
		t.Fatalf("tools/list missing tool or auth_code: %v", list)
	}
	out := callTool(t, s, identity.Key, temp, "whoami")
	if !strings.Contains(resultText(out), "ran:whoami") {
		t.Fatalf("tools/call failed: %v", out)
	}
	w = httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/mcp", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /mcp should be 405, got %d", w.Code)
	}
}

func TestMCPIdentityRegeneration(t *testing.T) {
	s, store := newTestServer(t)
	old := store.MCPIdentityKey().Key
	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`
	if code, _ := mcpPost(t, s, old, body); code != http.StatusOK {
		t.Fatalf("old key should work before rotation: %d", code)
	}
	cookie := loginAdmin(t, s)
	r := httptest.NewRequest(http.MethodPost, "/admin/mcp-key/regenerate", nil)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("regenerate failed: %d %s", w.Code, w.Body.String())
	}
	var out struct {
		Key string `json:"key"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out.Key == "" || out.Key == old {
		t.Fatal("new key missing or unchanged")
	}
	if code, _ := mcpPost(t, s, old, body); code != http.StatusUnauthorized {
		t.Fatalf("old key should be invalid after rotation, got %d", code)
	}
	if code, _ := mcpPost(t, s, out.Key, body); code != http.StatusOK {
		t.Fatalf("new key should work after rotation, got %d", code)
	}
}

func TestAdminPaginationAndStats(t *testing.T) {
	useFakeRunner(t)
	s, store := newTestServer(t)
	cookie := loginAdmin(t, s)
	identity := store.MCPIdentityKey()

	for i := 0; i < 3; i++ {
		if _, _, err := store.CreateToken(fmt.Sprintf("token-%d", i), 3600, 0); err != nil {
			t.Fatal(err)
		}
	}
	temp := issueToken(t, s, cookie, "audit-token", 0)
	for i := 0; i < 5; i++ {
		callTool(t, s, identity.Key, temp, "echo hi")
	}

	get := func(url string, dst any) {
		r := httptest.NewRequest(http.MethodGet, url, nil)
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s -> %d: %s", url, w.Code, w.Body.String())
		}
		if err := json.Unmarshal(w.Body.Bytes(), dst); err != nil {
			t.Fatal(err)
		}
	}
	var stats map[string]any
	get("/admin/stats", &stats)
	if stats["exec_today"] != float64(5) || stats["tokens_total"] != float64(4) {
		t.Fatalf("unexpected stats: %v", stats)
	}
	var tp Page[TokenView]
	get("/admin/tokens?page=1&page_size=2", &tp)
	if tp.Total != 4 || tp.Pages != 2 || len(tp.Items) != 2 {
		t.Fatalf("unexpected token page: %+v", tp)
	}
	var ap Page[AuditEntry]
	get("/admin/audit?page=2&page_size=2", &ap)
	if ap.Total != 5 || ap.Pages != 3 || len(ap.Items) != 2 {
		t.Fatalf("unexpected audit page: total=%d pages=%d items=%d", ap.Total, ap.Pages, len(ap.Items))
	}
}

func TestTokenMaxUsesEnforcedOverMCP(t *testing.T) {
	useFakeRunner(t)
	s, store := newTestServer(t)
	cookie := loginAdmin(t, s)
	identity := store.MCPIdentityKey()
	temp := issueToken(t, s, cookie, "once", 1)

	if isErrorResult(callTool(t, s, identity.Key, temp, "echo hi")) {
		t.Fatal("first exec should succeed")
	}
	if !isErrorResult(callTool(t, s, identity.Key, temp, "echo hi")) {
		t.Fatal("second exec should be rejected by max_uses=1")
	}
}

func TestTerminalRequiresAdminSession(t *testing.T) {
	s, store := newTestServer(t)
	_, plain, _ := store.CreateToken("no-terminal", 3600, 0)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/terminal", nil)
	r.Header.Set("Authorization", "Bearer "+plain)
	s.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("token must not grant terminal access, got %d", w.Code)
	}
	w = httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "AI 授权终端") {
		t.Fatalf("index page failed: %d", w.Code)
	}
	for _, asset := range []string{"/style.css", "/app.js", "/term.js", "/xterm/xterm.js", "/xterm/addon-fit.js", "/xterm/xterm.css"} {
		w = httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, asset, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("asset %s status %d", asset, w.Code)
		}
	}
}

func setAutoIssue(t *testing.T, s *Server, cookie *http.Cookie, enabled bool) {
	t.Helper()
	body := fmt.Sprintf(`{"auto_issue":%t}`, enabled)
	r := httptest.NewRequest(http.MethodPost, "/admin/settings", strings.NewReader(body))
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("set auto_issue=%t failed: %d %s", enabled, w.Code, w.Body.String())
	}
}

func TestAutoIssueOneTimeTokens(t *testing.T) {
	useFakeRunner(t)
	s, store := newTestServer(t)
	cookie := loginAdmin(t, s)
	identity := store.MCPIdentityKey()

	if !isErrorResult(callTool(t, s, identity.Key, "", "echo off")) {
		t.Fatal("without auto_issue and without auth_code should fail")
	}
	setAutoIssue(t, s, cookie, true)

	out := callTool(t, s, identity.Key, "", "echo auto")
	if isErrorResult(out) || !strings.Contains(resultText(out), "ran:echo auto") {
		t.Fatalf("auto-issued token should work: %v", out)
	}
	if len(store.ListTokens()) != 0 {
		t.Fatal("auto-issued tokens must not appear in the token list")
	}
	audit := store.RecentAudit(1)
	if len(audit) != 1 || audit[0].Source != "auto" || !strings.HasPrefix(audit[0].TokenID, "auto-") {
		t.Fatalf("audit should mark auto source: %+v", audit)
	}

	out = callTool(t, s, identity.Key, "invalid-code", "echo bad")
	if !isErrorResult(out) {
		t.Fatal("invalid provided auth_code must not fall back to auto issue")
	}

	setAutoIssue(t, s, cookie, false)
	if !isErrorResult(callTool(t, s, identity.Key, "", "echo off2")) {
		t.Fatal("after disabling auto_issue, missing auth_code should fail again")
	}
}
