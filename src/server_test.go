package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testCloser struct{ closed bool }

func (c *testCloser) Close() error { c.closed = true; return nil }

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
	if _, ok, err := store.VerifyToken(plain); err != nil || !ok {
		t.Fatal("first use should succeed")
	}
	if _, ok, err := store.VerifyToken(plain); err != nil || ok {
		t.Fatal("second use should fail (max_uses=1)")
	}
	if ok, err := store.RevokeToken(rec.ID); err != nil || !ok {
		t.Fatal("revoke should succeed")
	}
	if _, ok, err := store.VerifyToken("garbage"); err != nil || ok {
		t.Fatal("unknown token should fail")
	}
}

func TestStoreRejectsCorruptAuthFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "admin.json"), []byte(`{`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStore(dir); err == nil {
		t.Fatal("corrupt admin.json must prevent startup")
	}
	dir = t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "mcp_identity.json"), []byte(`{"key":""}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStore(dir); err == nil {
		t.Fatal("invalid mcp_identity.json must prevent startup")
	}
}

func TestTokenUseRollsBackWhenPersistenceFails(t *testing.T) {
	_, store := newTestServer(t)
	rec, plain, err := store.CreateToken("persist", 3600, 1)
	if err != nil {
		t.Fatal(err)
	}
	badPath := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(badPath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	store.dataDir = badPath
	if _, ok, err := store.VerifyToken(plain); err == nil || ok {
		t.Fatalf("failed persistence must reject execution: ok=%v err=%v", ok, err)
	}
	if rec.Used != 0 {
		t.Fatalf("failed persistence must roll back use count, got %d", rec.Used)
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

func TestSameOrigin(t *testing.T) {
	s, _ := newTestServer(t)
	cases := []struct {
		name   string
		origin string
		host   string
		xfh    string
		xoh    string
		xff    string
		want   bool
	}{
		{"no origin header allowed", "", "nas.lan:18777", "", "", "", true},
		{"origin matches host", "http://nas.lan:18777", "nas.lan:18777", "", "", "", true},
		{"cross site rejected when direct", "http://evil.example", "nas.lan:18777", "", "", "", false},
		{"origin matches x-forwarded-host", "https://app.example.fnconnect.com", "127.0.0.1:18777", "app.example.fnconnect.com", "", "192.0.2.25", true},
		{"origin matches x-original-host", "https://app.example.fnconnect.com", "127.0.0.1:18777", "", "app.example.fnconnect.com", "192.0.2.25", true},
		{"proxy origin requires trusted allowlist", "https://app.example.fnconnect.com", "127.0.0.1:18777", "", "", "192.0.2.25", false},
		{"forged xff does not allow cross origin", "http://evil.example", "nas.lan:18777", "", "", "192.0.2.25", false},
		{"malformed origin rejected", "not-a-url", "nas.lan:18777", "", "", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/admin/login", nil)
			r.Host = tc.host
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			if tc.xfh != "" {
				r.Header.Set("X-Forwarded-Host", tc.xfh)
			}
			if tc.xoh != "" {
				r.Header.Set("X-Original-Host", tc.xoh)
			}
			if tc.xff != "" {
				r.Header.Set("X-Forwarded-For", tc.xff)
			}
			if got := s.sameOrigin(r); got != tc.want {
				t.Fatalf("sameOrigin = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestMCPToolSchemaTracksAutoIssue(t *testing.T) {
	s, store := newTestServer(t)
	getRequired := func() []string {
		t.Helper()
		resp := s.dispatchMCP(context.Background(), rpcRequest{Method: "tools/list"})
		result := resp.Result.(map[string]any)
		tools := result["tools"].([]any)
		tool := tools[0].(map[string]any)
		schema := tool["inputSchema"].(map[string]any)
		return schema["required"].([]string)
	}
	if got := getRequired(); len(got) != 2 || got[1] != "auth_code" {
		t.Fatalf("manual mode required fields = %v", got)
	}
	if err := store.SetAutoIssue(true); err != nil {
		t.Fatal(err)
	}
	if got := getRequired(); len(got) != 1 || got[0] != "command" {
		t.Fatalf("auto issue mode required fields = %v", got)
	}
}

func TestClientIPIgnoresForwardedHeader(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/admin/login", nil)
	r.RemoteAddr = "192.0.2.25:4123"
	r.Header.Set("X-Forwarded-For", "198.51.100.9")
	if got := clientIP(r); got != "192.0.2.25" {
		t.Fatalf("clientIP = %q, want remote peer IP", got)
	}
}

func TestAdminMutationReturnsForbiddenForCrossOrigin(t *testing.T) {
	s, store := newTestServer(t)
	cookie := loginAdmin(t, s)
	r := httptest.NewRequest(http.MethodPost, "/admin/settings", strings.NewReader(`{"auto_issue":true}`))
	r.AddCookie(cookie)
	r.Host = "nas.lan:18777"
	r.Header.Set("Origin", "http://evil.example")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("cross-origin mutation status = %d, want 403", w.Code)
	}
	if store.Settings().AutoIssue {
		t.Fatal("cross-origin request changed settings")
	}
}

func TestLogoutRejectsCrossOrigin(t *testing.T) {
	s, _ := newTestServer(t)
	cookie := loginAdmin(t, s)
	r := httptest.NewRequest(http.MethodPost, "/admin/logout", nil)
	r.AddCookie(cookie)
	r.Host = "nas.lan:18777"
	r.Header.Set("Origin", "http://evil.example")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("cross-origin logout status = %d, want 403", w.Code)
	}
}

func TestTerminalRegistryTracksSessionAndCloses(t *testing.T) {
	s, store := newTestServer(t)
	cookie := loginAdmin(t, s)
	conn := &testCloser{}
	if !s.registerTerminal(cookie.Value, conn) {
		t.Fatal("valid session should register terminal")
	}
	s.closeTerminals(cookie.Value)
	if !conn.closed {
		t.Fatal("logout should close registered terminal")
	}
	next := &testCloser{}
	if !s.registerTerminal(cookie.Value, next) {
		t.Fatal("session should remain valid before password change")
	}
	if err := store.ChangeAdminPassword("password123", "new-password-1"); err != nil {
		t.Fatal(err)
	}
	s.closeAllTerminals()
	if !next.closed {
		t.Fatal("password change should close all terminals")
	}
	if s.registerTerminal(cookie.Value, &testCloser{}) {
		t.Fatal("revoked session must not register terminal")
	}
}

func TestCappedWriterConsumesOutputAfterLimit(t *testing.T) {
	w := cappedWriter{cap: 4}
	input := []byte("abcdef")
	n, err := w.Write(input)
	if err != nil || n != len(input) || w.String() != "abcd" {
		t.Fatalf("first write = (%d, %v, %q)", n, err, w.String())
	}
	n, err = w.Write([]byte("more"))
	if err != nil || n != 4 || w.String() != "abcd" {
		t.Fatalf("write after cap = (%d, %v, %q)", n, err, w.String())
	}
}

func TestLoginWrongPasswordChinese(t *testing.T) {
	s, store := newTestServer(t)
	if err := store.SetupAdmin("password123"); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/admin/login", strings.NewReader(`{"password":"bad"}`))
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "口令错误") {
		t.Fatalf("body should be Chinese message, got %q", w.Body.String())
	}
}

func TestSameOriginTrustedList(t *testing.T) {
	s, _ := newTestServer(t)
	// 模拟真机实测的 fnConnect 场景：网关改写 Host、无任何转发头
	r := httptest.NewRequest(http.MethodPost, "/admin/login", nil)
	r.Host = "192.0.2.10:3078"
	r.Header.Set("Origin", "https://myapp.example.fnconnect.com:35803")
	if s.sameOrigin(r) {
		t.Fatal("empty allowlist must not accept rewritten-host origin")
	}
	if err := s.store.AddTrustedOrigin("https://myapp.example.fnconnect.com:35803/"); err != nil {
		t.Fatal(err)
	}
	got := s.store.TrustedOrigins()
	if len(got) != 1 || got[0].Host != "myapp.example.fnconnect.com:35803" || got[0].Disabled {
		t.Fatalf("normalize failed: %+v", got)
	}
	if !s.sameOrigin(r) {
		t.Fatal("allowlisted origin must be accepted")
	}
	r.Header.Set("Origin", "https://evil.example")
	if s.sameOrigin(r) {
		t.Fatal("non-listed origin must stay rejected")
	}
	// 禁用后不再放行，启用后恢复
	if err := s.store.SetTrustedOriginDisabled("myapp.example.fnconnect.com:35803", true); err != nil {
		t.Fatal("disable should hit existing entry")
	}
	if s.sameOrigin(r) && r.Header.Get("Origin") == "https://evil.example" {
		t.Fatal("disabled entry must not accept evil origin")
	}
	r.Header.Set("Origin", "https://myapp.example.fnconnect.com:35803")
	if s.sameOrigin(r) {
		t.Fatal("disabled entry must not be accepted")
	}
	if err := s.store.SetTrustedOriginDisabled("myapp.example.fnconnect.com:35803", false); err != nil {
		t.Fatal("enable should hit existing entry")
	}
	if !s.sameOrigin(r) {
		t.Fatal("re-enabled entry must be accepted again")
	}
	// 删除后恢复拒绝
	if err := s.store.RemoveTrustedOrigin("myapp.example.fnconnect.com:35803"); err != nil {
		t.Fatal("remove should hit existing entry")
	}
	if s.sameOrigin(r) {
		t.Fatal("removed entry must stay rejected")
	}
}

func TestSettingsTrustedOriginsAPI(t *testing.T) {
	s, _ := newTestServer(t)
	cookie := loginAdmin(t, s)
	post := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/admin/settings", strings.NewReader(body))
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	if w := post(`{"trusted_origin_add":"a.example.fnconnect.com:1234"}`); w.Code != http.StatusOK {
		t.Fatalf("add failed: %d %s", w.Code, w.Body.String())
	}
	if w := post(`{"trusted_origin_add":" https://b.example.fnconnect.com:5678/ "}`); w.Code != http.StatusOK {
		t.Fatalf("add2 failed: %d %s", w.Code, w.Body.String())
	}
	if w := post(`{"trusted_origin_add":"a.example.fnconnect.com:1234"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("duplicate add must fail: %d", w.Code)
	}
	r := httptest.NewRequest(http.MethodGet, "/admin/settings", nil)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	var out struct {
		TrustedOrigins []struct {
			Host     string `json:"host"`
			Disabled bool   `json:"disabled"`
		} `json:"trusted_origins"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.TrustedOrigins) != 2 || out.TrustedOrigins[0].Host != "a.example.fnconnect.com:1234" || out.TrustedOrigins[1].Host != "b.example.fnconnect.com:5678" {
		t.Fatalf("unexpected settings: %+v", out.TrustedOrigins)
	}
	// 禁用 → 登录被拒；启用 → 恢复
	if w := post(`{"trusted_origin_disable":"a.example.fnconnect.com:1234"}`); w.Code != http.StatusOK {
		t.Fatalf("disable failed: %d", w.Code)
	}
	r2 := httptest.NewRequest(http.MethodPost, "/admin/login", strings.NewReader(`{"password":"password123"}`))
	r2.Host = "192.0.2.10:3078"
	r2.Header.Set("Origin", "https://a.example.fnconnect.com:1234")
	w2 := httptest.NewRecorder()
	s.ServeHTTP(w2, r2)
	if w2.Code != http.StatusForbidden {
		t.Fatalf("disabled entry must reject proxied origin, got %d", w2.Code)
	}
	if w := post(`{"trusted_origin_enable":"a.example.fnconnect.com:1234"}`); w.Code != http.StatusOK {
		t.Fatalf("enable failed: %d", w.Code)
	}
	w2 = httptest.NewRecorder()
	s.ServeHTTP(w2, r2)
	if w2.Code == http.StatusForbidden {
		t.Fatal("re-enabled entry must accept proxied origin again")
	}
	// 删除后恢复拒绝
	if w := post(`{"trusted_origin_remove":"a.example.fnconnect.com:1234"}`); w.Code != http.StatusOK {
		t.Fatalf("remove failed: %d", w.Code)
	}
	w2 = httptest.NewRecorder()
	s.ServeHTTP(w2, r2)
	if w2.Code != http.StatusForbidden {
		t.Fatalf("removed entry must reject proxied origin, got %d", w2.Code)
	}
	// 未登录不能改白名单
	r3 := httptest.NewRequest(http.MethodPost, "/admin/settings", strings.NewReader(`{"trusted_origin_add":"evil.example"}`))
	w3 := httptest.NewRecorder()
	s.ServeHTTP(w3, r3)
	if w3.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated set must be rejected, got %d", w3.Code)
	}
}

func TestChangePassword(t *testing.T) {
	s, store := newTestServer(t)
	if err := store.SetupAdmin("old-password-1"); err != nil {
		t.Fatal(err)
	}
	// 用旧口令登录拿会话(loginAdmin 走 /admin/setup,管理员已存在会冲突)
	lr := httptest.NewRequest(http.MethodPost, "/admin/login", strings.NewReader(`{"password":"old-password-1"}`))
	lw := httptest.NewRecorder()
	s.ServeHTTP(lw, lr)
	if lw.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", lw.Code, lw.Body.String())
	}
	cookie := (*http.Cookie)(nil)
	for _, c := range lw.Result().Cookies() {
		if c.Name == sessionCookie {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("no session cookie")
	}
	post := func(body string, withSession bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/admin/password", strings.NewReader(body))
		if withSession {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	// 未登录不能改
	if w := post(`{"old_password":"old-password-1","new_password":"new-password-1"}`, false); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated change must fail: %d", w.Code)
	}
	// 旧口令错 → 401
	if w := post(`{"old_password":"wrong","new_password":"new-password-1"}`, true); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong old password must be 401, got %d", w.Code)
	}
	// 新口令太短 → 400
	if w := post(`{"old_password":"old-password-1","new_password":"short"}`, true); w.Code != http.StatusBadRequest {
		t.Fatalf("short new password must be 400, got %d", w.Code)
	}
	// 正确修改 → 成功且旧会话失效
	if w := post(`{"old_password":"old-password-1","new_password":"new-password-1"}`, true); w.Code != http.StatusOK {
		t.Fatalf("change failed: %d %s", w.Code, w.Body.String())
	}
	if store.VerifyAdmin("old-password-1") {
		t.Fatal("old password must no longer verify")
	}
	if !store.VerifyAdmin("new-password-1") {
		t.Fatal("new password must verify")
	}
	// 原会话已作废:用旧 cookie 访问管理接口应 401
	r := httptest.NewRequest(http.MethodGet, "/admin/settings", nil)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("old session must be revoked after password change, got %d", w.Code)
	}
	// 新口令可登录
	login := httptest.NewRequest(http.MethodPost, "/admin/login", strings.NewReader(`{"password":"new-password-1"}`))
	w2 := httptest.NewRecorder()
	s.ServeHTTP(w2, login)
	if w2.Code != http.StatusOK {
		t.Fatalf("login with new password failed: %d", w2.Code)
	}
}

func TestOriginHostMatches(t *testing.T) {
	cases := []struct {
		origin, entry string
		want          bool
	}{
		{"myapp.example.fnconnect.com:35803", "myapp.example.fnconnect.com:35803", true},
		{"myapp.example.fnconnect.com:41635", "myapp.example.fnconnect.com:35803", false},
		{"myapp.example.fnconnect.com:41635", "myapp.example.fnconnect.com:*", true},
		{"myapp.example.fnconnect.com", "myapp.example.fnconnect.com:*", true},
		{"myapp.example.fnconnect.com:1", "myapp.example.fnconnect.com", true}, // 无端口条目匹配任意端口
		{"evil.example:1", "*.example.fnconnect.com:*", false},                 // 主机通配不支持前缀(保持简单精确)
		{"evil.example:80", "myapp.example.fnconnect.com:*", false},
		{"MyApp.example.fnconnect.com:9", "myapp.example.fnconnect.com:*", true}, // 大小写
		{"myapp.example.fnconnect.com:9", "*:*", true},                           // 全通配
	}
	for _, tc := range cases {
		if got := originHostMatches(tc.origin, tc.entry); got != tc.want {
			t.Fatalf("originHostMatches(%q,%q) = %v, want %v", tc.origin, tc.entry, got, tc.want)
		}
	}
}

func TestHourlyExec(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	// 与实现一致：start = (now-23h) 向下取整点。用 start 的相对偏移放条目，不依赖当前分钟数。
	start := now.Add(-23 * time.Hour).Truncate(time.Hour)
	// AddAudit 会强制覆盖 Time 为当前时间，这里直接构造审计切片。
	store.mu.Lock()
	store.audit = append(store.audit,
		// 第 0 个桶（窗口最旧端）：2 成功 1 失败
		AuditEntry{Time: start.Add(10 * time.Minute), TokenID: "t1", Command: "a", OK: true},
		AuditEntry{Time: start.Add(20 * time.Minute), TokenID: "t1", Command: "b", OK: true},
		AuditEntry{Time: start.Add(35 * time.Minute), TokenID: "t1", Command: "c", OK: false},
		// 第 21 个桶：1 成功
		AuditEntry{Time: start.Add(21 * time.Hour), TokenID: "t2", Command: "d", OK: true},
		// 窗口之前（start 前半小时）不计入
		AuditEntry{Time: start.Add(-30 * time.Minute), TokenID: "t1", Command: "old", OK: true},
	)
	store.mu.Unlock()

	buckets := store.Stats()["hourly_exec"].([][3]int)
	if len(buckets) != 24 {
		t.Fatalf("buckets = %d, want 24", len(buckets))
	}
	if buckets[0][1] != 3 || buckets[0][2] != 1 {
		t.Fatalf("buckets[0] = %v, want total 3 fail 1", buckets[0])
	}
	if buckets[21][1] != 1 || buckets[21][2] != 0 {
		t.Fatalf("buckets[21] = %v, want total 1 fail 0", buckets[21])
	}
	sum := 0
	for _, b := range buckets {
		sum += b[1]
	}
	if sum != 4 {
		t.Fatalf("sum = %d, want 4 (窗口外的条目应被过滤)", sum)
	}
	// 桶的 hour 字段应与 start 对齐
	if buckets[0][0] != int(start.Hour()) {
		t.Fatalf("buckets[0][0] = %d, want %d", buckets[0][0], int(start.Hour()))
	}
}
