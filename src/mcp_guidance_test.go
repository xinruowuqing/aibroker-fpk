package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func countMCPExecutions(t *testing.T) *int {
	t.Helper()
	calls := new(int)
	old := runCommandFn
	runCommandFn = func(ctx context.Context, command string, timeout time.Duration) ExecResult {
		(*calls)++
		return fakeRunner(ctx, command, timeout)
	}
	t.Cleanup(func() { runCommandFn = old })
	return calls
}

func mcpInfo(t *testing.T, s *Server, key string) map[string]any {
	t.Helper()
	status, out := mcpPost(t, s, key, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_connection_info","arguments":{}}}`)
	if status != http.StatusOK || isErrorResult(out) {
		t.Fatal("connection query failed")
	}
	var info map[string]any
	if err := json.Unmarshal([]byte(resultText(out)), &info); err != nil {
		t.Fatal(err)
	}
	return info
}

func TestMCPGuidanceModesAndProtocols(t *testing.T) {
	for _, protocol := range []string{"2024-11-05", "2025-03-26", "2025-06-18"} {
		for _, auto := range []bool{false, true} {
			t.Run(protocol+"/"+mcpAuthMode(auto), func(t *testing.T) {
				calls := countMCPExecutions(t)
				s, store := newTestServer(t)
				if err := store.SetAutoIssue(auto); err != nil {
					t.Fatal(err)
				}
				key := store.MCPIdentityKey().Key
				rec, token, err := store.CreateToken("guidance", 3600, 1)
				if err != nil {
					t.Fatal(err)
				}
				status, init := mcpPost(t, s, key, fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":%q}}`, protocol))
				if status != http.StatusOK {
					t.Fatal("initialize failed")
				}
				result := init["result"].(map[string]any)
				guide := result["instructions"].(string)
				if result["protocolVersion"] != protocol {
					t.Fatal("negotiated protocol changed")
				}
				for _, hint := range []string{"当前模式 " + mcpAuthMode(auto), "Authorization: Bearer", "params.arguments", "get_connection_info", "不要凭字符串外观"} {
					if !strings.Contains(guide, hint) {
						t.Fatalf("instructions missing %q", hint)
					}
				}
				_, listed := mcpPost(t, s, key, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
				tools := listed["result"].(map[string]any)["tools"].([]any)
				if len(tools) != 2 || tools[1].(map[string]any)["name"] != "get_connection_info" {
					t.Fatal("query tool missing")
				}
				execTool := tools[0].(map[string]any)
				schema := execTool["inputSchema"].(map[string]any)
				wantRequired := 2
				if auto {
					wantRequired = 1
				}
				if len(schema["required"].([]any)) != wantRequired || !strings.Contains(execTool["description"].(string), "当前模式 "+mcpAuthMode(auto)) {
					t.Fatal("schema and description disagree with mode")
				}
				info := mcpInfo(t, s, key)
				if info["auth_mode"] != mcpAuthMode(auto) || info["auto_issue"] != auto || info["auth_code_required"] != !auto || info["identity_authenticated"] != true {
					t.Fatal("query disagrees with mode")
				}
				args := info["argument_example"].(map[string]any)
				if _, hasCode := args["auth_code"]; hasCode == auto {
					t.Fatal("example disagrees with mode")
				}
				execution := info["execution"].(map[string]any)
				if execution["max_timeout_seconds"] != float64(10) || execution["persistent_shell"] != false {
					t.Fatal("execution context differs from configuration")
				}
				encoded, _ := json.Marshal([]any{init, listed, info})
				if strings.Contains(string(encoded), key) || strings.Contains(string(encoded), token) {
					t.Fatal("guidance leaked credentials")
				}
				if *calls != 0 || rec.Used != 0 || len(store.RecentAudit(10)) != 0 || len(store.ephemeral) != 0 {
					t.Fatal("metadata query executed or authorized a command")
				}
			})
		}
	}
}

func TestMCPAuthFeedbackNeverExecutes(t *testing.T) {
	for _, auto := range []bool{false, true} {
		for _, kind := range []string{"missing", "identity", "invalid", "expired", "exhausted", "revoked", "storage"} {
			if auto && kind == "missing" {
				continue
			}
			t.Run(mcpAuthMode(auto)+"/"+kind, func(t *testing.T) {
				calls := countMCPExecutions(t)
				s, store := newTestServer(t)
				if err := store.SetAutoIssue(auto); err != nil {
					t.Fatal(err)
				}
				key := store.MCPIdentityKey().Key
				rec, token, err := store.CreateToken("feedback", 3600, 1)
				if err != nil {
					t.Fatal(err)
				}
				code, want := token, "AUTH_CODE_INVALID"
				switch kind {
				case "missing":
					code, want = "", "AUTH_CODE_REQUIRED"
				case "identity":
					code, want = key, "IDENTITY_KEY_AS_AUTH_CODE"
				case "invalid":
					code = "invalid-placeholder"
				case "expired":
					rec.ExpiresAt = time.Now().Add(-time.Hour)
				case "exhausted":
					rec.Used = 1
				case "revoked":
					rec.Revoked = true
				case "storage":
					want = "AUTH_STATE_UNAVAILABLE"
					badPath := filepath.Join(t.TempDir(), "not-a-directory")
					if err := os.WriteFile(badPath, []byte("x"), 0600); err != nil {
						t.Fatal(err)
					}
					store.dataDir = badPath
				}
				out := callTool(t, s, key, code, "uptime")
				var failure map[string]any
				if err := json.Unmarshal([]byte(resultText(out)), &failure); err != nil {
					t.Fatal(err)
				}
				if !isErrorResult(out) || failure["error_code"] != want || failure["command_executed"] != false || failure["auth_mode"] != mcpAuthMode(auto) {
					t.Fatalf("incorrect error classification for %s", kind)
				}
				if *calls != 0 || len(store.RecentAudit(10)) != 0 || len(store.ephemeral) != 0 {
					t.Fatal("failed authorization executed or fell back to auto")
				}
				if strings.Contains(resultText(out), key) || strings.Contains(resultText(out), token) {
					t.Fatal("error leaked credentials")
				}
			})
		}
	}
}

func TestMCPConnectionInfoTracksChangesWithoutConsumingToken(t *testing.T) {
	calls := countMCPExecutions(t)
	s, store := newTestServer(t)
	key := store.MCPIdentityKey().Key
	rec, token, err := store.CreateToken("one use", 3600, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, auto := range []bool{false, true, false} {
		if err := store.SetAutoIssue(auto); err != nil {
			t.Fatal(err)
		}
		if mcpInfo(t, s, key)["auth_mode"] != mcpAuthMode(auto) {
			t.Fatal("query returned stale mode")
		}
	}
	if rec.Used != 0 || *calls != 0 {
		t.Fatal("query consumed authorization")
	}
	if isErrorResult(callTool(t, s, key, token, "uptime")) || rec.Used != 1 || *calls != 1 {
		t.Fatal("valid manual invocation changed")
	}
	if err := store.SetAutoIssue(true); err != nil {
		t.Fatal(err)
	}
	if isErrorResult(callTool(t, s, key, "", "uptime")) || *calls != 2 {
		t.Fatal("valid auto invocation changed")
	}
	if got := store.RecentAudit(1); len(got) != 1 || got[0].Source != "auto" {
		t.Fatal("auto audit changed")
	}
	status, _ := mcpPost(t, s, token, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_connection_info","arguments":{}}}`)
	if status != http.StatusUnauthorized {
		t.Fatal("query bypassed identity authentication")
	}
}

func TestMCPRejectsMalformedArgumentsWithoutAutoFallback(t *testing.T) {
	calls := countMCPExecutions(t)
	s, store := newTestServer(t)
	if err := store.SetAutoIssue(true); err != nil {
		t.Fatal(err)
	}
	key := store.MCPIdentityKey().Key
	for _, params := range []string{
		`{"name":"exec_command","arguments":"encoded-json"}`,
		`{"name":"exec_command","auth_code":"placeholder","arguments":{"command":"uptime"}}`,
		`{"name":"exec_command","arguments":{"command":"uptime","token":"placeholder"}}`,
		`{"name":"exec_command","arguments":{"command":"uptime","auth_code":null}}`,
		`{"name":"exec_command","arguments":{"command":"uptime","auth_code":123}}`,
		`{"name":"exec_command","arguments":{"command":"uptime","timeout":"30"}}`,
		`{"name":"get_connection_info","arguments":{"auth_code":"placeholder"}}`,
	} {
		_, out := mcpPost(t, s, key, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":`+params+`}`)
		rpcErr, ok := out["error"].(map[string]any)
		if !ok || rpcErr["code"] != float64(-32602) {
			t.Fatal("malformed arguments were not rejected")
		}
	}
	if *calls != 0 || len(store.RecentAudit(10)) != 0 || len(store.ephemeral) != 0 {
		t.Fatal("malformed arguments triggered automatic execution")
	}
}
