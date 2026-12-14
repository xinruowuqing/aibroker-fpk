package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

func (q rpcRequest) isNotification() bool {
	return len(q.ID) == 0 || string(q.ID) == "null"
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

var supportedProtocolVersions = map[string]bool{
	"2024-11-05": true,
	"2025-03-26": true,
	"2025-06-18": true,
}

const mcpVersion = "2025-06-18"

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Allow", "POST, DELETE")
		http.Error(w, "SSE stream not offered", http.StatusMethodNotAllowed)
		return
	case http.MethodDelete:
		w.WriteHeader(http.StatusNoContent)
		return
	case http.MethodPost:
		// continue
	default:
		w.Header().Set("Allow", "POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if !s.requireSameOrigin(w, r) {
		return
	}
	if v := strings.TrimSpace(r.Header.Get("MCP-Protocol-Version")); v != "" && !supportedProtocolVersions[v] {
		http.Error(w, "unsupported MCP protocol version", http.StatusBadRequest)
		return
	}
	if !s.store.VerifyMCPKey(bearerToken(r)) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "invalid MCP identity key", http.StatusUnauthorized)
		return
	}

	var msg rpcRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&msg); err != nil {
		writeRPCError(w, nil, -32700, "parse error")
		return
	}
	if msg.Method == "notifications/initialized" || msg.Method == "notifications/cancelled" || msg.isNotification() {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	resp := s.dispatchMCP(r.Context(), msg)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if msg.Method == "initialize" {
		w.Header().Set("Mcp-Session-Id", hex.EncodeToString(randomBytes(16)))
	}
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

func writeRPCError(w http.ResponseWriter, id json.RawMessage, code int, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(rpcResponse{
		JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: message},
	})
}

func (s *Server) dispatchMCP(ctx context.Context, msg rpcRequest) rpcResponse {
	base := rpcResponse{JSONRPC: "2.0", ID: msg.ID}

	switch msg.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(msg.Params, &p)
		ver := p.ProtocolVersion
		if !supportedProtocolVersions[ver] {
			ver = mcpVersion
		}
		base.Result = map[string]any{
			"protocolVersion": ver,
			"capabilities": map[string]any{
				"tools": map[string]any{"listChanged": false},
			},
			"serverInfo": map[string]any{
				"name": "aibroker", "title": "AI Root Broker", "version": appVersion,
			},
			"instructions": "此连接使用临时授权码，工具调用等价于在目标设备上以 root 执行命令。请勿泄露授权码。",
		}
		return base

	case "ping":
		base.Result = map[string]any{}
		return base

	case "tools/list":
		required := []string{"command", "auth_code"}
		if s.store.Settings().AutoIssue {
			required = []string{"command"}
		}
		base.Result = map[string]any{"tools": []any{
			map[string]any{
				"name":        "exec_command",
				"title":       "执行 root 命令",
				"description": "在飞牛设备上以 root 执行一条 shell 命令。通常需要提供临时授权码 auth_code；若面板开启了「自动下发授权码」，auth_code 可省略，服务端会为本次调用生成一次性授权码（不出现在授权码列表，但会记入审计）。",
				"inputSchema": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"command": map[string]any{
							"type": "string", "description": "要执行的 shell 命令",
						},
						"auth_code": map[string]any{
							"type": "string", "description": "临时授权码（面板生成，非 MCP 身份密钥）",
						},
						"timeout": map[string]any{
							"type": "integer", "description": "超时秒数，默认 30，最大 300",
							"minimum": 1, "maximum": 300,
						},
					},
					"required": required,
				},
			},
		}}
		return base

	case "tools/call":
		var p struct {
			Name      string `json:"name"`
			Arguments struct {
				Command  string `json:"command"`
				AuthCode string `json:"auth_code"`
				Timeout  int    `json:"timeout"`
			} `json:"arguments"`
		}
		if err := json.Unmarshal(msg.Params, &p); err != nil {
			base.Error = &rpcError{Code: -32602, Message: "invalid params"}
			return base
		}
		if p.Name != "exec_command" {
			base.Error = &rpcError{Code: -32602, Message: "Unknown tool: " + p.Name}
			return base
		}
		if commandTooLong(p.Arguments.Command) {
			base.Error = &rpcError{Code: -32602, Message: "command is required and must be <= 64KiB"}
			return base
		}
		authCode := p.Arguments.AuthCode
		autoIssued := false
		if authCode == "" && s.store.Settings().AutoIssue {
			authCode, _ = s.store.IssueEphemeralToken()
			autoIssued = true
		}
		rec, ok, verifyErr := s.store.VerifyToken(authCode)
		if verifyErr != nil {
			base.Result = map[string]any{
				"content": []any{map[string]any{"type": "text", "text": "授权状态无法持久化，命令未执行，请检查磁盘空间和应用数据目录权限。"}},
				"isError": true,
			}
			return base
		}
		if !ok {
			base.Result = map[string]any{
				"content": []any{map[string]any{"type": "text",
					"text": "临时授权码 auth_code 缺失、无效、过期、次数用尽或已吊销。请到面板「授权码」页生成新的授权码并作为参数传入；MCP 身份密钥本身不能执行命令。"}},
				"isError": true,
			}
			return base
		}
		source := "manual"
		if autoIssued {
			source = "auto"
		}
		res := runCommandFn(ctx, p.Arguments.Command, clampTimeout(p.Arguments.Timeout, s.cfg))
		s.store.AddAudit(AuditEntry{
			TokenID: rec.ID, Command: p.Arguments.Command, ExitCode: res.ExitCode,
			DurationMS: res.DurationMS, OK: res.OK, Note: res.Note, Source: source,
		})
		text := fmt.Sprintf("exit_code: %d\nduration_ms: %d\n--- stdout ---\n%s\n--- stderr ---\n%s",
			res.ExitCode, res.DurationMS, res.Stdout, res.Stderr)
		if res.Note != "" {
			text += "\nnote: " + res.Note
		}
		base.Result = map[string]any{
			"content": []any{map[string]any{"type": "text", "text": text}},
			"isError": !res.OK,
		}
		return base

	case "resources/list":
		base.Result = map[string]any{"resources": []any{}}
		return base
	case "prompts/list":
		base.Result = map[string]any{"prompts": []any{}}
		return base
	case "logging/setLevel":
		base.Result = map[string]any{}
		return base
	default:
		base.Error = &rpcError{Code: -32601, Message: "Method not found: " + msg.Method}
		return base
	}
}
