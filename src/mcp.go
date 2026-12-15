package main

import (
	"bytes"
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
		http.Error(w, "invalid MCP identity key: Authorization must be Bearer <MCP identity key>. A temporary authorization code belongs in tools/call params.arguments.auth_code, not in this header. Copy the identity key from the admin panel connection configuration.", http.StatusUnauthorized)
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
	autoIssue := s.store.Settings().AutoIssue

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
			"instructions": mcpInstructions(autoIssue),
		}
		return base

	case "ping":
		base.Result = map[string]any{}
		return base

	case "tools/list":
		required := []string{"command", "auth_code"}
		if autoIssue {
			required = []string{"command"}
		}
		base.Result = map[string]any{"tools": []any{
			map[string]any{
				"name":        "exec_command",
				"title":       "执行 root 命令",
				"description": "在目标 fnOS 以 root 执行 /bin/sh -c，工作目录 /root，每次为独立 shell，不保留 cd/export。" + mcpModeGuide(autoIssue) + "\n" + mcpCredentialGuide + " 不确定当前模式时先调用 get_connection_info，不要用执行命令探测。",
				"inputSchema": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"command": map[string]any{
							"type": "string", "description": "要执行的 shell 命令字符串，非空且最多 64 KiB。勿在此拼接授权码；多步命令可在同一次调用内组合。",
						},
						"auth_code": map[string]any{
							"type": "string", "description": mcpModeGuide(autoIssue) + " 此字段接收面板生成、用户提供的临时授权码原文，不加 Bearer，不是 MCP 身份密钥或管理员口令。",
						},
						"timeout": map[string]any{
							"type": "integer", "description": fmt.Sprintf("超时秒数（整数），省略时为 %d，最大 %d。", int(s.cfg.DefaultTimeout.Seconds()), int(s.cfg.MaxTimeout.Seconds())),
							"minimum": 1, "maximum": int(s.cfg.MaxTimeout.Seconds()),
						},
					},
					"required":             required,
					"additionalProperties": false,
				},
			},
			map[string]any{
				"name": "get_connection_info", "title": "查询当前 MCP 授权模式和传参方式",
				"description": "只读查询当前授权模式 manual/auto、是否必须提供 auth_code、正确 arguments 示例、版本和 shell 执行环境。仅需已配置的 MCP 身份认证；arguments 传 {}，无需临时授权码、不执行命令、不消耗授权次数、不返回密钥或授权码。连接后不确定如何传值、管理员切换模式或收到授权错误时可调用。",
				"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
			},
		}}
		return base

	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Meta      json.RawMessage `json:"_meta,omitempty"`
			Arguments struct {
				Command  string `json:"command"`
				AuthCode string `json:"auth_code"`
				Timeout  int    `json:"timeout"`
			} `json:"arguments"`
		}
		decoder := json.NewDecoder(bytes.NewReader(msg.Params))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&p); err != nil {
			base.Error = &rpcError{Code: -32602, Message: "invalid params: tools/call params must contain name and an arguments JSON object; command and auth_code must be strings, timeout must be an integer. Do not stringify arguments or put auth_code at the top level. Call get_connection_info with arguments {} for current mode and examples."}
			return base
		}
		// json.Unmarshal accepts null for a string/int as a zero value. In auto
		// mode that would silently turn an explicitly malformed code into no code.
		var raw struct {
			Arguments map[string]json.RawMessage `json:"arguments"`
		}
		_ = json.Unmarshal(msg.Params, &raw)
		for _, value := range raw.Arguments {
			if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				base.Error = &rpcError{Code: -32602, Message: "invalid params: command/auth_code must be strings and timeout an integer, not null. In auto mode omit auth_code instead of passing null. Call get_connection_info with arguments {} for examples."}
				return base
			}
		}
		if p.Name == "get_connection_info" {
			if len(raw.Arguments) != 0 {
				base.Error = &rpcError{Code: -32602, Message: "get_connection_info takes no arguments; pass arguments {}. Do not send credentials to this query."}
				return base
			}
			base.Result = mcpJSONResult(s.mcpConnectionInfo(autoIssue), false)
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
		if authCode == "" && !autoIssue {
			base.Result = mcpAuthFailure(autoIssue, "AUTH_CODE_REQUIRED", "命令未执行：当前为手动授权模式，未收到 arguments.auth_code。若用户已给过临时授权码，请把原码作为 auth_code 字符串传入；只有尚未提供时才向用户索取。不要修改连接的 Authorization 请求头。")
			return base
		}
		if authCode != "" && s.store.VerifyMCPKey(authCode) {
			base.Result = mcpAuthFailure(autoIssue, "IDENTITY_KEY_AS_AUTH_CODE", "命令未执行：auth_code 中误传了 MCP 身份密钥。身份密钥只放在连接的 Authorization: Bearer 请求头。手动模式请传用户提供的临时授权码；自动模式请省略 auth_code。")
			return base
		}
		if authCode == "" && autoIssue {
			authCode, _ = s.store.IssueEphemeralToken()
			autoIssued = true
		}
		rec, ok, verifyErr := s.store.VerifyToken(authCode)
		if verifyErr != nil {
			base.Result = mcpAuthFailure(autoIssue, "AUTH_STATE_UNAVAILABLE", "授权状态无法持久化，命令未执行，请检查磁盘空间和应用数据目录权限。更换身份密钥或授权码不能解决存储故障。")
			return base
		}
		if !ok {
			base.Result = mcpAuthFailure(autoIssue, "AUTH_CODE_INVALID", "命令未执行：已收到 auth_code，但该临时授权码无效、过期、次数用尽或已吊销。请核对用户给出的原码，必要时到面板「授权码」页重新生成。连接身份认证已通过，无需更换 Authorization 身份密钥。即使自动下发已开启，显式提供的无效码也不会回退；不要为绕过此错误而自动删码重试。")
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
