package main

import "encoding/json"

const mcpCredentialGuide = "MCP 身份密钥只用于连接请求头 Authorization: Bearer <MCP 身份密钥>；临时授权码只用于 exec_command 的 JSON 字符串参数 auth_code，二者不可互换。用户明确称为授权码的值应传入 auth_code，不要凭字符串外观认定为身份密钥，也不要在用户已提供后重复索取。auth_code 不加 Bearer 前缀，不放进 command、环境变量、URL 或连接配置，不打印或写入日志。"

func mcpAuthMode(autoIssue bool) string {
	if autoIssue {
		return "auto"
	}
	return "manual"
}

func mcpArgumentExample(autoIssue bool) map[string]any {
	args := map[string]any{"command": "uptime"}
	if !autoIssue {
		args["auth_code"] = "<用户提供的临时授权码>"
	}
	return args
}

func mcpModeGuide(autoIssue bool) string {
	if autoIssue {
		return `当前模式 auto：自动下发已开启，调用 exec_command 时省略 auth_code，arguments 示例：{"command":"uptime"}。服务端每次生成一次性内存授权码，不写入授权码列表。若显式传入 auth_code 则仍严格校验，无效码不会回退，不能自动删码重试。`
	}
	return `当前模式 manual：自动下发已关闭，调用 exec_command 必须传入用户提供的临时授权码，arguments 示例：{"command":"uptime","auth_code":"<用户提供的临时授权码>"}。缺码时不会执行命令；不要用空授权码执行命令来探测授权模式。`
}

func mcpInstructions(autoIssue bool) string {
	example, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "exec_command", "arguments": mcpArgumentExample(autoIssue)},
	})
	return mcpCredentialGuide + "\n" + mcpModeGuide(autoIssue) +
		"\n调用 MCP 工具时直接传 arguments 对象；自行构造 JSON-RPC 时，放在 tools/call 的 params.arguments 中，完整示例：" + string(example) + "。arguments 不要再次编码成字符串。\n" +
		`
模式可能被管理员切换；初始化说明和工具列表是当时的快照。不确定或遇到授权错误时，调用 get_connection_info，arguments 为 {}，读取实时模式和示例；该查询不需要临时授权码、不执行 shell、不消耗授权次数。身份认证成功不代表手动模式下已获命令执行授权。
exec_command 在目标 fnOS 以 root 执行 /bin/sh -c，工作目录 /root，每次调用为独立 shell，后续调用不保留 cd 或 export；需要时放在同一条 command 中。遵循用户授权范围执行。`
}

func (s *Server) mcpConnectionInfo(autoIssue bool) map[string]any {
	return map[string]any{
		"server_version":         appVersion,
		"identity_authenticated": true,
		"auth_mode":              mcpAuthMode(autoIssue),
		"auto_issue":             autoIssue,
		"auth_code_required":     !autoIssue,
		"argument_example":       mcpArgumentExample(autoIssue),
		"instructions":           mcpInstructions(autoIssue),
		"execution": map[string]any{
			"user": "root", "shell": "/bin/sh -c", "working_directory": "/root", "persistent_shell": false,
			"default_timeout_seconds": int(s.cfg.DefaultTimeout.Seconds()),
			"max_timeout_seconds":     int(s.cfg.MaxTimeout.Seconds()),
			"max_command_bytes":       64 * 1024, "max_output_bytes_per_stream": 1 << 20,
		},
	}
}

// JSON text remains visible to clients of all three supported protocol versions.
func mcpJSONResult(value map[string]any, isError bool) map[string]any {
	b, _ := json.Marshal(value)
	return map[string]any{
		"content": []any{map[string]any{"type": "text", "text": string(b)}},
		"isError": isError,
	}
}

func mcpAuthFailure(autoIssue bool, code, message string) map[string]any {
	return mcpJSONResult(map[string]any{
		"error_code": code, "message": message, "command_executed": false,
		"identity_authenticated": true, "auth_mode": mcpAuthMode(autoIssue),
		"auth_code_required": !autoIssue, "argument_example": mcpArgumentExample(autoIssue),
		"mode_query": "get_connection_info",
	}, true)
}
