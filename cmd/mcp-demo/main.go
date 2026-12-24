// Command mcp-demo is a tiny stdio MCP server used to verify MCP integration.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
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

type toolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

var tools = []toolDef{
	{
		Name:        "get_current_time",
		Description: "返回当前服务器时间，用于验证 MCP 工具调用。",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	},
	{
		Name:        "echo",
		Description: "原样返回传入的文本。",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"message": map[string]any{"type": "string", "description": "要回显的文本"},
			},
			"required": []any{"message"},
		},
	},
	{
		Name:        "get_assessment_tips",
		Description: "返回数据安全测评记录编写要点提示。",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"topic": map[string]any{"type": "string", "description": "可选主题，如 证据 / 结论 / 整改"},
			},
		},
	},
}

func main() {
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(os.Stdout)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			continue
		}
		if len(req.ID) == 0 || string(req.ID) == "null" {
			// notification
			continue
		}
		resp := handle(req)
		_ = enc.Encode(resp)
	}
}

func handle(req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "data-assess-demo", "version": "1.0.0"},
		}}
	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "tools/list":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tools": tools}}
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid params"}}
		}
		text := callTool(p.Name, p.Arguments)
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{
			"content": []map[string]any{{"type": "text", "text": text}},
			"isError": false,
		}}
	default:
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32601, Message: "method not found: " + req.Method}}
	}
}

func callTool(name string, raw json.RawMessage) string {
	switch name {
	case "get_current_time":
		return time.Now().Format("2006-01-02 15:04:05 MST")
	case "echo":
		var args struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(raw, &args)
		return args.Message
	case "get_assessment_tips":
		var args struct {
			Topic string `json:"topic"`
		}
		_ = json.Unmarshal(raw, &args)
		tips := []string{
			"测评记录必须写清：指标要求、测评方法、证据来源、判定理由、存在问题、整改建议。",
			"结论只能使用：符合、部分符合、不符合、不适用；没有证据时应判为不符合或部分符合，并说明缺口。",
			"引用证据要给出文件名、章节或片段位置以及原文摘录，确保可追溯。",
			"对同一指标包含多个测评点时，应逐点核对，不能只凭单一证据判定符合。",
		}
		topic := strings.TrimSpace(args.Topic)
		if topic != "" {
			var matched []string
			for _, t := range tips {
				if strings.Contains(t, topic) {
					matched = append(matched, t)
				}
			}
			if len(matched) > 0 {
				tips = matched
			}
		}
		return strings.Join(tips, "\n")
	default:
		return fmt.Sprintf("unknown tool: %s", name)
	}
}
