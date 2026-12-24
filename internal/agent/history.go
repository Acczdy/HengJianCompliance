package agent

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"

	"data-security-assessor/internal/util"
)

type UIToolCall struct {
	ID      string          `json:"id,omitempty"`
	Name    string          `json:"name"`
	Input   json.RawMessage `json:"input,omitempty"`
	Result  string          `json:"result,omitempty"`
	IsError bool            `json:"is_error,omitempty"`
}

type UIMessage struct {
	Role     string       `json:"role"`
	Content  string       `json:"content"`
	Thinking string       `json:"thinking,omitempty"`
	Tools    []UIToolCall `json:"tools,omitempty"`
}

var reminderBlockRe = regexp.MustCompile(`(?s)<system-reminder>.*?</system-reminder>`)

func stripReminderBlocks(s string) string {
	return strings.TrimSpace(reminderBlockRe.ReplaceAllString(s, ""))
}

func flattenBlocks(blocks []llm.ContentBlock) string {
	var sb strings.Builder
	for i := range blocks {
		b := &blocks[i]
		if b.Text != "" {
			sb.WriteString(b.Text)
		} else if len(b.Content) > 0 {
			sb.WriteString(flattenBlocks(b.Content))
		}
	}
	return sb.String()
}

func (m *Manager) History(sessionID string) ([]UIMessage, error) {
	ts := transcript.NewStore(m.store.TranscriptsDir())
	recs, err := ts.Load(ts.MainPath(sessionID))
	if err != nil {
		return nil, err
	}
	msgs, _ := transcript.Messages(recs)
	out := make([]UIMessage, 0)
	toolIndex := map[string]struct {
		msgIdx  int
		toolIdx int
	}{}
	for i := range msgs {
		msg := &msgs[i]
		if msg.Role == llm.RoleUser {
			hasToolResult := false
			for _, b := range msg.Content {
				if b.Type == llm.BlockToolResult {
					hasToolResult = true
					if loc, ok := toolIndex[b.ToolUseID]; ok {
						text := strings.TrimSpace(flattenBlocks(b.Content))
						if text == "" {
							text = b.Text
						}
						out[loc.msgIdx].Tools[loc.toolIdx].Result = util.TruncateRunes(text, 3000)
						out[loc.msgIdx].Tools[loc.toolIdx].IsError = b.IsError
					}
				}
			}
			if hasToolResult {
				continue
			}
			if _, ok := llm.SkillInvocationName(*msg); ok {
				continue
			}
			text := strings.TrimSpace(stripReminderBlocks(flattenBlocks(msg.Content)))
			if text == "" {
				continue
			}
			out = append(out, UIMessage{Role: "user", Content: text})
			continue
		}
		// assistant
		var textParts []string
		var thinkingParts []string
		var tools []UIToolCall
		for _, b := range msg.Content {
			switch b.Type {
			case llm.BlockText:
				if strings.TrimSpace(b.Text) != "" {
					textParts = append(textParts, b.Text)
				}
			case llm.BlockThinking:
				if strings.TrimSpace(b.Thinking) != "" {
					thinkingParts = append(thinkingParts, b.Thinking)
				}
			case llm.BlockToolUse:
				tools = append(tools, UIToolCall{ID: b.ID, Name: b.Name, Input: append([]byte(nil), b.Input...)})
			}
		}
		if len(textParts) == 0 && len(tools) == 0 {
			continue
		}
		// Merge consecutive assistant turns into one UI bubble.
		idx := -1
		if len(out) > 0 && out[len(out)-1].Role == "assistant" {
			idx = len(out) - 1
		}
		if idx < 0 {
			out = append(out, UIMessage{Role: "assistant"})
			idx = len(out) - 1
		}
		if len(textParts) > 0 {
			if out[idx].Content != "" {
				out[idx].Content += "\n\n"
			}
			out[idx].Content += strings.Join(textParts, "")
		}
		if len(thinkingParts) > 0 {
			if out[idx].Thinking != "" {
				out[idx].Thinking += "\n"
			}
			out[idx].Thinking += strings.Join(thinkingParts, "\n")
		}
		baseTool := len(out[idx].Tools)
		for j, t := range tools {
			out[idx].Tools = append(out[idx].Tools, t)
			if t.ID != "" {
				toolIndex[t.ID] = struct {
					msgIdx  int
					toolIdx int
				}{msgIdx: idx, toolIdx: baseTool + j}
			}
		}
	}
	return out, nil
}
