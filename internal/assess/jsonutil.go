package assess

import (
	"encoding/json"
	"fmt"
	"strings"
)

func stripCodeFence(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "```") {
		if i := strings.IndexByte(s, '\n'); i >= 0 {
			s = s[i+1:]
		} else {
			s = strings.TrimPrefix(s, "```")
		}
		if j := strings.LastIndex(s, "```"); j >= 0 {
			s = s[:j]
		}
	}
	return strings.TrimSpace(s)
}

func findJSONSpan(s string, open, close byte) (string, bool) {
	start := strings.IndexByte(s, open)
	if start < 0 {
		return "", false
	}
	depth := 0
	inString := false
	escaped := false
	for i := start; i < len(s); i++ {
		c := s[i]
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case open:
			depth++
		case close:
			depth--
			if depth == 0 {
				return s[start : i+1], true
			}
		}
	}
	return "", false
}

// ParseJSONObject extracts the first balanced JSON object from a model response.
func ParseJSONObject(raw string) ([]byte, error) {
	s := stripCodeFence(raw)
	if span, ok := findJSONSpan(s, '{', '}'); ok {
		return []byte(span), nil
	}
	return nil, fmt.Errorf("模型输出中未找到 JSON 对象")
}

// ParseJSONArray extracts the first balanced JSON array from a model response.
func ParseJSONArray(raw string) ([]byte, error) {
	s := stripCodeFence(raw)
	if span, ok := findJSONSpan(s, '[', ']'); ok {
		return []byte(span), nil
	}
	// Some models wrap the array in an object such as {"indicators": [...]}.
	if span, ok := findJSONSpan(s, '{', '}'); ok {
		var wrapper map[string]json.RawMessage
		if err := json.Unmarshal([]byte(span), &wrapper); err == nil {
			for _, v := range wrapper {
				trim := strings.TrimSpace(string(v))
				if strings.HasPrefix(trim, "[") {
					if arr, ok := findJSONSpan(trim, '[', ']'); ok {
						return []byte(arr), nil
					}
				}
			}
		}
	}
	return nil, fmt.Errorf("模型输出中未找到 JSON 数组")
}

func normalizeConclusion(s string) string {
	s = strings.TrimSpace(s)
	s = strings.Trim(s, "。.；;\"'“”")
	switch s {
	case "符合", "符合要求", "满足", "满足要求", "通过":
		return "符合"
	case "部分符合", "基本符合", "部分满足", "部分合规", "基本合规":
		return "部分符合"
	case "不符合", "不满足", "未满足", "未通过", "不合规", "不符合要求":
		return "不符合"
	case "不适用", "不涉及", "无此场景", "N/A", "n/a":
		return "不适用"
	default:
		if strings.Contains(s, "部分") || strings.Contains(s, "基本") {
			return "部分符合"
		}
		if strings.Contains(s, "不适用") || strings.Contains(s, "不涉及") {
			return "不适用"
		}
		if strings.Contains(s, "不符合") || strings.Contains(s, "不满足") {
			return "不符合"
		}
		if strings.Contains(s, "符合") {
			return "符合"
		}
		return ""
	}
}

func normalizeRisk(s string) string {
	s = strings.TrimSpace(s)
	switch s {
	case "高", "高风险", "high", "HIGH":
		return "高"
	case "中", "中风险", "medium", "MEDIUM":
		return "中"
	case "低", "低风险", "low", "LOW":
		return "低"
	default:
		return ""
	}
}

func cleanList(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
