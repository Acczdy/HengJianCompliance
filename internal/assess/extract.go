package assess

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/norma/llm"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/retrieval"
	"data-security-assessor/internal/util"
)

type ExtractResult struct {
	Indicators []model.Indicator `json:"indicators"`
	Mode       string            `json:"mode"`
	Warning    string            `json:"warning,omitempty"`
	Chunks     int               `json:"chunks,omitempty"`
}

func stableIndicatorID(standardID, clause, requirement string) string {
	h := sha1.Sum([]byte(standardID + "\x00" + strings.TrimSpace(clause) + "\x00" + strings.TrimSpace(requirement)))
	return "ind-" + hex.EncodeToString(h[:6])
}

func (s *Service) ExtractAndSave(ctx context.Context, standardID, mode, providerID string) (*model.Standard, *ExtractResult, error) {
	st, err := s.store.GetStandard(standardID)
	if err != nil {
		return nil, nil, fmt.Errorf("读取标准失败: %w", err)
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "ai"
	}
	var indicators []model.Indicator
	var warning string
	var chunks int
	switch mode {
	case "rule", "regex", "heuristic":
		indicators = RuleExtract(st.Text)
		mode = "rule"
	case "ai", "llm":
		prov, pc, buildErr := s.llm.Build(providerID)
		if buildErr != nil {
			return nil, nil, buildErr
		}
		indicators, chunks, warning, err = extractWithAI(ctx, prov, pc, st)
		if err != nil {
			return nil, nil, err
		}
		if len(indicators) == 0 {
			indicators = RuleExtract(st.Text)
			mode = "rule"
			if warning != "" {
				warning += "；"
			}
			warning += "AI 未返回有效指标，已回退到规则解析"
		}
	default:
		return nil, nil, fmt.Errorf("未知解析模式: %s", mode)
	}
	if len(indicators) == 0 {
		return nil, nil, errors.New("未能从标准文本中解析出指标，请检查文件内容或手动添加指标")
	}
	assignIndicatorIDs(st, indicators)
	for i := range indicators {
		indicators[i].Order = i + 1
		indicators[i].StandardID = st.ID
	}
	st.Indicators = indicators
	if err := s.store.SaveStandard(st); err != nil {
		return nil, nil, err
	}
	return st, &ExtractResult{Indicators: indicators, Mode: mode, Warning: warning, Chunks: chunks}, nil
}

func assignIndicatorIDs(st *model.Standard, indicators []model.Indicator) {
	byKey := map[string]string{}
	byClause := map[string]string{}
	clauseCount := map[string]int{}
	for _, old := range st.Indicators {
		byKey[old.Clause+"\x00"+old.Requirement] = old.ID
		byClause[old.Clause] = old.ID
		clauseCount[old.Clause]++
	}
	seen := map[string]bool{}
	for i := range indicators {
		ind := &indicators[i]
		key := ind.Clause + "\x00" + ind.Requirement
		if id, ok := byKey[key]; ok && id != "" && !seen[id] {
			ind.ID = id
		} else if id, ok := byClause[ind.Clause]; ok && id != "" && clauseCount[ind.Clause] == 1 && !seen[id] {
			ind.ID = id
		} else if ind.ID == "" || seen[ind.ID] {
			ind.ID = stableIndicatorID(st.ID, ind.Clause, ind.Requirement)
		}
		if seen[ind.ID] {
			ind.ID = util.NewID("ind")
		}
		seen[ind.ID] = true
	}
}

func extractWithAI(ctx context.Context, prov llm.Provider, pc model.ProviderConfig, st *model.Standard) ([]model.Indicator, int, string, error) {
	chunks := retrieval.ChunkText(st.Text, 9000, 500)
	if len(chunks) == 0 {
		return nil, 0, "", errors.New("标准文本为空")
	}
	if len(chunks) > 24 {
		chunks = chunks[:24]
	}
	var all []model.Indicator
	seen := map[string]bool{}
	var warnings []string
	failed := 0
	for i, ch := range chunks {
		userPrompt := fmt.Sprintf("以下是标准文件《%s》的第 %d/%d 段文本，请抽取其中全部可测评指标，按 JSON 数组输出：\n\n---\n%s\n---", st.Name, i+1, len(chunks), ch.Text)
		maxTokens := pc.MaxTokens
		if maxTokens <= 0 || maxTokens > 8192 {
			maxTokens = 8192
		}
		temp := 0.1
		runCtx := ctx
		var cancel context.CancelFunc
		if _, ok := ctx.Deadline(); !ok {
			runCtx, cancel = context.WithTimeout(ctx, 4*time.Minute)
		}
		msg, _, _, err := prov.Complete(runCtx, llm.CompletionRequest{
			System:      []string{ExtractionSystemPrompt},
			Messages:    []llm.Message{llm.UserText(userPrompt)},
			MaxTokens:   maxTokens,
			Temperature: &temp,
		})
		if cancel != nil {
			cancel()
		}
		if err != nil {
			failed++
			warnings = append(warnings, fmt.Sprintf("第 %d 段解析失败: %v", i+1, err))
			continue
		}
		items := parseExtractedIndicators(msg.Text())
		if len(items) == 0 {
			warnings = append(warnings, fmt.Sprintf("第 %d 段未解析出指标", i+1))
			continue
		}
		for _, ind := range items {
			key := strings.TrimSpace(ind.Clause) + "\x00" + strings.TrimSpace(ind.Requirement)
			if seen[key] {
				continue
			}
			seen[key] = true
			all = append(all, ind)
		}
	}
	if len(all) == 0 && failed == len(chunks) {
		return nil, len(chunks), "", fmt.Errorf("AI 解析全部失败: %s", strings.Join(warnings, "；"))
	}
	warning := strings.Join(warnings, "；")
	if len(chunks) >= 24 {
		if warning != "" {
			warning += "；"
		}
		warning += "文本较长，仅解析了前 24 个片段"
	}
	return all, len(chunks), warning, nil
}

func parseExtractedIndicators(raw string) []model.Indicator {
	span, err := ParseJSONArray(raw)
	if err != nil {
		return nil
	}
	var arr []map[string]json.RawMessage
	if err := json.Unmarshal(span, &arr); err != nil {
		return nil
	}
	out := make([]model.Indicator, 0, len(arr))
	for _, m := range arr {
		req := getString(m, "requirement", "requirement_text", "content", "text", "requirement_original")
		if strings.TrimSpace(req) == "" {
			continue
		}
		ind := model.Indicator{
			Clause:           getString(m, "clause", "clause_no", "number", "id", "no"),
			Title:            getString(m, "title", "name", "indicator", "indicator_name"),
			Requirement:      req,
			TestMethod:       getString(m, "test_method", "test_methods", "method", "assessment_method"),
			EvidenceRequired: getString(m, "evidence_required", "evidence", "materials", "proof"),
			Category:         getString(m, "category", "class", "section", "domain"),
			Level:            getString(m, "level", "scope", "applicability"),
			Notes:            getString(m, "notes", "note", "remark"),
			Source:           "ai",
		}
		if ind.Title == "" {
			ind.Title = titleFromRequirement(ind.Requirement)
		}
		if ind.Requirement == "" {
			continue
		}
		out = append(out, ind)
	}
	return out
}

var (
	clauseLineRe = regexp.MustCompile(`^\s*((?:\d{1,2}\.){1,5}\d{1,2}|[A-Za-z]\d+(?:\.\d+)*|[（(]?[一二三四五六七八九十]+[）)、.．])\s*[、.．]?\s*(.{6,})$`)
)

// RuleExtract is the deterministic fallback extractor for numbered clauses and tables.
func RuleExtract(text string) []model.Indicator {
	if table := extractTableIndicators(text); len(table) > 0 {
		return table
	}
	lines := strings.Split(text, "\n")
	var out []model.Indicator
	seen := map[string]bool{}
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		m := clauseLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		clause := strings.TrimSpace(m[1])
		clause = strings.Trim(clause, "、.．")
		req := strings.TrimSpace(m[2])
		if len([]rune(req)) < 8 {
			continue
		}
		if strings.HasSuffix(req, "：") || strings.HasSuffix(req, ":") {
			continue
		}
		if !containsRequirementVerb(req) && len([]rune(req)) < 30 {
			continue
		}
		key := clause + "\x00" + req
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, model.Indicator{
			Clause:      clause,
			Title:       titleFromRequirement(req),
			Requirement: req,
			Source:      "rule",
		})
		if len(out) >= 500 {
			break
		}
	}
	return out
}

func containsRequirementVerb(s string) bool {
	for _, v := range []string{"应", "不得", "禁止", "要求", "应当", "宜", "可", "须", "必须", "确保", "保证"} {
		if strings.Contains(s, v) {
			return true
		}
	}
	return false
}

func titleFromRequirement(req string) string {
	req = strings.TrimSpace(req)
	for _, sep := range []string{"：", ":"} {
		if i := strings.Index(req, sep); i > 0 && i <= 40 {
			return strings.TrimSpace(req[:i])
		}
	}
	return util.TruncateRunes(req, 26)
}

func extractTableIndicators(text string) []model.Indicator {
	lines := strings.Split(text, "\n")
	headerIdx := -1
	var headers []string
	for i := 0; i < len(lines) && i < 15; i++ {
		if !strings.Contains(lines[i], "\t") {
			continue
		}
		cols := strings.Split(lines[i], "\t")
		score := 0
		for _, c := range cols {
			c = strings.TrimSpace(c)
			if c == "" {
				continue
			}
			for _, kw := range []string{"条款", "编号", "指标", "测评", "要求", "证据", "方法", "类别", "序号"} {
				if strings.Contains(c, kw) {
					score++
					break
				}
			}
		}
		if score >= 2 {
			headerIdx = i
			headers = cols
			break
		}
	}
	if headerIdx < 0 {
		return nil
	}
	findCol := func(keywords ...string) int {
		for i, h := range headers {
			h = strings.TrimSpace(h)
			for _, kw := range keywords {
				if strings.Contains(h, kw) {
					return i
				}
			}
		}
		return -1
	}
	colClause := findCol("条款", "编号", "序号")
	colTitle := findCol("指标名称", "测评项", "控制点", "指标")
	colReq := findCol("要求内容", "测评要求", "标准要求", "要求")
	colMethod := findCol("测评方法", "测试方法", "核查方法", "方法")
	colEvidence := findCol("核查证据", "所需证据", "证据材料", "证据")
	colCategory := findCol("类别", "分类", "章节", "领域")
	if colReq < 0 {
		return nil
	}
	var out []model.Indicator
	seen := map[string]bool{}
	for _, line := range lines[headerIdx+1:] {
		if strings.TrimSpace(line) == "" || !strings.Contains(line, "\t") {
			continue
		}
		cols := strings.Split(line, "\t")
		get := func(i int) string {
			if i >= 0 && i < len(cols) {
				return strings.TrimSpace(cols[i])
			}
			return ""
		}
		req := get(colReq)
		if len([]rune(req)) < 4 {
			continue
		}
		clause := get(colClause)
		if clause == "合计" || clause == "小计" || strings.Contains(clause, "备注") {
			continue
		}
		key := clause + "\x00" + req
		if seen[key] {
			continue
		}
		seen[key] = true
		title := get(colTitle)
		if title == "" {
			title = titleFromRequirement(req)
		}
		out = append(out, model.Indicator{
			Clause:           clause,
			Title:            title,
			Requirement:      req,
			TestMethod:       get(colMethod),
			EvidenceRequired: get(colEvidence),
			Category:         get(colCategory),
			Source:           "rule",
		})
	}
	return out
}
