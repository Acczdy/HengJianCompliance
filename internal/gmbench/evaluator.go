package gmbench

import (
	"encoding/json"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	reOptionLetter = regexp.MustCompile(`\b([A-D])\b`)
	reStandard     = regexp.MustCompile(`(G[MB]/T\s*\d{4}(?:-\d{4})?)`)
	reJSONObject   = regexp.MustCompile(`(?s)\{.*\}`)
	reCodeBlock    = regexp.MustCompile("(?s)```(?:python)?\\s*\\n?(.*?)```")
)

func parseJSONObject(response string) map[string]any {
	m := reJSONObject.FindString(response)
	if m == "" {
		return nil
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(m), &out); err != nil {
		return nil
	}
	return out
}

func scoreC1(q Question, response string) (float64, map[string]any) {
	expected := q.AnswerString()
	resp := strings.TrimSpace(response)
	pred := ""
	if m := reOptionLetter.FindStringSubmatch(resp); m != nil {
		pred = m[1]
	} else if resp != "" {
		first := []rune(resp)[0]
		if first >= 'a' && first <= 'd' {
			first -= 32
		}
		pred = string(first)
	}
	score := 0.0
	if pred == expected {
		score = 10
	}
	return score, map[string]any{"predicted": pred, "expected": expected}
}

func scoreC2(q Question, response string) (float64, map[string]any) {
	expected := q.AnswerString()
	pred := strings.TrimSpace(response)
	if m := reStandard.FindStringSubmatch(response); m != nil {
		pred = strings.ReplaceAll(m[1], " ", "")
	}
	score := 0.0
	if strings.ReplaceAll(pred, " ", "") == strings.ReplaceAll(expected, " ", "") {
		score = 10
	}
	return score, map[string]any{"predicted": pred, "expected": expected}
}

func scoreC3(q Question, response string) (float64, map[string]any) {
	parsed := parseJSONObject(response)
	if parsed == nil {
		return 0, map[string]any{"error": "无法解析 JSON", "response": truncateRunes(response, 200)}
	}
	tol := q.ScoringTolerance
	if tol <= 0 {
		tol = 2
	}
	dims := []string{"S", "K", "O", "D"}
	dimResults := map[string]any{}
	correct := 0
	for _, dim := range dims {
		ref, okRef := q.ReferenceScores[dim]
		predAny, okPred := parsed[dim]
		if !okRef || !okPred {
			dimResults[dim] = map[string]any{"expected": ref, "predicted": predAny, "pass": false}
			continue
		}
		pred, ok := anyToInt(predAny)
		if !ok {
			dimResults[dim] = map[string]any{"expected": ref, "predicted": predAny, "pass": false}
			continue
		}
		passed := absInt(pred-ref) <= tol
		dimResults[dim] = map[string]any{"expected": ref, "predicted": pred, "pass": passed}
		if passed {
			correct++
		}
	}
	score := float64(correct) / float64(len(dims)) * 10
	return round1(score), map[string]any{"dims": dimResults, "correct": correct}
}

func scoreC4(q Question, response string) (float64, map[string]any) {
	expected := map[string]bool{}
	for _, a := range q.AnswerList() {
		expected[strings.TrimSpace(a)] = true
	}
	predicted := map[string]bool{}
	predSeverity := map[string]string{}
	if parsed := parseJSONObject(response); parsed != nil {
		if arr, ok := parsed["answers"].([]any); ok {
			for _, v := range arr {
				if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
					predicted[strings.TrimSpace(s)] = true
				}
			}
		}
		if sev, ok := parsed["severity"].(map[string]any); ok {
			for k, v := range sev {
				if s, ok := v.(string); ok {
					predSeverity[strings.TrimSpace(k)] = strings.TrimSpace(s)
				}
			}
		}
	}
	if len(predicted) == 0 {
		for _, m := range reOptionLetter.FindAllStringSubmatch(response, -1) {
			predicted[m[1]] = true
		}
	}
	tp, fp, fn := 0, 0, 0
	for a := range predicted {
		if expected[a] {
			tp++
		} else {
			fp++
		}
	}
	for a := range expected {
		if !predicted[a] {
			fn++
		}
	}
	precision := 0.0
	if tp+fp > 0 {
		precision = float64(tp) / float64(tp+fp)
	}
	recall := 0.0
	if tp+fn > 0 {
		recall = float64(tp) / float64(tp+fn)
	}
	f1 := 0.0
	if precision+recall > 0 {
		f1 = 2 * precision * recall / (precision + recall)
	}
	severityCount, severityScore := 0, 0.0
	for a := range predicted {
		if !expected[a] {
			continue
		}
		expSev := q.Severity[a]
		if expSev == "" {
			continue
		}
		if predSev, ok := predSeverity[a]; ok {
			severityCount++
			if predSev == expSev {
				severityScore++
			}
		}
	}
	severityPct := 0.0
	if severityCount > 0 {
		severityPct = severityScore / float64(severityCount)
	}
	final := round2((f1*0.7 + severityPct*0.3) * 10)
	return final, map[string]any{
		"f1": round3(f1), "precision": round3(precision), "recall": round3(recall),
		"severity_pct": round3(severityPct), "predicted": sortedKeys(predicted), "expected": sortedKeys(expected),
	}
}

func scoreC5(q Question, response string) (float64, map[string]any) {
	code := response
	if m := reCodeBlock.FindStringSubmatch(response); m != nil {
		code = m[1]
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return 0, map[string]any{"error": "未找到代码"}
	}
	if err := checkPythonSyntax(code); err != nil {
		return 0, map[string]any{"error": "语法错误: " + err.Error(), "code_len": len(code)}
	}
	gmScore, gmCount, antiCount := codeGMScore(code)
	if gmCount == 0 {
		return 2.0, map[string]any{"error": "未使用国密算法", "syntax": "pass", "gm_check": "fail"}
	}
	final := round1(2.0 + gmScore*8.0)
	if final > 10 {
		final = 10
	}
	return final, map[string]any{
		"syntax": "pass", "gm_check": "pass", "gm_keywords": gmCount, "anti_keywords": antiCount,
		"note": "no_mock_static_only",
	}
}

func codeGMScore(code string) (float64, int, int) {
	gmKeywords := []string{"svs_", "sdf_", "skf_", "mcp_client", "SM2", "SM3", "SM4", "gmssl", "TLCP", "svs_sign", "svs_verify"}
	antiKeywords := []string{"RSA", "AES", "SHA256", "bcrypt", "HS256", "PKCS1"}
	upper := strings.ToUpper(code)
	gmCount := 0
	for _, kw := range gmKeywords {
		if strings.Contains(upper, strings.ToUpper(kw)) {
			gmCount++
		}
	}
	antiCount := 0
	for _, kw := range antiKeywords {
		if strings.Contains(upper, strings.ToUpper(kw)) {
			antiCount++
		}
	}
	if gmCount == 0 {
		return 0, 0, antiCount
	}
	if antiCount > gmCount {
		return 0.3, gmCount, antiCount
	}
	return 1.0, gmCount, antiCount
}

func checkPythonSyntax(code string) error {
	if path, err := exec.LookPath("python3"); err == nil {
		cmd := exec.Command(path, "-c", "import ast,sys; ast.parse(sys.stdin.read())")
		cmd.Stdin = strings.NewReader(code)
		done := make(chan error, 1)
		go func() { done <- cmd.Run() }()
		select {
		case err := <-done:
			if err != nil {
				return err
			}
			return nil
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			return nil
		}
	}
	if err := basicPythonBalance(code); err != nil {
		return err
	}
	return nil
}

func basicPythonBalance(code string) error {
	// Lightweight fallback when python3 is unavailable in the container.
	var stack []rune
	pairs := map[rune]rune{')': '(', ']': '[', '}': '{'}
	inSingle, inDouble, escaped := false, false, false
	for _, r := range code {
		if escaped {
			escaped = false
			continue
		}
		if r == '\\' && (inSingle || inDouble) {
			escaped = true
			continue
		}
		if r == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if r == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if inSingle || inDouble {
			continue
		}
		switch r {
		case '(', '[', '{':
			stack = append(stack, r)
		case ')', ']', '}':
			if len(stack) == 0 || stack[len(stack)-1] != pairs[r] {
				return &syntaxError{"unbalanced brackets"}
			}
			stack = stack[:len(stack)-1]
		}
	}
	if len(stack) > 0 || inSingle || inDouble {
		return &syntaxError{"unbalanced syntax"}
	}
	return nil
}

type syntaxError struct{ msg string }

func (e *syntaxError) Error() string { return e.msg }

func scoreC6(q Question, response string) (float64, map[string]any) {
	pred := parseToolSequence(response)
	if len(pred) == 0 {
		return 0, map[string]any{"error": "未找到工具调用序列", "response": truncateRunes(response, 200)}
	}
	scoreOf := func(key string, def float64) float64 {
		if v, ok := q.Scoring[key]; ok {
			return v
		}
		return def
	}
	if equalStrings(pred, q.ExpectedToolSequence) {
		return scoreOf("exact_match", 10), map[string]any{"match": "exact", "predicted": pred, "expected": q.ExpectedToolSequence}
	}
	for _, alt := range q.AcceptableAlternatives {
		if equalStrings(pred, alt) {
			return scoreOf("acceptable", 8), map[string]any{"match": "acceptable_alternative", "predicted": pred, "expected": q.ExpectedToolSequence}
		}
	}
	coverage := sequenceCoverage(pred, q.ExpectedToolSequence)
	if coverage > 0 {
		score := round1(scoreOf("partial_sequence", 5) * coverage)
		return score, map[string]any{"match": "partial", "coverage": round2(coverage), "predicted": pred, "expected": q.ExpectedToolSequence}
	}
	return scoreOf("wrong_tool", 0), map[string]any{"match": "none", "predicted": pred, "expected": q.ExpectedToolSequence}
}

func parseToolSequence(response string) []string {
	if parsed := parseJSONObject(response); parsed != nil {
		if arr, ok := parsed["tools"].([]any); ok {
			out := make([]string, 0, len(arr))
			for _, v := range arr {
				if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
					out = append(out, strings.TrimSpace(s))
				}
			}
			if len(out) > 0 {
				return out
			}
		}
	}
	allTools := []string{
		"svs_digest", "svs_sign", "svs_verify", "svs_export_cert", "svs_validate_cert", "svs_parse_cert", "svs_envelope_enc", "svs_envelope_dec",
		"sdf_device_info", "sdf_session_manage", "sdf_gen_sm2_keypair", "sdf_sm2_sign", "sdf_sm2_verify", "sdf_sm2_crypt", "sdf_sm4_crypt", "sdf_sm4_mac", "sdf_sm3_hash", "sdf_key_wrap",
		"skf_enum_devices", "skf_device_info", "skf_open_application", "skf_manage_pin", "skf_list_containers", "skf_gen_ecc_keypair", "skf_import_cert", "skf_export_cert", "skf_sm2_sign", "skf_sm2_verify", "skf_sm4_crypt", "skf_sm3_digest",
	}
	var found []string
	for _, tool := range allTools {
		if strings.Contains(response, tool) {
			found = append(found, tool)
		}
	}
	return found
}

func sequenceCoverage(pred, expected []string) float64 {
	if len(expected) == 0 {
		return 0
	}
	predSet := map[string]bool{}
	for _, p := range pred {
		predSet[p] = true
	}
	overlap := 0
	seen := map[string]bool{}
	for _, e := range expected {
		if seen[e] {
			continue
		}
		seen[e] = true
		if predSet[e] {
			overlap++
		}
	}
	return float64(overlap) / float64(len(seen))
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func anyToInt(v any) (int, bool) {
	switch x := v.(type) {
	case float64:
		return int(x), true
	case int:
		return x, true
	case json.Number:
		n, err := x.Int64()
		return int(n), err == nil
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(x))
		return n, err == nil
	}
	return 0, false
}

func absInt(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	// small deterministic sort without importing sort elsewhere
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func round1(v float64) float64 { return float64(int(v*10+0.5)) / 10 }
func round2(v float64) float64 { return float64(int(v*100+0.5)) / 100 }
func round3(v float64) float64 { return float64(int(v*1000+0.5)) / 1000 }
