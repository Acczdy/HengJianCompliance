package api

import (
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/sensitive"
	"data-security-assessor/internal/util"
)

// currentConfig returns the active configuration from the LLM manager when
// available, falling back to the store (useful for tests that build a Server
// without a manager).
func (s *Server) currentConfig() model.AppConfig {
	if s.llm != nil {
		return s.llm.Config()
	}
	if s.store != nil {
		if cfg, err := s.store.GetConfig(); err == nil {
			return cfg
		}
	}
	return model.AppConfig{}
}

func (s *Server) saveSensitiveConfig(cfg model.AppConfig) error {
	if s.llm != nil {
		return s.llm.SaveConfig(cfg)
	}
	if s.store != nil {
		return s.store.SaveConfig(cfg)
	}
	return errors.New("配置存储未初始化")
}

// mergedSensitiveRules combines the built-in rule catalog with persisted
// built-in overrides, hidden built-ins and custom regex rules.
func (s *Server) mergedSensitiveRules() ([]model.SensitiveRule, model.SensitiveRuleSet, []sensitive.Rule, []string, error) {
	set := model.SensitiveRuleSet{Custom: []model.SensitiveRule{}, Overrides: map[string]model.SensitiveRule{}, HiddenBuiltins: []string{}}
	if s.store != nil {
		loaded, err := s.store.GetSensitiveRuleSet()
		if err != nil {
			return nil, set, nil, nil, err
		}
		set = loaded
	}
	hidden := map[string]bool{}
	for _, id := range set.HiddenBuiltins {
		hidden[id] = true
	}
	out := make([]model.SensitiveRule, 0, len(sensitive.RuleCatalog())+len(set.Custom))
	for _, r := range sensitive.RuleCatalog() {
		if hidden[r.ID] {
			continue
		}
		mr := model.SensitiveRule{
			ID:          r.ID,
			Name:        r.Name,
			Description: r.Description,
			Example:     r.Example,
			Builtin:     true,
		}
		if ov, ok := set.Overrides[r.ID]; ok {
			if strings.TrimSpace(ov.Name) != "" {
				mr.Name = strings.TrimSpace(ov.Name)
			}
			mr.Description = strings.TrimSpace(ov.Description)
			mr.Example = strings.TrimSpace(ov.Example)
			mr.Overridden = true
		}
		out = append(out, mr)
	}
	customs := make([]sensitive.Rule, 0, len(set.Custom))
	for i := range set.Custom {
		r := set.Custom[i]
		r.ID = strings.TrimSpace(r.ID)
		if r.ID == "" || strings.TrimSpace(r.Pattern) == "" {
			continue
		}
		// Built-in IDs are reserved; ignore corrupt legacy collisions.
		if sensitiveBuiltinID(r.ID) {
			continue
		}
		r.Builtin = false
		out = append(out, r)
		customs = append(customs, sensitive.Rule{
			ID: r.ID, Name: r.Name, Description: r.Description, Example: r.Example,
			Pattern: r.Pattern, Replacement: r.Replacement,
		})
	}
	return out, set, customs, append([]string(nil), set.HiddenBuiltins...), nil
}

func sensitiveBuiltinID(id string) bool {
	for _, r := range sensitive.RuleCatalog() {
		if r.ID == id {
			return true
		}
	}
	return false
}

// handleSensitiveRules returns the rule catalog (built-in + custom) plus the
// effective global switch/rules and gateway metadata.
func (s *Server) handleSensitiveRules(w http.ResponseWriter, r *http.Request) {
	rules, _, _, _, err := s.mergedSensitiveRules()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取脱敏规则失败: "+err.Error())
		return
	}
	cfg := s.currentConfig()
	ruleIDs := cfg.SensitiveRuleIDs
	if ruleIDs == nil {
		ruleIDs = make([]string, 0, len(rules))
		for _, rule := range rules {
			ruleIDs = append(ruleIDs, rule.ID)
		}
	} else {
		ruleIDs = append([]string{}, ruleIDs...)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"rules": rules,
		"global": map[string]any{
			"sensitive_sanitize": model.SensitiveSanitizeEnabled(cfg),
			"rule_ids":           ruleIDs,
		},
		"gateway": map[string]any{
			"enabled": true,
			"mode":    "local_alias_tokenization",
		},
	})
}

// handleSensitivePreview masks a text sample with the selected rule IDs
// (nil = default rule set, empty = no rules) and returns the per-rule counts.
func (s *Server) handleSensitivePreview(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Text    string   `json:"text"`
		RuleIDs []string `json:"rule_ids"`
	}
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误: "+err.Error())
		return
	}
	_, _, customs, disabled, _ := s.mergedSensitiveRules()
	masked, stats := sensitive.MaskTextWithRuleSet(in.Text, in.RuleIDs, customs, disabled)
	writeJSON(w, http.StatusOK, map[string]any{
		"masked":  masked,
		"stats":   stats.RuleCounts(),
		"samples": stats.Samples,
		"total":   stats.Total(),
	})
}

type sensitiveRuleInput struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Example     string `json:"example"`
	Pattern     string `json:"pattern"`
	Replacement string `json:"replacement"`
}

func validateSensitiveRuleInput(in *sensitiveRuleInput, requirePattern bool) error {
	in.Name = strings.TrimSpace(in.Name)
	in.Description = strings.TrimSpace(in.Description)
	in.Example = strings.TrimSpace(in.Example)
	in.Pattern = strings.TrimSpace(in.Pattern)
	in.Replacement = strings.TrimSpace(in.Replacement)
	if in.Name == "" {
		return errors.New("规则名称不能为空")
	}
	if utf8.RuneCountInString(in.Name) > 80 {
		return errors.New("规则名称不能超过 80 个字符")
	}
	if utf8.RuneCountInString(in.Description) > 300 || utf8.RuneCountInString(in.Example) > 500 {
		return errors.New("规则说明或示例过长")
	}
	if requirePattern {
		if in.Pattern == "" {
			return errors.New("匹配正则不能为空")
		}
		if utf8.RuneCountInString(in.Pattern) > 1000 {
			return errors.New("匹配正则不能超过 1000 个字符")
		}
		if _, err := regexp.Compile(in.Pattern); err != nil {
			return errors.New("匹配正则无效: " + err.Error())
		}
		if in.Replacement == "" {
			in.Replacement = sensitive.MaskToken
		}
		if utf8.RuneCountInString(in.Replacement) > 200 {
			return errors.New("替换文本不能超过 200 个字符")
		}
	}
	return nil
}

// handleCreateSensitiveRule adds a custom regex rule and enables it in the
// global rule selection when the selection is explicit.
func (s *Server) handleCreateSensitiveRule(w http.ResponseWriter, r *http.Request) {
	var in sensitiveRuleInput
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误: "+err.Error())
		return
	}
	if err := validateSensitiveRuleInput(&in, true); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	set, err := s.store.GetSensitiveRuleSet()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取脱敏规则失败: "+err.Error())
		return
	}
	// Generate a unique custom rule ID.
	id := ""
	for {
		id = util.NewID("rule")
		if sensitiveBuiltinID(id) {
			continue
		}
		collision := false
		for _, existing := range set.Custom {
			if existing.ID == id {
				collision = true
				break
			}
		}
		if !collision {
			break
		}
	}
	now := time.Now()
	rule := model.SensitiveRule{
		ID:          id,
		Name:        in.Name,
		Description: in.Description,
		Example:     in.Example,
		Pattern:     in.Pattern,
		Replacement: in.Replacement,
		Builtin:     false,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	set.Custom = append(set.Custom, rule)
	if err := s.store.SaveSensitiveRuleSet(set); err != nil {
		writeError(w, http.StatusInternalServerError, "保存脱敏规则失败: "+err.Error())
		return
	}
	// Ensure the new rule is active in the global rule selection.
	cfg := s.currentConfig()
	if cfg.SensitiveRuleIDs == nil {
		all, _, _, _, merr := s.mergedSensitiveRules()
		if merr == nil {
			ids := make([]string, 0, len(all))
			for _, item := range all {
				ids = append(ids, item.ID)
			}
			cfg.SensitiveRuleIDs = ids
		} else {
			cfg.SensitiveRuleIDs = append([]string{}, sensitive.DefaultRuleIDs()...)
			cfg.SensitiveRuleIDs = append(cfg.SensitiveRuleIDs, rule.ID)
		}
	} else if !containsString(cfg.SensitiveRuleIDs, rule.ID) {
		cfg.SensitiveRuleIDs = append(cfg.SensitiveRuleIDs, rule.ID)
	}
	if err := s.saveSensitiveConfig(cfg); err != nil {
		writeError(w, http.StatusInternalServerError, "保存脱敏规则配置失败: "+err.Error())
		return
	}
	s.resetAgentSessions()
	rules, _, _, _, _ := s.mergedSensitiveRules()
	writeJSON(w, http.StatusOK, map[string]any{"rule": rule, "rules": rules})
}

// handleUpdateSensitiveRule edits a custom regex rule or the metadata of a
// built-in rule.
func (s *Server) handleUpdateSensitiveRule(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "缺少规则 ID")
		return
	}
	var in sensitiveRuleInput
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误: "+err.Error())
		return
	}
	set, err := s.store.GetSensitiveRuleSet()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取脱敏规则失败: "+err.Error())
		return
	}
	if sensitiveBuiltinID(id) {
		for _, hidden := range set.HiddenBuiltins {
			if hidden == id {
				writeError(w, http.StatusNotFound, "未找到脱敏规则")
				return
			}
		}
		if err := validateSensitiveRuleInput(&in, false); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		base := sensitiveRuleByName(id)
		ov := model.SensitiveRule{
			ID:          id,
			Name:        in.Name,
			Description: in.Description,
			Example:     in.Example,
			Builtin:     true,
			Overridden:  true,
			UpdatedAt:   time.Now(),
		}
		if ov.Description == "" && ov.Example == "" && in.Name == base.Name {
			delete(set.Overrides, id)
		} else {
			set.Overrides[id] = ov
		}
		if err := s.store.SaveSensitiveRuleSet(set); err != nil {
			writeError(w, http.StatusInternalServerError, "保存脱敏规则失败: "+err.Error())
			return
		}
		s.resetAgentSessions()
		rules, _, _, _, _ := s.mergedSensitiveRules()
		for _, item := range rules {
			if item.ID == id {
				writeJSON(w, http.StatusOK, map[string]any{"rule": item, "rules": rules})
				return
			}
		}
		writeError(w, http.StatusNotFound, "未找到脱敏规则")
		return
	}
	idx := -1
	for i := range set.Custom {
		if set.Custom[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		writeError(w, http.StatusNotFound, "未找到脱敏规则")
		return
	}
	if err := validateSensitiveRuleInput(&in, true); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rule := set.Custom[idx]
	rule.Name = in.Name
	rule.Description = in.Description
	rule.Example = in.Example
	rule.Pattern = in.Pattern
	rule.Replacement = in.Replacement
	rule.UpdatedAt = time.Now()
	set.Custom[idx] = rule
	if err := s.store.SaveSensitiveRuleSet(set); err != nil {
		writeError(w, http.StatusInternalServerError, "保存脱敏规则失败: "+err.Error())
		return
	}
	s.resetAgentSessions()
	rules, _, _, _, _ := s.mergedSensitiveRules()
	writeJSON(w, http.StatusOK, map[string]any{"rule": rule, "rules": rules})
}

func sensitiveRuleByName(id string) sensitive.Rule {
	for _, r := range sensitive.RuleCatalog() {
		if r.ID == id {
			return r
		}
	}
	return sensitive.Rule{ID: id}
}

// handleDeleteSensitiveRule removes a custom rule or hides a built-in rule and
// cleans its references from global/project rule selections.
func (s *Server) handleDeleteSensitiveRule(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "缺少规则 ID")
		return
	}
	set, err := s.store.GetSensitiveRuleSet()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取脱敏规则失败: "+err.Error())
		return
	}
	found := false
	if sensitiveBuiltinID(id) {
		for _, hidden := range set.HiddenBuiltins {
			if hidden == id {
				found = true
				break
			}
		}
		if !found {
			set.HiddenBuiltins = append(set.HiddenBuiltins, id)
		}
		delete(set.Overrides, id)
		found = true
	} else {
		kept := make([]model.SensitiveRule, 0, len(set.Custom))
		for _, rule := range set.Custom {
			if rule.ID == id {
				found = true
				continue
			}
			kept = append(kept, rule)
		}
		set.Custom = kept
	}
	if !found {
		writeError(w, http.StatusNotFound, "未找到脱敏规则")
		return
	}
	if err := s.store.SaveSensitiveRuleSet(set); err != nil {
		writeError(w, http.StatusInternalServerError, "保存脱敏规则失败: "+err.Error())
		return
	}
	s.removeSensitiveRuleReferences(id)
	s.resetAgentSessions()
	rules, _, _, _, _ := s.mergedSensitiveRules()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rules": rules})
}

func (s *Server) removeSensitiveRuleReferences(id string) {
	if id == "" {
		return
	}
	cfg := s.currentConfig()
	if cfg.SensitiveRuleIDs != nil && containsString(cfg.SensitiveRuleIDs, id) {
		cfg.SensitiveRuleIDs = removeString(cfg.SensitiveRuleIDs, id)
		_ = s.saveSensitiveConfig(cfg)
	}
	if s.store == nil {
		return
	}
	if projects, err := s.store.ListProjects(); err == nil {
		for i := range projects {
			if !containsString(projects[i].SensitiveRuleIDs, id) {
				continue
			}
			projects[i].SensitiveRuleIDs = removeString(projects[i].SensitiveRuleIDs, id)
			_ = s.store.SaveProject(&projects[i])
		}
	}
}

// handleRestoreSensitiveRules clears built-in metadata overrides and restores
// hidden built-in rules.
func (s *Server) handleRestoreSensitiveRules(w http.ResponseWriter, r *http.Request) {
	set, err := s.store.GetSensitiveRuleSet()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取脱敏规则失败: "+err.Error())
		return
	}
	hidden := append([]string(nil), set.HiddenBuiltins...)
	set.HiddenBuiltins = []string{}
	set.Overrides = map[string]model.SensitiveRule{}
	if err := s.store.SaveSensitiveRuleSet(set); err != nil {
		writeError(w, http.StatusInternalServerError, "保存脱敏规则失败: "+err.Error())
		return
	}
	if len(hidden) > 0 {
		cfg := s.currentConfig()
		if cfg.SensitiveRuleIDs != nil {
			changed := false
			for _, id := range hidden {
				if sensitiveBuiltinID(id) && !containsString(cfg.SensitiveRuleIDs, id) {
					cfg.SensitiveRuleIDs = append(cfg.SensitiveRuleIDs, id)
					changed = true
				}
			}
			if changed {
				_ = s.saveSensitiveConfig(cfg)
			}
		}
	}
	s.resetAgentSessions()
	rules, _, _, _, _ := s.mergedSensitiveRules()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rules": rules})
}
