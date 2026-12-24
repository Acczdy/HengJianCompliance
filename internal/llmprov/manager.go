package llmprov

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/llm"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/sensitive"
	"data-security-assessor/internal/store"
	"data-security-assessor/internal/util"
)

type Manager struct {
	store *store.Store

	mu  sync.RWMutex
	cfg model.AppConfig
}

func New(st *store.Store) (*Manager, error) {
	m := &Manager{store: st}
	if err := m.reload(); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *Manager) reload() error {
	cfg, err := m.store.GetConfig()
	if err != nil {
		return err
	}
	if len(cfg.Providers) == 0 {
		if boot := bootstrapFromEnv(); boot != nil {
			cfg.Providers = append(cfg.Providers, *boot)
			cfg.ActiveProviderID = boot.ID
			if err := m.store.SaveConfig(cfg); err != nil {
				return err
			}
		}
	}
	if cfg.ActiveProviderID == "" && len(cfg.Providers) > 0 {
		cfg.ActiveProviderID = cfg.Providers[0].ID
	}
	m.mu.Lock()
	m.cfg = cfg
	m.mu.Unlock()
	return nil
}

func bootstrapFromEnv() *model.ProviderConfig {
	name := os.Getenv("LLM_PROVIDER_NAME")
	if name == "" {
		name = "环境变量模型"
	}
	protocol := strings.ToLower(strings.TrimSpace(os.Getenv("LLM_PROTOCOL")))
	base := os.Getenv("LLM_BASE_URL")
	key := os.Getenv("LLM_API_KEY")
	modelName := os.Getenv("LLM_MODEL")
	if protocol == "" && base == "" && key == "" && modelName == "" {
		if v := os.Getenv("OPENAI_API_KEY"); v != "" {
			protocol, base, key = "openai", os.Getenv("OPENAI_BASE_URL"), v
			modelName = os.Getenv("OPENAI_MODEL")
			if modelName == "" {
				modelName = "gpt-4o"
			}
		} else if v := os.Getenv("ANTHROPIC_API_KEY"); v != "" {
			protocol, base, key = "anthropic", os.Getenv("ANTHROPIC_BASE_URL"), v
			modelName = os.Getenv("ANTHROPIC_MODEL")
			if modelName == "" {
				modelName = "claude-sonnet-4-5"
			}
		}
	}
	if protocol == "" {
		protocol = "openai"
	}
	if modelName == "" && key == "" && base == "" {
		return nil
	}
	if modelName == "" {
		modelName = "gpt-4o"
	}
	return &model.ProviderConfig{
		ID:       util.NewID("prov"),
		Name:     name,
		Protocol: protocol,
		BaseURL:  base,
		APIKey:   key,
		Model:    modelName,
	}
}

func (m *Manager) Config() model.AppConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg
}

// SensitiveEnabled reports the effective sensitive-data transformation switch
// for the current configuration. It defaults to true for legacy configs.
func (m *Manager) SensitiveEnabled() bool {
	return model.SensitiveSanitizeEnabled(m.Config())
}

func boolPtr(v bool) *bool { return &v }

// normalizeProviders detaches the providers slice from the caller and applies
// field-level normalization. Provider tuning fields (temperature, max tokens,
// context window, keep_recent, context preset, thinking/reasoning settings)
// are preserved as-is; only negative keep_recent values are clamped to 0.
func normalizeProviders(in []model.ProviderConfig) []model.ProviderConfig {
	if len(in) == 0 {
		return in
	}
	out := make([]model.ProviderConfig, len(in))
	copy(out, in)
	for i := range out {
		if out[i].Temperature != nil {
			t := *out[i].Temperature
			out[i].Temperature = &t
		}
		if out[i].KeepRecent < 0 {
			out[i].KeepRecent = 0
		}
	}
	return out
}

// copyRuleIDs returns a deep copy of a rule-ID slice while preserving the
// distinction between nil (default rule set) and a non-nil empty slice
// (disable every rule).
func copyRuleIDs(ids []string) []string {
	if ids == nil {
		return nil
	}
	out := make([]string, len(ids))
	copy(out, ids)
	return out
}

func (m *Manager) SaveConfig(cfg model.AppConfig) error {
	cfg.Providers = normalizeProviders(cfg.Providers)
	cfg.SensitiveRuleIDs = copyRuleIDs(cfg.SensitiveRuleIDs)
	if cfg.SensitiveSanitize == nil {
		// Preserve the currently effective setting (or default to true) when
		// the caller omits the field, e.g. older clients or active-provider
		// toggles that round-trip a legacy config.
		cfg.SensitiveSanitize = boolPtr(model.SensitiveSanitizeEnabled(m.Config()))
	} else {
		cfg.SensitiveSanitize = boolPtr(*cfg.SensitiveSanitize)
	}
	if cfg.ActiveProviderID != "" {
		found := false
		for _, p := range cfg.Providers {
			if p.ID == cfg.ActiveProviderID {
				found = true
				break
			}
		}
		if !found {
			cfg.ActiveProviderID = ""
		}
	}
	if cfg.ActiveProviderID == "" && len(cfg.Providers) > 0 {
		cfg.ActiveProviderID = cfg.Providers[0].ID
	}
	if err := m.store.SaveConfig(cfg); err != nil {
		return err
	}
	m.mu.Lock()
	m.cfg = cfg
	m.mu.Unlock()
	return nil
}

func (m *Manager) Provider(id string) (model.ProviderConfig, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if id == "" {
		id = m.cfg.ActiveProviderID
	}
	if id == "" {
		return model.ProviderConfig{}, fmt.Errorf("尚未配置模型服务，请先在“模型配置”中添加并启用")
	}
	for _, p := range m.cfg.Providers {
		if p.ID == id {
			return p, nil
		}
	}
	return model.ProviderConfig{}, fmt.Errorf("未找到模型配置: %s", id)
}

func (m *Manager) Active() (model.ProviderConfig, error) {
	return m.Provider("")
}

func NormalizeBaseURL(protocol, base string) string {
	base = strings.TrimSpace(base)
	base = strings.TrimRight(base, "/")
	p := strings.ToLower(strings.TrimSpace(protocol))
	switch p {
	case "anthropic":
		if base == "" {
			return "https://api.anthropic.com"
		}
		base = strings.TrimSuffix(base, "/v1/messages")
		base = strings.TrimSuffix(base, "/v1")
		return base
	default:
		if base == "" {
			return "https://api.openai.com/v1"
		}
		u, err := url.Parse(base)
		if err == nil && (u.Path == "" || u.Path == "/") {
			return base + "/v1"
		}
		return base
	}
}

func FormatFor(protocol string) (llm.Format, error) {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "", "openai", "openai-chat", "chat", "openai-compatible":
		return llm.FormatOpenAI, nil
	case "openai-responses", "responses":
		return llm.FormatOpenAIResponses, nil
	case "anthropic", "claude":
		return llm.FormatAnthropic, nil
	default:
		return "", fmt.Errorf("不支持的模型协议: %s（支持 openai / openai-responses / anthropic）", protocol)
	}
}

func Build(pc model.ProviderConfig) (llm.Provider, error) {
	format, err := FormatFor(pc.Protocol)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(pc.Model) == "" {
		return nil, fmt.Errorf("模型名称不能为空")
	}
	cfg := llm.Config{
		Format:          format,
		BaseURL:         NormalizeBaseURL(pc.Protocol, pc.BaseURL),
		APIKey:          strings.TrimSpace(pc.APIKey),
		Model:           strings.TrimSpace(pc.Model),
		ThinkingType:    strings.TrimSpace(pc.ThinkingType),
		ReasoningEffort: strings.TrimSpace(pc.ReasoningEffort),
	}
	if strings.EqualFold(pc.MaxTokensField, "max_completion_tokens") {
		cfg.MaxTokensField = llm.MaxTokensFieldCompletion
	}
	return llm.NewProvider(cfg)
}

func (m *Manager) Build(id string) (llm.Provider, model.ProviderConfig, error) {
	pc, err := m.Provider(id)
	if err != nil {
		return nil, pc, err
	}
	p, err := Build(pc)
	return p, pc, err
}

func (m *Manager) Complete(ctx context.Context, providerID, system, user string, maxTokens int, temperature float64) (string, model.ProviderConfig, error) {
	p, pc, err := m.Build(providerID)
	if err != nil {
		return "", pc, err
	}
	if maxTokens <= 0 {
		maxTokens = 4096
	}
	temp := temperature
	msg, _, _, err := p.Complete(ctx, llm.CompletionRequest{
		System:      []string{system},
		Messages:    []llm.Message{llm.UserText(user)},
		MaxTokens:   maxTokens,
		Temperature: &temp,
	})
	if err != nil {
		return "", pc, err
	}
	return msg.Text(), pc, nil
}

func (m *Manager) Test(ctx context.Context, pc model.ProviderConfig) (string, time.Duration, error) {
	p, err := Build(pc)
	if err != nil {
		return "", 0, err
	}
	start := time.Now()
	temp := 0.0
	msg, _, _, err := p.Complete(ctx, llm.CompletionRequest{
		System:      []string{"You are a connectivity test. Reply with OK only."},
		Messages:    []llm.Message{llm.UserText("ping")},
		MaxTokens:   32,
		Temperature: &temp,
	})
	elapsed := time.Since(start)
	if err != nil {
		return "", elapsed, err
	}
	text := strings.TrimSpace(msg.Text())
	if text == "" {
		text = "(空响应)"
	}
	return util.TruncateRunes(text, 200), elapsed, nil
}

// MaskConfig returns a copy safe to send to the browser. API keys are masked,
// slices and pointers are deep-copied, and the effective SensitiveSanitize
// value (true for legacy configs that leave it nil) and effective
// SensitiveRuleIDs (the default rule list when nil; a non-nil empty slice is
// preserved) are always exposed without mutating the stored config.
func MaskConfig(cfg model.AppConfig) model.AppConfig {
	out := cfg
	out.SensitiveSanitize = boolPtr(model.SensitiveSanitizeEnabled(cfg))
	if cfg.SensitiveRuleIDs == nil {
		out.SensitiveRuleIDs = sensitive.DefaultRuleIDs()
	} else {
		out.SensitiveRuleIDs = copyRuleIDs(cfg.SensitiveRuleIDs)
	}
	out.Providers = make([]model.ProviderConfig, len(cfg.Providers))
	for i, p := range cfg.Providers {
		if p.APIKey != "" {
			p.APIKey = "••••••••"
		}
		if p.Temperature != nil {
			t := *p.Temperature
			p.Temperature = &t
		}
		out.Providers[i] = p
	}
	return out
}

// MergeSecrets fills masked/empty API keys from existing config entries,
// preserves omitted global settings such as SensitiveSanitize and
// SensitiveRuleIDs from the existing config, and normalizes provider fields
// without dropping model tuning knobs. A nil incoming rule list inherits the
// existing selection; a non-nil empty list is preserved (it disables all
// rules).
func MergeSecrets(in model.AppConfig, existing model.AppConfig) model.AppConfig {
	old := map[string]model.ProviderConfig{}
	for _, p := range existing.Providers {
		old[p.ID] = p
	}
	if in.SensitiveSanitize == nil {
		in.SensitiveSanitize = boolPtr(model.SensitiveSanitizeEnabled(existing))
	} else {
		in.SensitiveSanitize = boolPtr(*in.SensitiveSanitize)
	}
	if in.SensitiveRuleIDs == nil {
		in.SensitiveRuleIDs = copyRuleIDs(existing.SensitiveRuleIDs)
	} else {
		in.SensitiveRuleIDs = copyRuleIDs(in.SensitiveRuleIDs)
	}
	in.Providers = normalizeProviders(in.Providers)
	for i := range in.Providers {
		p := &in.Providers[i]
		if p.ID == "" {
			p.ID = util.NewID("prov")
		}
		key := strings.TrimSpace(p.APIKey)
		if key == "" || strings.HasPrefix(key, "••") || key == "__KEEP__" {
			if prev, ok := old[p.ID]; ok {
				p.APIKey = prev.APIKey
			} else {
				p.APIKey = ""
			}
		}
		if p.Name == "" {
			p.Name = p.Model
		}
		p.Protocol = strings.ToLower(strings.TrimSpace(p.Protocol))
		if p.Protocol == "" {
			p.Protocol = "openai"
		}
	}
	return in
}

// ConfigJSON is a small helper for debugging.
func (m *Manager) ConfigJSON() string {
	b, _ := json.Marshal(MaskConfig(m.Config()))
	return string(b)
}
