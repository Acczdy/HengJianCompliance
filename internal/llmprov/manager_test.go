package llmprov

import (
	"encoding/json"
	"strings"
	"testing"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/sensitive"
	"data-security-assessor/internal/store"
)

func ptrBool(v bool) *bool { return &v }

func ptrFloat(v float64) *float64 { return &v }

func tuningProvider() model.ProviderConfig {
	return model.ProviderConfig{
		ID:              "p1",
		Name:            "测试模型",
		Protocol:        "OpenAI",
		BaseURL:         "https://api.example.com",
		APIKey:          "••••••••",
		Model:           "gpt-4o",
		Temperature:     ptrFloat(0.7),
		MaxTokens:       8192,
		ContextWindow:   200000,
		ThinkingType:    "enabled",
		ReasoningEffort: "high",
		MaxTokensField:  "max_completion_tokens",
		KeepRecent:      12,
		ContextPreset:   "gpt-4o-128k",
	}
}

func assertTuningPreserved(t *testing.T, got model.ProviderConfig) {
	t.Helper()
	if got.Temperature == nil || *got.Temperature != 0.7 {
		t.Fatalf("temperature not preserved: %v", got.Temperature)
	}
	if got.MaxTokens != 8192 || got.ContextWindow != 200000 {
		t.Fatalf("token/context not preserved: %#v", got)
	}
	if got.ThinkingType != "enabled" || got.ReasoningEffort != "high" || got.MaxTokensField != "max_completion_tokens" {
		t.Fatalf("thinking fields not preserved: %#v", got)
	}
	if got.KeepRecent != 12 || got.ContextPreset != "gpt-4o-128k" {
		t.Fatalf("keep_recent/context_preset not preserved: %#v", got)
	}
}

func TestNormalizeBaseURL(t *testing.T) {
	cases := []struct{ protocol, in, want string }{
		{"openai", "https://api.openai.com", "https://api.openai.com/v1"},
		{"openai", "https://api.deepseek.com/v1/", "https://api.deepseek.com/v1"},
		{"openai", "https://dashscope.aliyuncs.com/compatible-mode/v1", "https://dashscope.aliyuncs.com/compatible-mode/v1"},
		{"anthropic", "https://api.anthropic.com/v1", "https://api.anthropic.com"},
		{"anthropic", "https://api.anthropic.com/v1/messages", "https://api.anthropic.com"},
	}
	for _, c := range cases {
		if got := NormalizeBaseURL(c.protocol, c.in); got != c.want {
			t.Errorf("NormalizeBaseURL(%q,%q) = %q, want %q", c.protocol, c.in, got, c.want)
		}
	}
}

func TestMergeSecrets(t *testing.T) {
	existing := model.AppConfig{Providers: []model.ProviderConfig{{ID: "p1", APIKey: "sk-real"}}}
	in := model.AppConfig{Providers: []model.ProviderConfig{{ID: "p1", APIKey: "••••••••"}, {ID: "", Name: "new", APIKey: "sk-new"}}}
	out := MergeSecrets(in, existing)
	if out.Providers[0].APIKey != "sk-real" {
		t.Fatalf("masked key not preserved: %q", out.Providers[0].APIKey)
	}
	if out.Providers[1].ID == "" || out.Providers[1].APIKey != "sk-new" {
		t.Fatalf("new provider not normalized: %#v", out.Providers[1])
	}
}

func TestMaskConfigHidesKeysAndDefaultsSensitive(t *testing.T) {
	p := tuningProvider()
	p.APIKey = "sk-super-secret"
	cfg := model.AppConfig{
		ActiveProviderID: p.ID,
		Providers:        []model.ProviderConfig{p},
	}
	out := MaskConfig(cfg)

	if out.Providers[0].APIKey == "sk-super-secret" || strings.Contains(out.Providers[0].APIKey, "secret") {
		t.Fatalf("API key leaked: %q", out.Providers[0].APIKey)
	}
	if out.Providers[0].APIKey != "••••••••" {
		t.Fatalf("unexpected masked key: %q", out.Providers[0].APIKey)
	}
	if out.SensitiveSanitize == nil || !*out.SensitiveSanitize {
		t.Fatalf("sensitive_sanitize should default to true when nil, got %v", out.SensitiveSanitize)
	}
	// The stored config must not be mutated on read.
	if cfg.SensitiveSanitize != nil {
		t.Fatal("MaskConfig mutated stored SensitiveSanitize")
	}
	if cfg.Providers[0].APIKey != "sk-super-secret" {
		t.Fatal("MaskConfig mutated stored API key")
	}

	assertTuningPreserved(t, out.Providers[0])

	// Copy pointers/slices: mutating the masked output must not touch the input.
	if out.Providers[0].Temperature == cfg.Providers[0].Temperature {
		t.Fatal("Temperature pointer should be copied")
	}
	*out.Providers[0].Temperature = 0.1
	if *cfg.Providers[0].Temperature != 0.7 {
		t.Fatal("mutating masked output changed input Temperature")
	}
	*out.SensitiveSanitize = false
	if cfg.SensitiveSanitize != nil {
		t.Fatal("mutating masked output changed input SensitiveSanitize")
	}

	b, err := json.Marshal(MaskConfig(model.AppConfig{Providers: []model.ProviderConfig{p}}))
	if err != nil {
		t.Fatalf("marshal masked config: %v", err)
	}
	if !strings.Contains(string(b), `"sensitive_sanitize":true`) {
		t.Fatalf("masked JSON should expose sensitive_sanitize=true: %s", b)
	}
}

func TestMaskConfigPreservesExplicitFalseSensitive(t *testing.T) {
	cfg := model.AppConfig{SensitiveSanitize: ptrBool(false)}
	out := MaskConfig(cfg)
	if out.SensitiveSanitize == nil || *out.SensitiveSanitize {
		t.Fatalf("explicit false should be preserved, got %v", out.SensitiveSanitize)
	}
	if out.SensitiveSanitize == cfg.SensitiveSanitize {
		t.Fatal("SensitiveSanitize pointer should be copied")
	}
}

func TestMergeSecretsSensitiveSanitize(t *testing.T) {
	cases := []struct {
		name     string
		existing *bool
		incoming *bool
		want     bool
	}{
		{"nil incoming, nil existing -> default true", nil, nil, true},
		{"nil incoming, existing true", ptrBool(true), nil, true},
		{"nil incoming, existing false preserved", ptrBool(false), nil, false},
		{"explicit false incoming kept", nil, ptrBool(false), false},
		{"explicit true incoming kept over existing false", ptrBool(false), ptrBool(true), true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			existing := model.AppConfig{SensitiveSanitize: c.existing}
			in := model.AppConfig{SensitiveSanitize: c.incoming}
			out := MergeSecrets(in, existing)
			if out.SensitiveSanitize == nil {
				t.Fatal("merged SensitiveSanitize must not be nil")
			}
			if *out.SensitiveSanitize != c.want {
				t.Fatalf("got %v, want %v", *out.SensitiveSanitize, c.want)
			}
		})
	}
}

func TestMergeSecretsPreservesFieldsAndSecrets(t *testing.T) {
	existing := model.AppConfig{
		Providers:         []model.ProviderConfig{{ID: "p1", APIKey: "sk-real", Temperature: ptrFloat(0.9)}},
		SensitiveSanitize: ptrBool(false),
	}
	p := tuningProvider()
	in := model.AppConfig{
		ActiveProviderID: "p1",
		Providers:        []model.ProviderConfig{p},
	}
	out := MergeSecrets(in, existing)

	got := out.Providers[0]
	if got.APIKey != "sk-real" {
		t.Fatalf("masked key not merged from existing: %q", got.APIKey)
	}
	if got.Protocol != "openai" {
		t.Fatalf("protocol not normalized: %q", got.Protocol)
	}
	if got.Name != "测试模型" {
		t.Fatalf("name changed unexpectedly: %q", got.Name)
	}
	assertTuningPreserved(t, got)
	if out.SensitiveSanitize == nil || *out.SensitiveSanitize {
		t.Fatalf("existing sensitive=false should be preserved, got %v", out.SensitiveSanitize)
	}
	// Incoming config must not be aliased for pointer fields.
	if out.Providers[0].Temperature == in.Providers[0].Temperature {
		t.Fatal("Temperature pointer should not be aliased")
	}

	// Negative keep_recent is clamped to 0, other fields untouched.
	neg := tuningProvider()
	neg.KeepRecent = -5
	outNeg := MergeSecrets(model.AppConfig{Providers: []model.ProviderConfig{neg}}, model.AppConfig{})
	if outNeg.Providers[0].KeepRecent != 0 {
		t.Fatalf("negative keep_recent should clamp to 0, got %d", outNeg.Providers[0].KeepRecent)
	}
	if outNeg.Providers[0].ContextPreset != "gpt-4o-128k" || outNeg.Providers[0].ContextWindow != 200000 {
		t.Fatalf("context fields lost: %#v", outNeg.Providers[0])
	}
	if outNeg.SensitiveSanitize == nil || !*outNeg.SensitiveSanitize {
		t.Fatalf("missing sensitive should default to true, got %v", outNeg.SensitiveSanitize)
	}
}

func TestSensitiveEnabled(t *testing.T) {
	m := &Manager{cfg: model.AppConfig{}}
	if !m.SensitiveEnabled() {
		t.Fatal("legacy config should default SensitiveEnabled to true")
	}
	m.cfg.SensitiveSanitize = ptrBool(false)
	if m.SensitiveEnabled() {
		t.Fatal("explicit false should disable SensitiveEnabled")
	}
}

func TestSaveConfigNormalizesSensitiveSanitize(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	m, err := New(st)
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}
	cfg := model.AppConfig{Providers: []model.ProviderConfig{{ID: "p1", Model: "gpt-4o", APIKey: "sk-1"}}}
	if err := m.SaveConfig(cfg); err != nil {
		t.Fatalf("save config: %v", err)
	}
	stored, err := st.GetConfig()
	if err != nil {
		t.Fatalf("get config: %v", err)
	}
	if stored.SensitiveSanitize == nil || !*stored.SensitiveSanitize {
		t.Fatalf("nil sensitive_sanitize should be normalized to true on save, got %v", stored.SensitiveSanitize)
	}
	if cfg.SensitiveSanitize != nil {
		t.Fatal("SaveConfig should not mutate caller's config")
	}

	// Explicit false persists across reload.
	cfg2 := stored
	cfg2.SensitiveSanitize = ptrBool(false)
	if err := m.SaveConfig(cfg2); err != nil {
		t.Fatalf("save explicit false: %v", err)
	}
	m2, err := New(st)
	if err != nil {
		t.Fatalf("reload manager: %v", err)
	}
	if m2.SensitiveEnabled() {
		t.Fatal("explicit false should persist after reload")
	}
}

func TestFormatFor(t *testing.T) {
	if f, err := FormatFor("openai"); err != nil || string(f) != "openai" {
		t.Fatalf("openai format: %v %v", f, err)
	}
	if f, err := FormatFor("anthropic"); err != nil || string(f) != "anthropic" {
		t.Fatalf("anthropic format: %v %v", f, err)
	}
	if _, err := FormatFor("unknown"); err == nil {
		t.Fatal("expected error for unknown protocol")
	}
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

func TestMaskConfigSensitiveRuleIDs(t *testing.T) {
	// nil rule list exposes the effective default rule list.
	out := MaskConfig(model.AppConfig{Providers: []model.ProviderConfig{}})
	if out.SensitiveRuleIDs == nil {
		t.Fatal("nil SensitiveRuleIDs should expose default rule IDs")
	}
	if !equalStrings(out.SensitiveRuleIDs, sensitive.DefaultRuleIDs()) {
		t.Fatalf("default rule IDs = %v, want %v", out.SensitiveRuleIDs, sensitive.DefaultRuleIDs())
	}
	// The exposed slice is a fresh copy.
	out.SensitiveRuleIDs[0] = "mutated"
	if sensitive.DefaultRuleIDs()[0] == "mutated" {
		t.Fatal("MaskConfig aliased DefaultRuleIDs")
	}

	// Explicit non-nil empty stays non-nil empty.
	empty := MaskConfig(model.AppConfig{SensitiveRuleIDs: []string{}})
	if empty.SensitiveRuleIDs == nil || len(empty.SensitiveRuleIDs) != 0 {
		t.Fatalf("explicit empty rules should be preserved as empty non-nil: %#v", empty.SensitiveRuleIDs)
	}

	// Custom subset is copied, not aliased, and stored config is untouched.
	cfg := model.AppConfig{SensitiveRuleIDs: []string{sensitive.RuleMobile, sensitive.RuleIPAddress}}
	out = MaskConfig(cfg)
	if !equalStrings(out.SensitiveRuleIDs, cfg.SensitiveRuleIDs) {
		t.Fatalf("custom rules changed: %v", out.SensitiveRuleIDs)
	}
	if &out.SensitiveRuleIDs[0] == &cfg.SensitiveRuleIDs[0] {
		t.Fatal("SensitiveRuleIDs slice should be copied")
	}
	out.SensitiveRuleIDs[0] = "mutated"
	if cfg.SensitiveRuleIDs[0] != sensitive.RuleMobile {
		t.Fatal("mutating masked output changed input rules")
	}

	b, err := json.Marshal(MaskConfig(model.AppConfig{}))
	if err != nil {
		t.Fatalf("marshal masked config: %v", err)
	}
	if !strings.Contains(string(b), `"sensitive_rule_ids":[`) {
		t.Fatalf("masked JSON should expose effective rule list: %s", b)
	}
	if strings.Contains(string(b), `"sensitive_rule_ids":null`) {
		t.Fatalf("masked JSON should not expose null rule list: %s", b)
	}
}

func TestMergeSecretsSensitiveRuleIDs(t *testing.T) {
	custom := []string{sensitive.RuleMobile, sensitive.RuleIPAddress}
	cases := []struct {
		name     string
		existing []string
		incoming []string
		nilWant  bool
		want     []string
	}{
		{"nil incoming, nil existing -> nil", nil, nil, true, nil},
		{"nil incoming preserves existing", custom, nil, false, custom},
		{"non-nil empty incoming kept", custom, []string{}, false, []string{}},
		{"explicit custom incoming kept", custom, []string{sensitive.RuleCredentials}, false, []string{sensitive.RuleCredentials}},
		{"custom incoming replaces nil existing", nil, []string{sensitive.RuleIDCard}, false, []string{sensitive.RuleIDCard}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			existing := model.AppConfig{SensitiveRuleIDs: c.existing}
			in := model.AppConfig{SensitiveRuleIDs: c.incoming}
			out := MergeSecrets(in, existing)
			if c.nilWant {
				if out.SensitiveRuleIDs != nil {
					t.Fatalf("got %#v, want nil", out.SensitiveRuleIDs)
				}
				return
			}
			if out.SensitiveRuleIDs == nil {
				t.Fatalf("got nil, want %#v", c.want)
			}
			if !equalStrings(out.SensitiveRuleIDs, c.want) {
				t.Fatalf("got %#v, want %#v", out.SensitiveRuleIDs, c.want)
			}
			// Output must not alias input or existing slices.
			if len(out.SensitiveRuleIDs) > 0 {
				out.SensitiveRuleIDs[0] = "mutated"
				if c.existing != nil && c.existing[0] == "mutated" {
					t.Fatal("MergeSecrets aliased existing rule slice")
				}
				if c.incoming != nil && len(c.incoming) > 0 && c.incoming[0] == "mutated" {
					t.Fatal("MergeSecrets aliased incoming rule slice")
				}
			}
		})
	}
}

func TestSaveConfigPreservesSensitiveRuleIDs(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	m, err := New(st)
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}
	rules := []string{sensitive.RuleCredentials, sensitive.RuleMobile}
	cfg := model.AppConfig{
		Providers:        []model.ProviderConfig{{ID: "p1", Model: "gpt-4o", APIKey: "sk-1"}},
		SensitiveRuleIDs: rules,
	}
	if err := m.SaveConfig(cfg); err != nil {
		t.Fatalf("save config: %v", err)
	}
	// Caller mutating its slice after save must not affect manager/storage.
	rules[0] = "mutated"
	if got := m.Config().SensitiveRuleIDs; !equalStrings(got, []string{sensitive.RuleCredentials, sensitive.RuleMobile}) {
		t.Fatalf("SaveConfig aliased caller slice: %v", got)
	}
	stored, err := st.GetConfig()
	if err != nil {
		t.Fatalf("get config: %v", err)
	}
	if !equalStrings(stored.SensitiveRuleIDs, []string{sensitive.RuleCredentials, sensitive.RuleMobile}) {
		t.Fatalf("stored rules = %v", stored.SensitiveRuleIDs)
	}

	// Reload through a fresh manager.
	m2, err := New(st)
	if err != nil {
		t.Fatalf("reload manager: %v", err)
	}
	if got := MaskConfig(m2.Config()).SensitiveRuleIDs; !equalStrings(got, []string{sensitive.RuleCredentials, sensitive.RuleMobile}) {
		t.Fatalf("reloaded rules = %v", got)
	}

	// Explicit empty list persists as empty (disable all rules).
	if err := m2.SaveConfig(model.AppConfig{
		Providers:        []model.ProviderConfig{{ID: "p1", Model: "gpt-4o", APIKey: "sk-1"}},
		SensitiveRuleIDs: []string{},
	}); err != nil {
		t.Fatalf("save empty rules: %v", err)
	}
	m3, err := New(st)
	if err != nil {
		t.Fatalf("reload manager: %v", err)
	}
	stored, _ = st.GetConfig()
	if stored.SensitiveRuleIDs == nil || len(stored.SensitiveRuleIDs) != 0 {
		t.Fatalf("empty rule list not persisted: %#v", stored.SensitiveRuleIDs)
	}
	if mc := MaskConfig(m3.Config()); mc.SensitiveRuleIDs == nil || len(mc.SensitiveRuleIDs) != 0 {
		t.Fatalf("MaskConfig should keep explicit empty rules: %#v", mc.SensitiveRuleIDs)
	}

	// Nil remains nil in storage and renders as defaults from MaskConfig.
	if err := m3.SaveConfig(model.AppConfig{Providers: []model.ProviderConfig{{ID: "p1", Model: "gpt-4o", APIKey: "sk-1"}}}); err != nil {
		t.Fatalf("save nil rules: %v", err)
	}
	stored, _ = st.GetConfig()
	if stored.SensitiveRuleIDs != nil {
		t.Fatalf("nil rules should persist as nil: %#v", stored.SensitiveRuleIDs)
	}
	if got := MaskConfig(m3.Config()).SensitiveRuleIDs; !equalStrings(got, sensitive.DefaultRuleIDs()) {
		t.Fatalf("nil rules should render defaults: %v", got)
	}
}
