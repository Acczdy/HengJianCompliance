package sensitive

import "strings"

// Rule describes one selectable masking rule in the catalog.
type Rule struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Description    string `json:"description"`
	Example        string `json:"example"`
	DefaultEnabled bool   `json:"default_enabled"`
	Builtin        bool   `json:"builtin,omitempty"`
	Pattern        string `json:"pattern,omitempty"`
	Replacement    string `json:"replacement,omitempty"`
}

// Rule IDs used across the sensitive layer, policy storage and audit stats.
const (
	RulePrivateKey     = "private_key"
	RuleCredentials    = "credentials"
	RuleURLCredentials = "url_credentials"
	RuleBearerJWT      = "bearer_jwt"
	RuleIDCard         = "id_card"
	RuleMobile         = "mobile"
	RuleBankCard       = "bank_card"
	RuleIPAddress      = "ip_address"
	RuleAssetAlias     = "asset_alias"
)

// MaxSamplesPerRule caps the number of concise samples kept for each rule in
// Stats.Samples.
const MaxSamplesPerRule = 3

var ruleCatalog = []Rule{
	{
		ID:             RulePrivateKey,
		Name:           "私钥 PEM 块",
		Description:    "PEM 格式私钥内容整体替换为脱敏占位符",
		Example:        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----",
		DefaultEnabled: true,
	},
	{
		ID:             RuleCredentials,
		Name:           "密码/密钥/Token 等键值、JSON、CLI 参数",
		Description:    "密码、密钥、Token、Cookie 等键值、JSON 字段与 CLI 参数",
		Example:        "export DB_PASSWORD=SuperSecret123",
		DefaultEnabled: true,
	},
	{
		ID:             RuleURLCredentials,
		Name:           "URL 内嵌账号密码",
		Description:    "URL 中 user:password@host 的密码部分",
		Example:        "https://admin:s3cr3t@db.example.com:5432/app",
		DefaultEnabled: true,
	},
	{
		ID:             RuleBearerJWT,
		Name:           "Bearer/Basic 与 JWT",
		Description:    "Authorization Bearer/Basic 凭据与 JWT 令牌",
		Example:        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9...",
		DefaultEnabled: true,
	},
	{
		ID:             RuleIDCard,
		Name:           "身份证号",
		Description:    "18 位居民身份证号，保留前三位与后两位",
		Example:        "110101199003071234 -> 110*************34",
		DefaultEnabled: true,
	},
	{
		ID:             RuleMobile,
		Name:           "手机号",
		Description:    "11 位手机号，保留前三位与后四位",
		Example:        "13800138000 -> 138****8000",
		DefaultEnabled: true,
	},
	{
		ID:             RuleBankCard,
		Name:           "银行卡号",
		Description:    "16-19 位银行卡号，保留前四位与后四位",
		Example:        "6222021234567890123 -> 6222***********0123",
		DefaultEnabled: true,
	},
	{
		ID:             RuleIPAddress,
		Name:           "IP 地址转换",
		Description:    "IPv4 地址转换为稳定 [IP-xxxxxxxx] 别名（SHA-256 前 8 位）",
		Example:        "10.0.0.5 -> [IP-xxxxxxxx]",
		DefaultEnabled: true,
	},
}

// RuleCatalog returns a copy of the rule catalog.
func RuleCatalog() []Rule {
	out := make([]Rule, len(ruleCatalog))
	copy(out, ruleCatalog)
	for i := range out {
		out[i].Builtin = true
	}
	return out
}

// DefaultRuleIDs returns the IDs of all enabled-by-default rules. A fresh slice
// is returned on every call.
func DefaultRuleIDs() []string {
	out := make([]string, 0, len(ruleCatalog))
	for _, r := range ruleCatalog {
		if r.DefaultEnabled {
			out = append(out, r.ID)
		}
	}
	return out
}

// Policy combines the global/per-project switch with an optional rule subset.
// A nil RuleIDs means the default rule set (all rules); a non-nil empty slice
// disables every rule while leaving the switch itself enabled.
type Policy struct {
	Enabled       bool
	RuleIDs       []string
	CustomRules   []Rule
	DisabledRules []string
}

// Stats reports how many items of each category were masked. It is exposed for
// logging/diagnostics and tests.
type Stats struct {
	PrivateKeys  int
	KeyValues    int
	BearerTokens int
	JWTs         int
	URLCreds     int
	IDCards      int
	Mobiles      int
	BankCards    int
	IPAddresses  int
	AssetAliases int
	// Custom counts hits for user-defined regex rules keyed by rule ID.
	Custom map[string]int
	// Samples holds up to MaxSamplesPerRule concise before → after examples
	// per rule ID. Raw credential values are never stored: secret-bearing rules
	// mask the before side before recording a sample.
	Samples map[string][]string
}

// Total returns the total number of masked items.
func (s Stats) Total() int {
	total := s.PrivateKeys + s.KeyValues + s.BearerTokens + s.JWTs + s.URLCreds +
		s.IDCards + s.Mobiles + s.BankCards + s.IPAddresses + s.AssetAliases
	for _, n := range s.Custom {
		if n > 0 {
			total += n
		}
	}
	return total
}

// RuleCounts maps rule IDs to their masked item counts. Only non-zero counts
// are included; asset_alias tracks gateway asset-host substitutions.
func (s Stats) RuleCounts() map[string]int {
	out := map[string]int{}
	add := func(id string, n int) {
		if n > 0 {
			out[id] += n
		}
	}
	add(RulePrivateKey, s.PrivateKeys)
	add(RuleCredentials, s.KeyValues)
	add(RuleURLCredentials, s.URLCreds)
	add(RuleBearerJWT, s.BearerTokens+s.JWTs)
	add(RuleIDCard, s.IDCards)
	add(RuleMobile, s.Mobiles)
	add(RuleBankCard, s.BankCards)
	add(RuleIPAddress, s.IPAddresses)
	add(RuleAssetAlias, s.AssetAliases)
	for id, n := range s.Custom {
		if n > 0 && id != "" {
			out[id] += n
		}
	}
	return out
}

// AddCustom records hits for a user-defined regex rule.
func (s *Stats) AddCustom(ruleID string, n int) {
	if s == nil || ruleID == "" || n <= 0 {
		return
	}
	if s.Custom == nil {
		s.Custom = map[string]int{}
	}
	s.Custom[ruleID] += n
}

// AddSample records one concise before → after sample for ruleID. Samples are
// normalized to a single line, deduplicated and capped at MaxSamplesPerRule.
// The per-rule slice is copied before appending so Stats values never share
// backing arrays.
func (s *Stats) AddSample(ruleID, sample string) {
	if s == nil || ruleID == "" {
		return
	}
	sample = normalizeSample(sample)
	if sample == "" {
		return
	}
	if s.Samples == nil {
		s.Samples = map[string][]string{}
	}
	list := s.Samples[ruleID]
	for _, existing := range list {
		if existing == sample {
			return
		}
	}
	if len(list) >= MaxSamplesPerRule {
		return
	}
	next := make([]string, len(list), len(list)+1)
	copy(next, list)
	next = append(next, sample)
	s.Samples[ruleID] = next
}

// Merge adds o's counts and samples into s. Sample slices are copied so the
// two Stats values never alias the same maps or slices.
func (s *Stats) Merge(o Stats) {
	s.PrivateKeys += o.PrivateKeys
	s.KeyValues += o.KeyValues
	s.BearerTokens += o.BearerTokens
	s.JWTs += o.JWTs
	s.URLCreds += o.URLCreds
	s.IDCards += o.IDCards
	s.Mobiles += o.Mobiles
	s.BankCards += o.BankCards
	s.IPAddresses += o.IPAddresses
	s.AssetAliases += o.AssetAliases
	for id, n := range o.Custom {
		if id != "" && n > 0 {
			if s.Custom == nil {
				s.Custom = map[string]int{}
			}
			s.Custom[id] += n
		}
	}
	for rule, samples := range o.Samples {
		for _, sample := range samples {
			s.AddSample(rule, sample)
		}
	}
}

// Clone returns a deep copy of s, including an independent Samples map.
func (s Stats) Clone() Stats {
	out := s
	if len(s.Custom) > 0 {
		out.Custom = make(map[string]int, len(s.Custom))
		for id, n := range s.Custom {
			out.Custom[id] = n
		}
	}
	out.Samples = CloneSamples(s.Samples)
	return out
}

// CloneSamples deep-copies a rule → samples map so callers can store or mutate
// it without aliasing the source.
func CloneSamples(src map[string][]string) map[string][]string {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string][]string, len(src))
	for rule, samples := range src {
		if len(samples) == 0 {
			continue
		}
		cp := make([]string, len(samples))
		copy(cp, samples)
		dst[rule] = cp
	}
	if len(dst) == 0 {
		return nil
	}
	return dst
}

func (s *Stats) add(o Stats) {
	s.Merge(o)
}

func normalizeSample(sample string) string {
	sample = strings.Join(strings.Fields(sample), " ")
	if sample == "" {
		return ""
	}
	const maxRunes = 120
	r := []rune(sample)
	if len(r) > maxRunes {
		return string(r[:maxRunes-1]) + "…"
	}
	return sample
}

func enabledRuleSet(ruleIDs []string, custom []Rule, disabled []string) map[string]bool {
	disabledSet := map[string]bool{}
	for _, id := range disabled {
		if id = strings.TrimSpace(id); id != "" {
			disabledSet[id] = true
		}
	}
	set := map[string]bool{}
	if ruleIDs == nil {
		for _, r := range ruleCatalog {
			if !disabledSet[r.ID] {
				set[r.ID] = true
			}
		}
		for _, r := range custom {
			if r.ID != "" && !disabledSet[r.ID] {
				set[r.ID] = true
			}
		}
		return set
	}
	known := map[string]bool{}
	for _, r := range ruleCatalog {
		known[r.ID] = true
	}
	for _, r := range custom {
		if r.ID != "" {
			known[r.ID] = true
		}
	}
	for _, id := range ruleIDs {
		if known[id] && !disabledSet[id] {
			set[id] = true
		}
	}
	return set
}
