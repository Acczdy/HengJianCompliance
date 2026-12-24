// Package gateway implements the local desensitization gateway. Assets are
// represented to the LLM and to tool output by deterministic, opaque aliases
// (host-xxx / user-xxx / cred-xxx) derived with a local key; the real host,
// username and credentials never leave the backend. Aliases can be resolved
// back to the real asset locally via the persisted vault.
package gateway

import (
	"errors"
	"fmt"
	"strings"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/sensitive"
	"data-security-assessor/internal/store"
)

// Gateway maps assets to local aliases and resolves them back to real assets.
type Gateway struct {
	st  *store.Store
	key []byte
}

// AssetView is the AI-safe representation of an asset.
type AssetView struct {
	AssetID       string `json:"asset_id"`
	Name          string `json:"name"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	OS            string `json:"os"`
	Username      string `json:"username"`
	CredentialRef string `json:"credential_ref,omitempty"`
	Masked        bool   `json:"masked"`
}

// New creates a Gateway backed by the given store. The local HMAC key lives in
// <store.Dir()>/gateway.key (mode 0600) and the alias vault in
// <store.Dir()>/gateway_vault.json; both are created lazily.
func New(st *store.Store) *Gateway {
	g := &Gateway{st: st}
	if st != nil {
		g.ensureKey()
	}
	return g
}

// AliasFor returns deterministic aliases for an asset: host-<hex10>,
// user-<hex8> and cred-<hex8>. The aliases are derived with HMAC-SHA256 using
// the local key and persisted in the vault so Resolve can map them back to the
// real asset.
func (g *Gateway) AliasFor(asset model.Asset) (hostAlias, userAlias, credRef string) {
	host := strings.TrimSpace(asset.Host)
	username := strings.TrimSpace(asset.Username)
	hostAlias = g.derive("host", "host", asset.ID, host, 10)
	userAlias = g.derive("user", "user", asset.ID, username, 8)
	credRef = g.derive("cred", "cred", asset.ID, "", 8)
	if g == nil || g.st == nil || asset.ID == "" {
		return hostAlias, userAlias, credRef
	}
	g.persistVaultEntry(asset.ID, vaultEntry{
		AssetID:   asset.ID,
		HostAlias: hostAlias,
		UserAlias: userAlias,
		CredRef:   credRef,
	})
	return hostAlias, userAlias, credRef
}

// Resolve maps an asset ID, host alias, user alias or credential ref back to
// the real asset from the store.
func (g *Gateway) Resolve(ref string) (*model.Asset, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, errors.New("资产标识不能为空")
	}
	if g == nil || g.st == nil {
		return nil, errors.New("资产存储不可用")
	}
	if a, err := g.st.GetAsset(ref); err == nil && a != nil {
		return a, nil
	}
	assetID := g.lookupAssetID(ref)
	if assetID == "" {
		return nil, fmt.Errorf("未找到资产: %s", ref)
	}
	a, err := g.st.GetAsset(assetID)
	if err != nil || a == nil {
		return nil, fmt.Errorf("未找到资产: %s", ref)
	}
	return a, nil
}

// ViewForAI returns the representation of an asset that is safe to hand to the
// model or tools. When the policy is enabled the real host and username are
// replaced by their aliases and a credential reference is exposed; when it is
// disabled the real host/username are returned with Masked=false and no
// credential reference. Secrets (password/private key/passphrase) are never
// included in any case.
func (g *Gateway) ViewForAI(asset model.Asset, p sensitive.Policy) AssetView {
	view := AssetView{
		AssetID: asset.ID,
		Name:    asset.Name,
		Port:    asset.Port,
		OS:      asset.OS,
	}
	if !p.Enabled {
		view.Host = asset.Host
		view.Username = asset.Username
		return view
	}
	hostAlias, userAlias, credRef := g.AliasFor(asset)
	view.Host = hostAlias
	view.Username = userAlias
	view.CredentialRef = credRef
	view.Masked = true
	return view
}

// MaskText masks text using the gateway asset mapping followed by the
// sensitive rule set selected by the policy. When the policy is disabled the
// text is returned unchanged. When enabled, the exact asset host is replaced
// by its host alias, the asset password/private key/passphrase (length >= 4)
// are replaced by the mask token, and the remaining text is masked with the
// policy's rules. The transformation is idempotent.
func (g *Gateway) MaskText(text string, asset *model.Asset, p sensitive.Policy) (string, sensitive.Stats) {
	var stats sensitive.Stats
	if !p.Enabled || text == "" {
		return text, stats
	}
	out := text
	if asset != nil {
		// Replace secrets before the host so a secret containing the host
		// string is fully masked instead of being partially rewritten.
		out = replaceAssetSecret(out, asset.PrivateKey, sensitive.MaskToken, &stats, func(s *sensitive.Stats, n int) {
			s.PrivateKeys += n
			s.AddSample(sensitive.RulePrivateKey, "资产私钥 *** → "+sensitive.MaskToken)
		})
		out = replaceAssetSecret(out, asset.Password, sensitive.MaskToken, &stats, func(s *sensitive.Stats, n int) {
			s.KeyValues += n
			s.AddSample(sensitive.RuleCredentials, "资产密码 *** → "+sensitive.MaskToken)
		})
		out = replaceAssetSecret(out, asset.Passphrase, sensitive.MaskToken, &stats, func(s *sensitive.Stats, n int) {
			s.KeyValues += n
			s.AddSample(sensitive.RuleCredentials, "资产口令 *** → "+sensitive.MaskToken)
		})
		if host := asset.Host; host != "" {
			hostAlias, _, _ := g.AliasFor(*asset)
			// If the host string happens to be a substring of its own alias
			// (e.g. host "host"), shield existing aliases first so repeated
			// masking stays idempotent.
			const hostPlaceholder = "\x00GATEWAY_HOST_ALIAS\x00"
			shielded := strings.Contains(hostAlias, host)
			if shielded {
				out = strings.ReplaceAll(out, hostAlias, hostPlaceholder)
			}
			if n := strings.Count(out, host); n > 0 {
				out = strings.ReplaceAll(out, host, hostAlias)
				stats.AssetAliases += n
				stats.AddSample(sensitive.RuleAssetAlias, host+" → "+hostAlias)
			}
			if shielded {
				out = strings.ReplaceAll(out, hostPlaceholder, hostAlias)
			}
		}
	}
	masked, ruleStats := sensitive.MaskTextWithPolicy(out, p)
	addStats(&stats, ruleStats)
	return masked, stats
}

// replaceAssetSecret replaces every occurrence of a non-trivial asset secret
// with replacement and records the count through record.
func replaceAssetSecret(text, secret, replacement string, stats *sensitive.Stats, record func(*sensitive.Stats, int)) string {
	if len(secret) < 4 || secret == sensitive.MaskToken || strings.Contains(sensitive.MaskToken, secret) || strings.HasPrefix(secret, "••") {
		return text
	}
	n := strings.Count(text, secret)
	if n == 0 {
		return text
	}
	record(stats, n)
	return strings.ReplaceAll(text, secret, replacement)
}

func addStats(dst *sensitive.Stats, src sensitive.Stats) {
	dst.Merge(src)
}

// ResolvePolicy computes the effective sensitive policy for a project. A
// project's SensitiveSanitize override wins when set; otherwise the global
// switch applies (nil defaults to enabled). Project rule IDs win when
// non-empty; otherwise the global rule selection applies (nil means all
// default rules).
func ResolvePolicy(st *store.Store, cfg model.AppConfig, projectID string) sensitive.Policy {
	p := sensitive.Policy{
		Enabled: model.SensitiveSanitizeEnabled(cfg),
		RuleIDs: copyRuleIDs(cfg.SensitiveRuleIDs),
	}
	if st != nil {
		if set, err := st.GetSensitiveRuleSet(); err == nil {
			for _, r := range set.Custom {
				if strings.TrimSpace(r.ID) == "" || strings.TrimSpace(r.Pattern) == "" {
					continue
				}
				p.CustomRules = append(p.CustomRules, sensitive.Rule{
					ID: r.ID, Name: r.Name, Description: r.Description, Example: r.Example,
					Pattern: r.Pattern, Replacement: r.Replacement,
				})
			}
			p.DisabledRules = append([]string(nil), set.HiddenBuiltins...)
		}
	}
	projectID = strings.TrimSpace(projectID)
	if st == nil || projectID == "" {
		return p
	}
	proj, err := st.GetProject(projectID)
	if err != nil || proj == nil {
		return p
	}
	if proj.SensitiveSanitize != nil {
		p.Enabled = *proj.SensitiveSanitize
	}
	if len(proj.SensitiveRuleIDs) > 0 {
		p.RuleIDs = copyRuleIDs(proj.SensitiveRuleIDs)
	}
	return p
}

func copyRuleIDs(ids []string) []string {
	if ids == nil {
		return nil
	}
	out := make([]string, len(ids))
	copy(out, ids)
	return out
}
