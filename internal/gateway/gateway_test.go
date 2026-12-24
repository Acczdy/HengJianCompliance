package gateway

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/sensitive"
	"data-security-assessor/internal/store"
)

func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	return st
}

func boolPtr(v bool) *bool { return &v }

func sampleAsset() model.Asset {
	return model.Asset{
		ID:         "asset-1",
		ProjectID:  "proj-1",
		Name:       "核心数据库",
		Host:       "10.1.2.3",
		Port:       22,
		OS:         "linux",
		Username:   "deploybot",
		AuthType:   "key",
		Password:   "S3cretPass!",
		PrivateKey: "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
		Passphrase: "passphrase-123",
		Enabled:    true,
	}
}

func saveAssets(t *testing.T, st *store.Store, assets ...model.Asset) {
	t.Helper()
	for i := range assets {
		if err := st.SaveAsset(&assets[i]); err != nil {
			t.Fatalf("save asset: %v", err)
		}
	}
}

func TestNewCreatesLocalKey0600(t *testing.T) {
	st := newTestStore(t)
	_ = New(st)
	path := filepath.Join(st.Dir(), "gateway.key")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("gateway.key not created: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("gateway.key mode = %o, want 600", info.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil || len(strings.TrimSpace(string(b))) < 16 {
		t.Fatalf("gateway.key content invalid: len=%d err=%v", len(b), err)
	}
	// Re-opening uses the same key.
	first, _ := os.ReadFile(path)
	_ = New(st)
	second, _ := os.ReadFile(path)
	if string(first) != string(second) {
		t.Fatal("gateway.key changed between instances")
	}
}

func TestAliasForFormatsDeterminismAndPersistence(t *testing.T) {
	st := newTestStore(t)
	a1 := sampleAsset()
	a2 := sampleAsset()
	a2.ID = "asset-2"
	a2.Host = "10.1.2.4"
	a2.Username = "otheruser"
	saveAssets(t, st, a1, a2)

	g := New(st)
	h1, u1, c1 := g.AliasFor(a1)
	h1b, u1b, c1b := g.AliasFor(a1)
	if h1 != h1b || u1 != u1b || c1 != c1b {
		t.Fatalf("aliases not deterministic: (%s,%s,%s) vs (%s,%s,%s)", h1, u1, c1, h1b, u1b, c1b)
	}
	if !regexp.MustCompile(`^host-[0-9a-f]{10}$`).MatchString(h1) {
		t.Fatalf("bad host alias: %q", h1)
	}
	if !regexp.MustCompile(`^user-[0-9a-f]{8}$`).MatchString(u1) {
		t.Fatalf("bad user alias: %q", u1)
	}
	if !regexp.MustCompile(`^cred-[0-9a-f]{8}$`).MatchString(c1) {
		t.Fatalf("bad cred ref: %q", c1)
	}
	for _, alias := range []string{h1, u1, c1} {
		if strings.Contains(alias, a1.Host) || strings.Contains(alias, a1.Username) {
			t.Fatalf("alias leaks real host/username: %q", alias)
		}
	}

	h2, u2, c2 := g.AliasFor(a2)
	if h2 == h1 {
		t.Fatalf("different assets share host alias %q", h1)
	}
	if u2 == u1 {
		t.Fatalf("different assets share user alias %q", u1)
	}
	if c2 == c1 {
		t.Fatalf("different assets share cred ref %q", c1)
	}

	// A fresh instance (same key file) yields the same aliases.
	g2 := New(st)
	h1c, u1c, c1c := g2.AliasFor(a1)
	if h1c != h1 || u1c != u1 || c1c != c1 {
		t.Fatalf("aliases changed across instances: (%s,%s,%s)", h1c, u1c, c1c)
	}

	// The vault is persisted under store.Dir().
	vaultPath := filepath.Join(st.Dir(), "gateway_vault.json")
	b, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatalf("gateway_vault.json not written: %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatalf("invalid vault JSON: %v", err)
	}
	if !strings.Contains(string(b), h1) || !strings.Contains(string(b), u1) || !strings.Contains(string(b), c1) {
		t.Fatalf("vault missing aliases: %s", b)
	}
}

func TestResolve(t *testing.T) {
	st := newTestStore(t)
	a := sampleAsset()
	saveAssets(t, st, a)
	g := New(st)
	hostAlias, userAlias, credRef := g.AliasFor(a)

	for _, ref := range []string{a.ID, hostAlias, userAlias, credRef} {
		got, err := g.Resolve(ref)
		if err != nil {
			t.Fatalf("Resolve(%q): %v", ref, err)
		}
		if got.ID != a.ID || got.Host != a.Host || got.Password != a.Password {
			t.Fatalf("Resolve(%q) returned wrong asset: %+v", ref, got)
		}
	}
	// A fresh instance can resolve persisted aliases.
	if _, err := New(st).Resolve(hostAlias); err != nil {
		t.Fatalf("Resolve after restart: %v", err)
	}
	for _, bad := range []string{"", "   ", "host-0000000000", "user-deadbeef", "asset-missing"} {
		if _, err := g.Resolve(bad); err == nil {
			t.Fatalf("Resolve(%q) should fail", bad)
		}
	}
}

func TestResolveAfterAssetDeletedFails(t *testing.T) {
	st := newTestStore(t)
	a := sampleAsset()
	saveAssets(t, st, a)
	g := New(st)
	hostAlias, _, _ := g.AliasFor(a)
	if err := st.DeleteAsset(a.ID); err != nil {
		t.Fatalf("delete asset: %v", err)
	}
	if _, err := g.Resolve(hostAlias); err == nil {
		t.Fatal("deleted asset should not resolve")
	}
}

func TestViewForAI(t *testing.T) {
	st := newTestStore(t)
	a := sampleAsset()
	g := New(st)
	hostAlias, userAlias, credRef := g.AliasFor(a)

	on := g.ViewForAI(a, sensitive.Policy{Enabled: true})
	if !on.Masked || on.Host != hostAlias || on.Username != userAlias || on.CredentialRef != credRef {
		t.Fatalf("enabled view not alias-masked: %+v", on)
	}
	if on.AssetID != a.ID || on.Name != a.Name || on.Port != a.Port || on.OS != a.OS {
		t.Fatalf("enabled view lost metadata: %+v", on)
	}
	blob, _ := json.Marshal(on)
	for _, leak := range []string{a.Host, a.Username, a.Password, a.Passphrase, "MIIEowIBAAKCAQEA"} {
		if strings.Contains(string(blob), leak) {
			t.Fatalf("enabled view leaks %q: %s", leak, blob)
		}
	}

	off := g.ViewForAI(a, sensitive.Policy{Enabled: false})
	if off.Masked || off.Host != a.Host || off.Username != a.Username || off.CredentialRef != "" {
		t.Fatalf("disabled view unexpected: %+v", off)
	}
	blob, _ = json.Marshal(off)
	for _, leak := range []string{a.Password, a.Passphrase, "MIIEowIBAAKCAQEA"} {
		if strings.Contains(string(blob), leak) {
			t.Fatalf("disabled view leaks %q: %s", leak, blob)
		}
	}
}

func TestMaskTextEnabledDefault(t *testing.T) {
	st := newTestStore(t)
	a := sampleAsset()
	g := New(st)
	hostAlias, _, _ := g.AliasFor(a)

	in := strings.Join([]string{
		"host=10.1.2.3 user=deploybot",
		"password=S3cretPass! pass=passphrase-123",
		"-----BEGIN RSA PRIVATE KEY-----",
		"MIIEowIBAAKCAQEA",
		"-----END RSA PRIVATE KEY-----",
		"other 192.168.9.9 phone 13800138000",
	}, "\n")
	out, stats := g.MaskText(in, &a, sensitive.Policy{Enabled: true})
	for _, leak := range []string{"10.1.2.3", "S3cretPass!", "passphrase-123", "MIIEowIBAAKCAQEA", "192.168.9.9", "13800138000"} {
		if strings.Contains(out, leak) {
			t.Errorf("leaked %q in %q", leak, out)
		}
	}
	if !strings.Contains(out, "host="+hostAlias) {
		t.Errorf("host alias missing: %q", out)
	}
	if !strings.Contains(out, "user=deploybot") {
		t.Errorf("username should not be rewritten in text: %q", out)
	}
	if !strings.Contains(out, sensitive.IPAlias("192.168.9.9")) {
		t.Errorf("other IP not masked: %q", out)
	}
	if !strings.Contains(out, sensitive.MaskToken) {
		t.Errorf("mask token missing: %q", out)
	}
	wants := sensitive.Stats{PrivateKeys: 1, KeyValues: 2, AssetAliases: 1, IPAddresses: 1, Mobiles: 1}
	if stats.PrivateKeys != wants.PrivateKeys || stats.KeyValues != wants.KeyValues ||
		stats.AssetAliases != wants.AssetAliases || stats.IPAddresses != wants.IPAddresses ||
		stats.Mobiles != wants.Mobiles || stats.Total() != wants.Total() {
		t.Errorf("stats = %+v, want counts %+v", stats, wants)
	}
	if rc := stats.RuleCounts(); rc["asset_alias"] != 1 || rc["private_key"] != 1 || rc[sensitive.RuleCredentials] != 2 {
		t.Errorf("unexpected rule counts: %+v", rc)
	}
	for rule, want := range map[string]string{
		"asset_alias":            a.Host + " → " + hostAlias,
		sensitive.RulePrivateKey: "资产私钥 *** → " + sensitive.MaskToken,
		sensitive.RuleIPAddress:  "192.168.9.9 → " + sensitive.IPAlias("192.168.9.9"),
		sensitive.RuleMobile:     "13800138000 → 138****8000",
	} {
		found := false
		for _, sample := range stats.Samples[rule] {
			if sample == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("rule %s samples = %v, want %q", rule, stats.Samples[rule], want)
		}
	}
	credSamples := strings.Join(stats.Samples[sensitive.RuleCredentials], "\n")
	if !strings.Contains(credSamples, "资产密码 *** → "+sensitive.MaskToken) ||
		!strings.Contains(credSamples, "资产口令 *** → "+sensitive.MaskToken) {
		t.Errorf("expected asset password/passphrase samples, got %v", stats.Samples[sensitive.RuleCredentials])
	}
	var allSamples []string
	for _, list := range stats.Samples {
		allSamples = append(allSamples, list...)
	}
	joined := strings.Join(allSamples, "\n")
	for _, raw := range []string{"S3cretPass!", "passphrase-123", "MIIEowIBAAKCAQEA"} {
		if strings.Contains(joined, raw) {
			t.Errorf("gateway sample leaked raw secret %q: %s", raw, joined)
		}
	}

	again, againStats := g.MaskText(out, &a, sensitive.Policy{Enabled: true})
	if again != out {
		t.Fatalf("MaskText not idempotent:\nfirst:  %q\nsecond: %q", out, again)
	}
	if againStats.Total() != 0 {
		t.Errorf("second pass should find nothing to mask, got %+v", againStats)
	}
}

func TestMaskTextDisabledAndPolicySubset(t *testing.T) {
	st := newTestStore(t)
	a := sampleAsset()
	g := New(st)
	hostAlias, _, _ := g.AliasFor(a)

	in := "host=10.1.2.3 password=S3cretPass! ip 192.168.9.9 phone 13800138000"
	offText, offStats := g.MaskText(in, &a, sensitive.Policy{Enabled: false})
	if offText != in || offStats.Total() != 0 {
		t.Fatalf("disabled policy changed text: %q stats=%+v", offText, offStats)
	}

	// Rule subset limits extra rule masking, but gateway asset mapping still
	// applies because the policy itself is enabled.
	sub, subStats := g.MaskText(in, &a, sensitive.Policy{Enabled: true, RuleIDs: []string{sensitive.RuleMobile}})
	if strings.Contains(sub, a.Host) || strings.Contains(sub, a.Password) {
		t.Fatalf("asset mapping not applied: %q", sub)
	}
	if !strings.Contains(sub, "host="+hostAlias) {
		t.Errorf("host alias missing: %q", sub)
	}
	if strings.Contains(sub, "13800138000") || !strings.Contains(sub, "138****8000") {
		t.Errorf("mobile rule not applied: %q", sub)
	}
	if !strings.Contains(sub, "192.168.9.9") {
		t.Errorf("ip rule should not be applied for mobile-only policy: %q", sub)
	}
	if subStats.AssetAliases != 1 || subStats.Mobiles != 1 || subStats.IPAddresses != 0 || subStats.KeyValues != 1 {
		t.Errorf("unexpected subset stats: %+v", subStats)
	}

	// Empty (non-nil) rule list masks nothing beyond the asset mapping.
	empty, emptyStats := g.MaskText("10.1.2.3 192.168.9.9 phone 13800138000", &a, sensitive.Policy{Enabled: true, RuleIDs: []string{}})
	if empty != hostAlias+" 192.168.9.9 phone 13800138000" {
		t.Fatalf("empty rule list unexpected output: %q", empty)
	}
	if emptyStats.AssetAliases != 1 || emptyStats.Total() != 1 {
		t.Fatalf("empty rule list stats: %+v", emptyStats)
	}
}

func TestMaskTextShortSecretsAndNilAsset(t *testing.T) {
	st := newTestStore(t)
	g := New(st)
	a := model.Asset{ID: "short", Host: "10.9.9.9", Username: "root", Password: "ab", Passphrase: "xyz"}
	// Secrets shorter than 4 characters are not replaced globally.
	in := "bare ab and xyz here, user root"
	if out, stats := g.MaskText(in, &a, sensitive.Policy{Enabled: true}); out != in || stats.Total() != 0 {
		t.Fatalf("short secrets should not be rewritten: %q stats=%+v", out, stats)
	}

	// Nil asset still applies the rule set.
	out, stats := g.MaskText("password=abc ip 10.0.0.5", nil, sensitive.Policy{Enabled: true})
	if out != "password="+sensitive.MaskToken+" ip "+sensitive.IPAlias("10.0.0.5") || stats.Total() != 2 {
		t.Fatalf("nil asset masking failed: %q stats=%+v", out, stats)
	}
	if out, stats := g.MaskText("password=abc ip 10.0.0.5", nil, sensitive.Policy{Enabled: false}); out != "password=abc ip 10.0.0.5" || stats.Total() != 0 {
		t.Fatalf("nil asset disabled policy changed text: %q", out)
	}
}

func TestMaskTextSecretContainingHost(t *testing.T) {
	st := newTestStore(t)
	g := New(st)
	a := model.Asset{ID: "overlap", Host: "db.internal", Password: "db.internal-pass"}
	out, _ := g.MaskText("password=db.internal-pass", &a, sensitive.Policy{Enabled: true})
	if strings.Contains(out, "internal-pass") || strings.Contains(out, "db.internal") {
		t.Fatalf("secret containing host leaked: %q", out)
	}
	if out != "password="+sensitive.MaskToken {
		t.Fatalf("unexpected output: %q", out)
	}
}

func TestResolvePolicy(t *testing.T) {
	st := newTestStore(t)
	pOff := &model.Project{ID: "p-off", Name: "off", SensitiveSanitize: boolPtr(false), SensitiveRuleIDs: []string{sensitive.RuleIPAddress}}
	pOn := &model.Project{ID: "p-on", Name: "on", SensitiveSanitize: boolPtr(true)}
	pInherit := &model.Project{ID: "p-inherit", Name: "inherit", SensitiveRuleIDs: []string{}}
	for _, p := range []*model.Project{pOff, pOn, pInherit} {
		if err := st.SaveProject(p); err != nil {
			t.Fatalf("save project: %v", err)
		}
	}

	// Global defaults: nil switch -> true, nil rules -> nil (all default rules).
	p := ResolvePolicy(st, model.AppConfig{}, "")
	if !p.Enabled || p.RuleIDs != nil {
		t.Fatalf("default policy = %+v, want enabled=true rules=nil", p)
	}
	// Global switch off.
	if p := ResolvePolicy(st, model.AppConfig{SensitiveSanitize: boolPtr(false)}, ""); p.Enabled {
		t.Fatalf("global off not applied: %+v", p)
	}
	// Global custom rules and explicit empty rule list.
	if p := ResolvePolicy(st, model.AppConfig{SensitiveRuleIDs: []string{sensitive.RuleMobile}}, ""); len(p.RuleIDs) != 1 || p.RuleIDs[0] != sensitive.RuleMobile {
		t.Fatalf("global custom rules not applied: %+v", p)
	}
	emptyCfg := model.AppConfig{SensitiveRuleIDs: []string{}}
	emptyPolicy := ResolvePolicy(st, emptyCfg, "")
	if emptyPolicy.RuleIDs == nil || len(emptyPolicy.RuleIDs) != 0 {
		t.Fatalf("explicit empty global rules should be preserved: %#v", emptyPolicy.RuleIDs)
	}

	// Project override: switch and rules.
	p = ResolvePolicy(st, model.AppConfig{}, pOff.ID)
	if p.Enabled || len(p.RuleIDs) != 1 || p.RuleIDs[0] != sensitive.RuleIPAddress {
		t.Fatalf("project override not applied: %+v", p)
	}
	// Project switch overrides global off.
	p = ResolvePolicy(st, model.AppConfig{SensitiveSanitize: boolPtr(false)}, pOn.ID)
	if !p.Enabled {
		t.Fatalf("project on should override global off: %+v", p)
	}
	// Project without rules inherits global rule selection; project with only
	// empty rule list also inherits global rules.
	p = ResolvePolicy(st, model.AppConfig{SensitiveRuleIDs: []string{sensitive.RuleMobile}}, pOn.ID)
	if len(p.RuleIDs) != 1 || p.RuleIDs[0] != sensitive.RuleMobile {
		t.Fatalf("global rules not inherited: %+v", p)
	}
	p = ResolvePolicy(st, model.AppConfig{SensitiveRuleIDs: []string{sensitive.RuleMobile}}, pInherit.ID)
	if len(p.RuleIDs) != 1 || p.RuleIDs[0] != sensitive.RuleMobile {
		t.Fatalf("empty project rules should inherit global: %+v", p)
	}
	// Project with nil switch inherits the global switch.
	p = ResolvePolicy(st, model.AppConfig{SensitiveSanitize: boolPtr(false)}, pInherit.ID)
	if p.Enabled {
		t.Fatalf("project nil switch should inherit global off: %+v", p)
	}
	// Unknown project falls back to global.
	if p := ResolvePolicy(st, model.AppConfig{SensitiveSanitize: boolPtr(false)}, "missing"); p.Enabled {
		t.Fatalf("missing project should fall back: %+v", p)
	}
	if p := ResolvePolicy(nil, model.AppConfig{}, pOff.ID); !p.Enabled {
		t.Fatalf("nil store should use global: %+v", p)
	}

	// Returned rule slices are copies.
	cfg := model.AppConfig{SensitiveRuleIDs: []string{sensitive.RuleMobile}}
	p = ResolvePolicy(st, cfg, "")
	p.RuleIDs[0] = "mutated"
	if cfg.SensitiveRuleIDs[0] != sensitive.RuleMobile {
		t.Fatal("ResolvePolicy aliased config rule slice")
	}
	p = ResolvePolicy(st, model.AppConfig{}, pOff.ID)
	p.RuleIDs[0] = "mutated"
	saved, _ := st.GetProject(pOff.ID)
	if saved.SensitiveRuleIDs[0] != sensitive.RuleIPAddress {
		t.Fatal("ResolvePolicy aliased project rule slice")
	}
}

func TestConcurrentAliasAndResolve(t *testing.T) {
	st := newTestStore(t)
	assets := make([]model.Asset, 5)
	for i := range assets {
		assets[i] = sampleAsset()
		assets[i].ID = "asset-conc-" + string(rune('a'+i))
		assets[i].Host = "10.2.0." + string(rune('1'+i))
		assets[i].Username = "user" + string(rune('0'+i))
		saveAssets(t, st, assets[i])
	}
	g := New(st)
	want := make([]string, len(assets))
	for i := range assets {
		want[i], _, _ = g.AliasFor(assets[i])
	}
	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for i := range assets {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				h, _, _ := New(st).AliasFor(assets[i])
				if h != want[i] {
					errs <- "alias mismatch: " + h + " != " + want[i]
					return
				}
				got, err := g.Resolve(h)
				if err != nil || got.ID != assets[i].ID {
					errs <- "resolve failed: " + h
					return
				}
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}

func TestMaskTextHostSubstringOfAliasIdempotent(t *testing.T) {
	st := newTestStore(t)
	g := New(st)
	a := model.Asset{ID: "weird-host", Host: "host", Username: "u"}
	hostAlias, _, _ := g.AliasFor(a)
	if !strings.Contains(hostAlias, "host") {
		t.Skip("alias does not contain host substring")
	}
	out, stats := g.MaskText("connect host now", &a, sensitive.Policy{Enabled: true})
	if stats.AssetAliases != 1 || out != "connect "+hostAlias+" now" {
		t.Fatalf("unexpected first pass: %q stats=%+v", out, stats)
	}
	again, againStats := g.MaskText(out, &a, sensitive.Policy{Enabled: true})
	if again != out || againStats.Total() != 0 {
		t.Fatalf("second pass changed output: %q vs %q stats=%+v", again, out, againStats)
	}
}
