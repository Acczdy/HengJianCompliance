package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"data-security-assessor/internal/model"
)

func TestSecretsEncryptedAtRest(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := model.AppConfig{
		ActiveProviderID: "p1",
		Providers:        []model.ProviderConfig{{ID: "p1", Name: "demo", Model: "gpt", APIKey: "sk-super-secret-123"}},
	}
	if err := st.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	rawCfg, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawCfg), "sk-super-secret-123") {
		t.Fatalf("config API key stored in plaintext: %s", rawCfg)
	}
	if !strings.Contains(string(rawCfg), encryptedPrefix) {
		t.Fatalf("config API key not encrypted: %s", rawCfg)
	}
	gotCfg, err := st.GetConfig()
	if err != nil {
		t.Fatal(err)
	}
	if gotCfg.Providers[0].APIKey != "sk-super-secret-123" {
		t.Fatalf("decrypted API key = %q", gotCfg.Providers[0].APIKey)
	}
	if _, err := os.Stat(filepath.Join(dir, "master.key")); err != nil {
		t.Fatalf("master.key missing: %v", err)
	}

	asset := &model.Asset{
		ProjectID: "p1", Name: "host", Host: "10.0.0.1", Port: 22, OS: "linux",
		Username: "root", Password: "AssetPass!", PrivateKey: "PRIVATEKEYDATA", Passphrase: "KeyPass!",
	}
	if err := st.SaveAsset(asset); err != nil {
		t.Fatal(err)
	}
	rawAssets, err := os.ReadFile(filepath.Join(dir, "assets.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"AssetPass!", "PRIVATEKEYDATA", "KeyPass!"} {
		if strings.Contains(string(rawAssets), secret) {
			t.Fatalf("asset secret %q stored in plaintext: %s", secret, rawAssets)
		}
	}
	gotAsset, err := st.GetAsset(asset.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotAsset.Password != "AssetPass!" || gotAsset.PrivateKey != "PRIVATEKEYDATA" || gotAsset.Passphrase != "KeyPass!" {
		t.Fatalf("decrypted asset wrong: %+v", gotAsset)
	}
	list, err := st.ListAssets()
	if err != nil || len(list) != 1 || list[0].Password != "AssetPass!" {
		t.Fatalf("ListAssets decrypt wrong: %+v err=%v", list, err)
	}

	// Reopening the store reads encrypted data correctly.
	st2, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg2, err := st2.GetConfig(); err != nil || cfg2.Providers[0].APIKey != "sk-super-secret-123" {
		t.Fatalf("reopened config wrong: %+v err=%v", cfg2, err)
	}
	if a2, err := st2.GetAsset(asset.ID); err != nil || a2.Password != "AssetPass!" {
		t.Fatalf("reopened asset wrong: %+v err=%v", a2, err)
	}
}

func TestLegacyPlaintextSecretsMigratedOnStartup(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	legacyCfg := `{"active_provider_id":"p1","providers":[{"id":"p1","name":"legacy","model":"m","api_key":"legacy-key-999"}]}`
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(legacyCfg), 0o644); err != nil {
		t.Fatal(err)
	}
	legacyAssets := []model.Asset{{ID: "asset-1", ProjectID: "p1", Name: "legacy", Host: "10.0.0.2", Port: 22, OS: "linux", Password: "LegacyPass!", Username: "root"}}
	b, _ := json.Marshal(legacyAssets)
	if err := os.WriteFile(filepath.Join(dir, "assets.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	rawCfg, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	rawAssets, _ := os.ReadFile(filepath.Join(dir, "assets.json"))
	if strings.Contains(string(rawCfg), "legacy-key-999") || strings.Contains(string(rawAssets), "LegacyPass!") {
		t.Fatalf("legacy plaintext not migrated: cfg=%s assets=%s", rawCfg, rawAssets)
	}
	cfg, err := st.GetConfig()
	if err != nil || cfg.Providers[0].APIKey != "legacy-key-999" {
		t.Fatalf("migrated config decrypt wrong: %+v err=%v", cfg, err)
	}
	a, err := st.GetAsset("asset-1")
	if err != nil || a.Password != "LegacyPass!" {
		t.Fatalf("migrated asset decrypt wrong: %+v err=%v", a, err)
	}
}
