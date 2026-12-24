package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"data-security-assessor/internal/model"
)

// encryptedPrefix marks secrets encrypted with the local AES-256-GCM key.
// Plain values without the prefix are treated as legacy values and migrated on
// startup / next save.
const encryptedPrefix = "enc:v1:"

func (s *Store) masterKeyPath() string { return filepath.Join(s.dir, "master.key") }

// masterKey returns the 32-byte local encryption key. HENGJIAN_MASTER_KEY can
// inject a base64-encoded key (for external secret managers); otherwise a
// random key is generated once at data/master.key with mode 0600.
func (s *Store) masterKey() ([]byte, error) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	if len(s.masterKeyBytes) == 32 {
		return s.masterKeyBytes, nil
	}
	if env := strings.TrimSpace(os.Getenv("HENGJIAN_MASTER_KEY")); env != "" {
		key, err := decodeMasterKey(env)
		if err != nil {
			return nil, fmt.Errorf("HENGJIAN_MASTER_KEY 无效: %w", err)
		}
		s.masterKeyBytes = key
		return key, nil
	}
	raw, err := os.ReadFile(s.masterKeyPath())
	if err == nil {
		key, derr := decodeMasterKey(strings.TrimSpace(string(raw)))
		if derr != nil {
			// Also accept a raw 32-byte key file.
			if len(raw) == 32 {
				key = append([]byte(nil), raw...)
				derr = nil
			}
		}
		if derr != nil {
			return nil, fmt.Errorf("读取主密钥失败: %w", derr)
		}
		s.masterKeyBytes = key
		return key, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("读取主密钥失败: %w", err)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("生成主密钥失败: %w", err)
	}
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(s.masterKeyPath(), []byte(base64.RawStdEncoding.EncodeToString(key)), 0o600); err != nil {
		return nil, fmt.Errorf("保存主密钥失败: %w", err)
	}
	s.masterKeyBytes = key
	return key, nil
}

func decodeMasterKey(text string) ([]byte, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil, errors.New("空密钥")
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(text); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	if len(text) == 32 {
		return []byte(text), nil
	}
	return nil, errors.New("密钥长度必须为 32 字节")
}

func (s *Store) encryptSecret(plain string) (string, error) {
	if plain == "" || strings.HasPrefix(plain, encryptedPrefix) {
		return plain, nil
	}
	key, err := s.masterKey()
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nil, nonce, []byte(plain), nil)
	return encryptedPrefix + base64.RawStdEncoding.EncodeToString(append(nonce, ct...)), nil
}

func (s *Store) decryptSecret(val string) (string, error) {
	if val == "" || !strings.HasPrefix(val, encryptedPrefix) {
		return val, nil
	}
	key, err := s.masterKey()
	if err != nil {
		return "", err
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(val, encryptedPrefix))
	if err != nil {
		return "", fmt.Errorf("密文格式错误")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", fmt.Errorf("密文长度错误")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	if err != nil {
		return "", fmt.Errorf("无法解密敏感配置，请确认 master.key 或 HENGJIAN_MASTER_KEY 未被修改")
	}
	return string(plain), nil
}

func isEncryptedSecret(val string) bool {
	return strings.HasPrefix(val, encryptedPrefix)
}

func (s *Store) configForDisk(cfg model.AppConfig) (model.AppConfig, error) {
	out := cfg
	out.Providers = make([]model.ProviderConfig, len(cfg.Providers))
	copy(out.Providers, cfg.Providers)
	for i := range out.Providers {
		if out.Providers[i].APIKey == "" {
			continue
		}
		enc, err := s.encryptSecret(out.Providers[i].APIKey)
		if err != nil {
			return out, err
		}
		out.Providers[i].APIKey = enc
	}
	return out, nil
}

func (s *Store) decryptConfig(cfg *model.AppConfig) error {
	for i := range cfg.Providers {
		if cfg.Providers[i].APIKey == "" {
			continue
		}
		plain, err := s.decryptSecret(cfg.Providers[i].APIKey)
		if err != nil {
			return err
		}
		cfg.Providers[i].APIKey = plain
	}
	return nil
}

func (s *Store) encryptAssetForDisk(a model.Asset) (model.Asset, error) {
	out := a
	var err error
	if out.Password, err = s.encryptSecret(a.Password); err != nil {
		return out, err
	}
	if out.PrivateKey, err = s.encryptSecret(a.PrivateKey); err != nil {
		return out, err
	}
	if out.Passphrase, err = s.encryptSecret(a.Passphrase); err != nil {
		return out, err
	}
	return out, nil
}

func (s *Store) decryptAsset(a *model.Asset) error {
	var err error
	if a.Password, err = s.decryptSecret(a.Password); err != nil {
		return err
	}
	if a.PrivateKey, err = s.decryptSecret(a.PrivateKey); err != nil {
		return err
	}
	if a.Passphrase, err = s.decryptSecret(a.Passphrase); err != nil {
		return err
	}
	return nil
}

// migrateSecrets encrypts legacy plaintext model API keys and asset
// credentials in place on startup. Already encrypted values are untouched.
func (s *Store) migrateSecrets() error {
	var cfg model.AppConfig
	if err := readJSON(s.configPath(), &cfg); err == nil && len(cfg.Providers) > 0 {
		needs := false
		for _, p := range cfg.Providers {
			if p.APIKey != "" && !isEncryptedSecret(p.APIKey) {
				needs = true
				break
			}
		}
		if needs {
			encrypted, err := s.configForDisk(cfg)
			if err != nil {
				return err
			}
			if err := writeJSON(s.configPath(), encrypted); err != nil {
				return err
			}
		}
	}
	var assets []model.Asset
	if err := readJSON(s.assetsPath(), &assets); err == nil && len(assets) > 0 {
		needs := false
		for _, a := range assets {
			for _, v := range []string{a.Password, a.PrivateKey, a.Passphrase} {
				if v != "" && !isEncryptedSecret(v) {
					needs = true
					break
				}
			}
			if needs {
				break
			}
		}
		if needs {
			out := make([]model.Asset, len(assets))
			for i := range assets {
				enc, err := s.encryptAssetForDisk(assets[i])
				if err != nil {
					return err
				}
				out[i] = enc
			}
			if err := writeJSON(s.assetsPath(), out); err != nil {
				return err
			}
		}
	}
	return nil
}
