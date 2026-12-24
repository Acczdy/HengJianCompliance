package gateway

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	keyFileName   = "gateway.key"
	vaultFileName = "gateway_vault.json"
)

// gatewayFileMu serializes access to the key and vault files across all
// Gateway instances in this process (the asset service, agent manager and API
// each create their own instance against the same store directory).
var (
	gatewayFileMu sync.Mutex
	gatewayKeyMu  sync.Mutex
)

type vaultEntry struct {
	AssetID   string `json:"asset_id"`
	HostAlias string `json:"host_alias"`
	UserAlias string `json:"user_alias"`
	CredRef   string `json:"cred_ref"`
}

type vaultData struct {
	Version int                   `json:"version"`
	Assets  map[string]vaultEntry `json:"assets"`
}

func (g *Gateway) keyPath() string {
	if g == nil || g.st == nil {
		return ""
	}
	return filepath.Join(g.st.Dir(), keyFileName)
}

func (g *Gateway) vaultPath() string {
	if g == nil || g.st == nil {
		return ""
	}
	return filepath.Join(g.st.Dir(), vaultFileName)
}

// ensureKey loads or creates the local HMAC key (mode 0600). If the file
// cannot be read or written a deterministic in-process fallback is derived so
// callers still get stable aliases instead of panicking.
func (g *Gateway) ensureKey() []byte {
	gatewayKeyMu.Lock()
	defer gatewayKeyMu.Unlock()
	if g == nil {
		return nil
	}
	if len(g.key) > 0 {
		return g.key
	}
	path := g.keyPath()
	if path != "" {
		if b, err := os.ReadFile(path); err == nil {
			k := bytes.TrimSpace(b)
			if len(k) > 0 {
				_ = os.Chmod(path, 0o600)
				g.key = append([]byte(nil), k...)
				return g.key
			}
		}
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err == nil {
			enc := []byte(hex.EncodeToString(buf))
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err == nil {
				if f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); err == nil {
					_, _ = f.Write(enc)
					_ = f.Close()
					_ = os.Chmod(path, 0o600)
					g.key = append([]byte(nil), enc...)
					return g.key
				}
				// Another process may have created it concurrently.
				if b, err := os.ReadFile(path); err == nil {
					k := bytes.TrimSpace(b)
					if len(k) > 0 {
						g.key = append([]byte(nil), k...)
						return g.key
					}
				}
				// Overwrite an unusable/empty key file so subsequent instances
				// observe the same key.
				if err := os.WriteFile(path, enc, 0o600); err == nil {
					_ = os.Chmod(path, 0o600)
					g.key = append([]byte(nil), enc...)
					return g.key
				}
			}
			g.key = append([]byte(nil), enc...)
			return g.key
		}
	}
	dir := ""
	if g.st != nil {
		dir = g.st.Dir()
	}
	sum := sha256.Sum256([]byte("gateway-fallback:" + dir))
	g.key = sum[:]
	return g.key
}

// derive computes prefix + "-" + hex(HMAC-SHA256(key, purpose|assetID|value))[:n].
func (g *Gateway) derive(prefix, purpose, assetID, value string, n int) string {
	key := g.ensureKey()
	if len(key) == 0 {
		sum := sha256.Sum256([]byte("gateway-fallback"))
		key = sum[:]
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(purpose))
	mac.Write([]byte{0})
	mac.Write([]byte(assetID))
	mac.Write([]byte{0})
	mac.Write([]byte(value))
	sum := hex.EncodeToString(mac.Sum(nil))
	if n > len(sum) {
		n = len(sum)
	}
	return prefix + "-" + sum[:n]
}

func readVault(path string) vaultData {
	v := vaultData{Version: 1, Assets: map[string]vaultEntry{}}
	if path == "" {
		return v
	}
	b, err := os.ReadFile(path)
	if err != nil || len(bytes.TrimSpace(b)) == 0 {
		return v
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return vaultData{Version: 1, Assets: map[string]vaultEntry{}}
	}
	if v.Assets == nil {
		v.Assets = map[string]vaultEntry{}
	}
	if v.Version == 0 {
		v.Version = 1
	}
	return v
}

func writeVault(path string, v vaultData) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (g *Gateway) persistVaultEntry(assetID string, entry vaultEntry) {
	if assetID == "" || g == nil || g.st == nil {
		return
	}
	path := g.vaultPath()
	if path == "" {
		return
	}
	gatewayFileMu.Lock()
	defer gatewayFileMu.Unlock()
	v := readVault(path)
	if old, ok := v.Assets[assetID]; ok && old == entry {
		return
	}
	v.Assets[assetID] = entry
	_ = writeVault(path, v)
}

func (g *Gateway) lookupAssetID(ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" || g == nil || g.st == nil {
		return ""
	}
	path := g.vaultPath()
	if path == "" {
		return ""
	}
	gatewayFileMu.Lock()
	v := readVault(path)
	gatewayFileMu.Unlock()
	for id, e := range v.Assets {
		if ref == e.HostAlias || ref == e.UserAlias || ref == e.CredRef {
			if e.AssetID != "" {
				return e.AssetID
			}
			return id
		}
	}
	return ""
}
