package frptunnel

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// KeyLimit is a key's quota: per window.
type KeyLimit struct {
	Window      string  `json:"window,omitempty"` // day | month | total
	MaxRequests int     `json:"maxRequests,omitempty"`
	MaxTokens   int     `json:"maxTokens,omitempty"`
	MaxCostUSD  float64 `json:"maxCostUSD,omitempty"`
}

// KeyUsed is what a key has used in the current window.
type KeyUsed struct {
	Date     string  `json:"date,omitempty"`
	Requests int     `json:"requests,omitempty"`
	Tokens   int     `json:"tokens,omitempty"`
	CostUSD  float64 `json:"costUSD,omitempty"`
}

// Key is one of the plugin's own API keys: not a magpie gateway key.
type Key struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	SecretHash     string   `json:"secretHash"`
	Enabled        bool     `json:"enabled"`
	Models         []string `json:"models"`
	Limit          KeyLimit `json:"limit"`
	MaxConcurrency int      `json:"maxConcurrency"`
	ExpiresAt      string   `json:"expiresAt,omitempty"`
	Used           KeyUsed  `json:"used"`
}

type keysFile struct {
	Schema int   `json:"schema"`
	Keys   []Key `json:"keys"`
}

var keysMu sync.Mutex

func LoadKeys() ([]Key, error) {
	keysMu.Lock()
	defer keysMu.Unlock()
	return loadKeysLocked()
}

func loadKeysLocked() ([]Key, error) {
	b, err := os.ReadFile(KeysPath())
	if os.IsNotExist(err) {
		return []Key{}, nil
	}
	if err != nil {
		return nil, err
	}
	var f keysFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	return f.Keys, nil
}

func saveKeys(keys []Key) error {
	b, err := json.MarshalIndent(keysFile{Schema: 1, Keys: keys}, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(KeysPath(), b, 0o600)
}

func newSecret() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "sk-frp-" + hex.EncodeToString(b), nil
}

func newKeyID() (string, error) {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "k_" + hex.EncodeToString(b), nil
}

func hashSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// AddKey makes a key; the plaintext secret is returned once and never stored.
func AddKey(name string, models []string, limit KeyLimit, maxConcurrency int) (Key, string, error) {
	keysMu.Lock()
	defer keysMu.Unlock()
	keys, err := loadKeysLocked()
	if err != nil {
		return Key{}, "", err
	}
	id, err := newKeyID()
	if err != nil {
		return Key{}, "", err
	}
	secret, err := newSecret()
	if err != nil {
		return Key{}, "", err
	}
	if name == "" {
		name = "key"
	}
	if limit.Window == "" {
		limit.Window = "day"
	}
	if limit.Window != "day" && limit.Window != "month" && limit.Window != "total" {
		return Key{}, "", fmt.Errorf("limit.window must be day, month or total")
	}
	if maxConcurrency < 0 {
		return Key{}, "", fmt.Errorf("maxConcurrency must be >= 0")
	}
	k := Key{ID: id, Name: name, SecretHash: hashSecret(secret), Enabled: true,
		Models: append([]string{}, models...), Limit: limit, MaxConcurrency: maxConcurrency}
	keys = append(keys, k)
	if err := saveKeys(keys); err != nil {
		return Key{}, "", err
	}
	return k, secret, nil
}

// FindKeyBySecret returns the key for a plaintext secret, if any.
func FindKeyBySecret(secret string) (Key, bool) {
	if secret == "" {
		return Key{}, false
	}
	h := hashSecret(secret)
	keys, err := LoadKeys()
	if err != nil {
		return Key{}, false
	}
	for _, k := range keys {
		if len(k.SecretHash) == len(h) && subtle.ConstantTimeCompare([]byte(k.SecretHash), []byte(h)) == 1 {
			return k, true
		}
	}
	return Key{}, false
}

// UpdateKey applies fn to the key with id (under the lock).
func UpdateKey(id string, fn func(*Key)) error {
	keysMu.Lock()
	defer keysMu.Unlock()
	keys, err := loadKeysLocked()
	if err != nil {
		return err
	}
	for i := range keys {
		if keys[i].ID == id {
			fn(&keys[i])
			return saveKeys(keys)
		}
	}
	return fmt.Errorf("key not found")
}

// DeleteKey removes a key.
func DeleteKey(id string) error {
	keysMu.Lock()
	defer keysMu.Unlock()
	keys, err := loadKeysLocked()
	if err != nil {
		return err
	}
	for i := range keys {
		if keys[i].ID == id {
			keys = append(keys[:i], keys[i+1:]...)
			return saveKeys(keys)
		}
	}
	return fmt.Errorf("key not found")
}

// KeyLimitExceeded returns a message when the key's used counters have
// reached a limit in the current window; "" when not.
func KeyLimitExceeded(k *Key) string {
	normalizeUsed(k)
	if k.Limit.MaxRequests > 0 && k.Used.Requests >= k.Limit.MaxRequests {
		return "request limit reached"
	}
	if k.Limit.MaxTokens > 0 && k.Used.Tokens >= k.Limit.MaxTokens {
		return "token limit reached"
	}
	if k.Limit.MaxCostUSD > 0 && k.Used.CostUSD >= k.Limit.MaxCostUSD {
		return "cost limit reached"
	}
	return ""
}

// normalizeUsed resets the counters when the window has rolled.
func normalizeUsed(k *Key) {
	now := time.Now()
	want := ""
	switch k.Limit.Window {
	case "month":
		want = now.Format("2006-01")
	case "total":
		return
	default:
		want = now.Format("2006-01-02")
	}
	if k.Used.Date != want {
		k.Used = KeyUsed{Date: want}
	}
}

// RecordUsage adds a finished request's tokens/cost to a key's used row.
func RecordUsage(id string, tokens int, cost float64) {
	_ = UpdateKey(id, func(k *Key) {
		normalizeUsed(k)
		k.Used.Requests++
		k.Used.Tokens += tokens
		k.Used.CostUSD += cost
	})
}

// ModelAllowed reports whether a key's models list lets a model id in.
func ModelAllowed(models []string, model string) bool {
	for _, p := range models {
		if p == "*" || p == model {
			return true
		}
		if strings.HasSuffix(p, "/*") && strings.HasPrefix(model, strings.TrimSuffix(p, "*")) {
			return true
		}
	}
	return false
}

// KeyExpired is true when the key has an expiresAt in the past.
func KeyExpired(k Key) bool {
	if k.ExpiresAt == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, k.ExpiresAt)
	return err == nil && time.Now().After(t)
}

// KeyViews returns keys with their secret hash left out (for the page).
func KeyViews() []map[string]any {
	keys, _ := LoadKeys()
	out := make([]map[string]any, 0, len(keys))
	for _, k := range keys {
		out = append(out, map[string]any{
			"id": k.ID, "name": k.Name, "enabled": k.Enabled, "models": k.Models,
			"limit": k.Limit, "maxConcurrency": k.MaxConcurrency,
			"expiresAt": k.ExpiresAt, "used": k.Used,
		})
	}
	return out
}

// HashSecret exposes the hash function for tests.
func HashSecret(s string) string { return hashSecret(s) }

var errNoKey = errors.New("no such key")
