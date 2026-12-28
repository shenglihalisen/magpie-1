package wbguard

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const stateVersion = 1

// state is the on-disk truth.  Nothing that matters lives only in a map:
// after a restart the same decisions are recomputed from these facts.
type state struct {
	Version      int                       `json:"version"`
	UpdatedAt    time.Time                 `json:"updatedAt"`
	Health       map[string]*Health        `json:"health"`
	Cooldowns    map[string]*Cooldown      `json:"cooldowns"`
	ModelBlocks  map[string]*ModelBlock    `json:"modelBlocks"`
	Breakers     map[string]*Breaker       `json:"breakers"`
	Restrictions map[string]*restrictScope `json:"restrictions"`
	Egress       map[string]*EgressBinding `json:"egress"`
	EgressDown   map[string]time.Time      `json:"egressDown,omitempty"`
	Identities   map[string]*AccountID     `json:"identities"`
	IdentitySalt string                    `json:"identitySalt,omitempty"`
	AuthLast     map[string]time.Time      `json:"authLast"`
	// SoftCounts and FailCounts belong to the account, not to one model:
	// a success on any model is evidence that the account is alive and
	// resets its streak.  The per-model cooldown still decides which model
	// is rested.
	SoftCounts map[string]int `json:"softCounts,omitempty"`
	FailCounts map[string]int `json:"failCounts,omitempty"`
	AuthFails  map[string]int `json:"authFails,omitempty"`
}

type Cooldown struct {
	Until     time.Time `json:"until"`
	LastSeen  time.Time `json:"lastSeen"`
	Outcome   Outcome   `json:"outcome"`
	Reason    string    `json:"reason,omitempty"`
	SoftCount int       `json:"softCount,omitempty"`
	FailCount int       `json:"failCount,omitempty"`
}

type ModelBlock struct {
	Until     time.Time `json:"until,omitempty"`
	Permanent bool      `json:"permanent,omitempty"`
	Strikes   int       `json:"strikes,omitempty"`
	Reason    string    `json:"reason,omitempty"`
}

type Breaker struct {
	Failures   int       `json:"failures"`
	Trips      int       `json:"trips"`
	OpenUntil  time.Time `json:"openUntil"`
	LastFailAt time.Time `json:"lastFailAt"`
}

type restrictEvent struct {
	UID string    `json:"uid"`
	At  time.Time `json:"at"`
}

type restrictScope struct {
	Realm       string          `json:"realm"`
	Egress      string          `json:"egress"`
	PoolUIDs    []string        `json:"poolUIDs,omitempty"`
	Events      []restrictEvent `json:"events,omitempty"`
	HoldUntil   time.Time       `json:"holdUntil,omitempty"`
	PauseUntil  time.Time       `json:"pauseUntil,omitempty"`
	Streak      int             `json:"streak,omitempty"`
	LastTrigger time.Time       `json:"lastTrigger,omitempty"`
	WAFEvents   []restrictEvent `json:"wafEvents,omitempty"`
	WAFUntil    time.Time       `json:"wafUntil,omitempty"`
}

type EgressBinding struct {
	UID         string    `json:"uid"`
	Realm       string    `json:"realm"`
	URL         string    `json:"url"`
	IP          string    `json:"ip,omitempty"`
	Server      string    `json:"server,omitempty"`
	BoundAt     time.Time `json:"boundAt"`
	IPSeenAt    time.Time `json:"ipSeenAt,omitempty"`
	DuplicateIP bool      `json:"duplicateIP,omitempty"`
	SameServer  bool      `json:"sameServer,omitempty"`
	IPChanged   bool      `json:"ipChanged,omitempty"`
}

type AccountID struct {
	UID             string            `json:"uid"`
	Realm           string            `json:"realm"`
	LastSeen        time.Time         `json:"lastSeen"`
	Recent          []string          `json:"recent,omitempty"` // last three conversation ids
	LastConv        string            `json:"lastConversation,omitempty"`
	ConversationIDs map[string]string `json:"conversationIds,omitempty"`
}

func newState() state {
	return state{
		Version:      stateVersion,
		Health:       map[string]*Health{},
		Cooldowns:    map[string]*Cooldown{},
		ModelBlocks:  map[string]*ModelBlock{},
		Breakers:     map[string]*Breaker{},
		Restrictions: map[string]*restrictScope{},
		Egress:       map[string]*EgressBinding{},
		EgressDown:   map[string]time.Time{},
		Identities:   map[string]*AccountID{},
		AuthLast:     map[string]time.Time{},
		SoftCounts:   map[string]int{},
		FailCounts:   map[string]int{},
		AuthFails:    map[string]int{},
	}
}

func normalizeState(s *state) {
	if s.Version == 0 {
		s.Version = stateVersion
	}
	if s.Health == nil {
		s.Health = map[string]*Health{}
	}
	if s.Cooldowns == nil {
		s.Cooldowns = map[string]*Cooldown{}
	}
	if s.ModelBlocks == nil {
		s.ModelBlocks = map[string]*ModelBlock{}
	}
	if s.Breakers == nil {
		s.Breakers = map[string]*Breaker{}
	}
	if s.Restrictions == nil {
		s.Restrictions = map[string]*restrictScope{}
	}
	if s.Egress == nil {
		s.Egress = map[string]*EgressBinding{}
	}
	if s.EgressDown == nil {
		s.EgressDown = map[string]time.Time{}
	}
	if s.Identities == nil {
		s.Identities = map[string]*AccountID{}
	}
	if s.AuthLast == nil {
		s.AuthLast = map[string]time.Time{}
	}
	if s.SoftCounts == nil {
		s.SoftCounts = map[string]int{}
	}
	if s.FailCounts == nil {
		s.FailCounts = map[string]int{}
	}
	if s.AuthFails == nil {
		s.AuthFails = map[string]int{}
	}
}

// loadState reads path.  A missing file is an empty state.  A corrupt
// file is an error, never silently replaced: conclusive quarantine facts
// must not vanish because a disk write was torn.
func loadState(path string) (state, error) {
	if path == "" {
		return newState(), nil
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return newState(), nil
	}
	if err != nil {
		return state{}, fmt.Errorf("wbguard: read %s: %w", path, err)
	}
	var s state
	if err := json.Unmarshal(b, &s); err != nil {
		return state{}, fmt.Errorf("wbguard: %s is corrupt: %w", path, err)
	}
	normalizeState(&s)
	return s, nil
}

func writeAtomic(path string, b []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".workbuddy-health-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	// Windows can refuse a rename while a scanner has the old file open.
	var last error
	for i := 0; i < 8; i++ {
		if err := os.Rename(tmp, path); err == nil {
			ok = true
			return nil
		} else {
			last = err
			time.Sleep(time.Duration(5*(i+1)) * time.Millisecond)
		}
	}
	return last
}

func (g *Guard) persistLocked() error {
	if g.path == "" {
		return nil
	}
	g.st.Version = stateVersion
	g.st.UpdatedAt = g.now()
	b, err := json.MarshalIndent(&g.st, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if err := writeAtomic(g.path, b); err != nil {
		g.lastPersistErr = err
		return fmt.Errorf("wbguard: persist %s: %w", g.path, err)
	}
	g.lastPersistErr = nil
	return nil
}
