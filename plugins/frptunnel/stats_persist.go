package frptunnel

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const statsKeep = 14 * 24 * time.Hour
const maxStatsFileSize = 16 << 20

func statsFile() string { return filepath.Join(DataDir(), "stats", "calls.jsonl") }

// LoadPersisted reads the last 14 days of CallStat lines written by persistCall
// into the ring (called when the plugin applies, once per process). It reads
// the rotated calls.jsonl.1 first so a rotation does not lose the old half.
func (s *Stats) LoadPersisted() {
	files := []string{statsFile() + ".1", statsFile()}
	var all []string
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		all = append(all, strings.Split(string(b), "\n")...)
	}
	cutoff := time.Now().Add(-statsKeep)
	loaded := make([]CallStat, 0, 256)
	kept := make([]string, 0, 256)
	for _, line := range all {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var c CallStat
		if json.Unmarshal([]byte(line), &c) != nil || c.Time.Before(cutoff) {
			continue
		}
		loaded = append(loaded, c)
		kept = append(kept, line)
	}
	if len(kept) != len(all) {
		_ = os.WriteFile(statsFile(), []byte(strings.Join(kept, "\n")+"\n"), 0o600)
		_ = os.Remove(statsFile() + ".1")
	}
	if len(loaded) == 0 {
		return
	}
	sort.Slice(loaded, func(i, j int) bool { return loaded[i].Time.Before(loaded[j].Time) })
	s.mu.Lock()
	if s.max > 0 && len(loaded) > s.max {
		loaded = loaded[len(loaded)-s.max:]
	}
	if len(s.calls) == 0 {
		s.calls = loaded
		for _, c := range loaded {
			if c.ID > s.next {
				s.next = c.ID
			}
		}
	}
	s.mu.Unlock()
}

// persistCall appends one call line to the stats file (0600). Errors are
// irrelevant to the request path and are dropped.
func persistCall(c CallStat) {
	p := statsFile()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return
	}
	// bound the file: rotate one generation; a flood cannot fill the disk
	if fi, err := os.Stat(p); err == nil && fi.Size() > maxStatsFileSize {
		_ = os.Remove(p + ".1")
		_ = os.Rename(p, p+".1")
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	b, err := json.Marshal(c)
	if err != nil {
		return
	}
	_, _ = f.Write(append(b, '\n'))
}
