package frptunnel

import (
	"os"
	"testing"
	"time"
)

func TestStatsPersistRoundtrip(t *testing.T) {
	sandboxT(t)
	old := defaultStats
	defaultStats = &Stats{max: 5000, persist: true}
	t.Cleanup(func() { defaultStats = old })
	defaultStats.Add(CallStat{Time: time.Now(), Status: 200, Path: "/v1/models", LatencyMS: 5})
	if _, err := os.Stat(statsFile()); err != nil {
		t.Fatalf("stats file not written: %v", err)
	}
	// a new process's ring reads it back
	second := &Stats{max: 5000, persist: true}
	second.LoadPersisted()
	if second.Len() != 1 {
		t.Fatalf("loaded %d, want 1", second.Len())
	}
}
