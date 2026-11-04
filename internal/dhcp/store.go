package dhcp

import (
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"sync"
	"time"

	"kudzu/internal/fsutil"
)

// saveDebounce coalesces bursts of lease changes into one disk write.
const saveDebounce = 2 * time.Second

type leaseFile struct {
	SavedAt time.Time `json:"saved_at"`
	Leases  []Lease   `json:"leases"`
}

// store persists a pool's leases to a single 0600 JSON file.
type store struct {
	path string
	pool *Pool

	mu    sync.Mutex
	timer *time.Timer
}

func newStore(path string, pool *Pool) *store { return &store{path: path, pool: pool} }

// load restores leases into the pool. A missing file is not an error.
func (s *store) load() error {
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var f leaseFile
	if err := json.Unmarshal(data, &f); err != nil {
		return err
	}
	s.pool.Restore(f.Leases)
	slog.Info("loaded dhcp leases", "count", len(s.pool.Leases()), "file", s.path)
	return nil
}

// markDirty schedules a debounced save.
func (s *store) markDirty() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.timer != nil {
		return
	}
	s.timer = time.AfterFunc(saveDebounce, func() {
		s.mu.Lock()
		s.timer = nil
		s.mu.Unlock()
		if err := s.save(); err != nil {
			slog.Warn("saving dhcp leases failed", "err", err)
		}
	})
}

// save writes the current leases immediately.
func (s *store) save() error {
	data, err := json.MarshalIndent(leaseFile{SavedAt: time.Now(), Leases: s.pool.Leases()}, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(s.path, data, 0o600)
}

// flush cancels a pending debounced save and writes now (used on shutdown).
func (s *store) flush() {
	s.mu.Lock()
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	s.mu.Unlock()
	if err := s.save(); err != nil {
		slog.Warn("saving dhcp leases failed", "err", err)
	}
}
