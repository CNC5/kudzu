package subscription

import (
	"encoding/json"
	"log/slog"
	"os"
	"sync"
	"time"

	"kudzu/internal/fsutil"
)

// Store is the subscription cache file: every pool's last fetched links, so
// the cores can start without network. It is written atomically (0600) on
// each save.
type Store struct {
	path  string
	mu    sync.Mutex
	pools map[string]PoolCache
}

// PoolCache is one pool's cached links.
type PoolCache struct {
	FetchedAt time.Time `json:"fetched_at"`
	Links     []string  `json:"links"`
}

type storeFile struct {
	Pools map[string]PoolCache `json:"pools"`
}

// OpenStore loads the cache at path. A missing, unreadable or old-format file
// starts empty: the next refresh rewrites it.
func OpenStore(path string) *Store {
	s := &Store{path: path, pools: map[string]PoolCache{}}
	data, err := os.ReadFile(path)
	if err != nil {
		slog.Debug("no subscription cache loaded", "err", err)
		return s
	}
	var f storeFile
	if err := json.Unmarshal(data, &f); err != nil || f.Pools == nil {
		slog.Info("ignoring subscription cache in an old or unreadable format; it is rewritten on the next refresh", "path", path)
		return s
	}
	s.pools = f.Pools
	return s
}

// Links returns pool's cached links.
func (s *Store) Links(pool string) ([]string, time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.pools[pool]
	return c.Links, c.FetchedAt, ok
}

// Save records pool's links and rewrites the file.
func (s *Store) Save(pool string, links []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pools[pool] = PoolCache{FetchedAt: time.Now(), Links: links}
	data, err := json.MarshalIndent(storeFile{Pools: s.pools}, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(s.path, data, 0o600)
}

// Retain drops every pool not in keep, so a renamed or removed pool's links
// do not linger in the file.
func (s *Store) Retain(keep map[string]bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for p := range s.pools {
		if !keep[p] {
			delete(s.pools, p)
		}
	}
}
