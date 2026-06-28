package subscription

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"kudzu/internal/config"
	"kudzu/internal/link"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type Manager struct {
	subs      []config.SubscriptionConfig
	cacheFile string
	client    *http.Client
	mu        sync.RWMutex
	links     []*link.ProxyLink
}

type Cache struct {
	FetchedAt time.Time `json:"fetched_at"`
	Links     []string  `json:"links"`
}

func New(subs []config.SubscriptionConfig, cacheFile string) *Manager {
	m := &Manager{
		subs:      subs,
		cacheFile: cacheFile,
		client:    &http.Client{Timeout: 30 * time.Second},
	}
	if err := m.loadCache(); err != nil {
		slog.Debug("no subscription cache loaded", "err", err)
	}
	return m
}

func (m *Manager) Current() []*link.ProxyLink {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*link.ProxyLink, len(m.links))
	copy(out, m.links)
	return out
}

func (m *Manager) Refresh(ctx context.Context) ([]*link.ProxyLink, error) {
	type result struct {
		links []*link.ProxyLink
		err   error
	}
	results := make([]result, len(m.subs))
	var wg sync.WaitGroup
	for i, sub := range m.subs {
		wg.Add(1)
		go func(i int, sub config.SubscriptionConfig) {
			defer wg.Done()
			links, err := m.fetchOne(ctx, sub)
			results[i] = result{links, err}
		}(i, sub)
	}
	wg.Wait()

	seen := make(map[string]bool)
	var merged []*link.ProxyLink
	var errs []string
	for i, r := range results {
		if r.err != nil {
			slog.Warn("subscription fetch failed", "name", m.subs[i].Name, "err", r.err)
			errs = append(errs, r.err.Error())
			continue
		}
		slog.Info("subscription fetched", "name", m.subs[i].Name, "count", len(r.links))
		for _, l := range r.links {
			key := fmt.Sprintf("%s:%s:%d:%s", l.Protocol, l.Host, l.Port, l.User)
			if !seen[key] {
				seen[key] = true
				merged = append(merged, l)
			}
		}
	}

	if len(merged) == 0 && len(errs) == len(m.subs) {
		return nil, fmt.Errorf("all subscriptions failed: %s", strings.Join(errs, "; "))
	}

	if len(merged) > 0 {
		if err := m.saveCache(merged); err != nil {
			slog.Warn("failed to save subscription cache", "err", err)
		}
		m.mu.Lock()
		m.links = merged
		m.mu.Unlock()
	}

	return merged, nil
}

func (m *Manager) fetchOne(ctx context.Context, sub config.SubscriptionConfig) ([]*link.ProxyLink, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sub.URL, nil)
	if err != nil {
		return nil, err
	}
	ua := sub.UserAgent
	if ua == "" {
		ua = "Mozilla/5.0 (compatible; kudzu/1.0)"
	}
	req.Header.Set("User-Agent", ua)

	resp, err := m.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, sub.URL)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	if err != nil {
		return nil, err
	}

	return m.decode(body), nil
}

func (m *Manager) decode(body []byte) []*link.ProxyLink {
	// Try base64-decode first (most common subscription format)
	if decoded, err := looseBase64(strings.TrimSpace(string(body))); err == nil {
		lines := splitLines(string(decoded))
		if links := link.ParseLinks(lines); len(links) > 0 {
			return links
		}
	}
	// Fall back to plain newline-separated links
	return link.ParseLinks(splitLines(string(body)))
}

func (m *Manager) loadCache() error {
	data, err := os.ReadFile(m.cacheFile)
	if err != nil {
		return err
	}
	var c Cache
	if err := json.Unmarshal(data, &c); err != nil {
		return err
	}
	links := link.ParseLinks(c.Links)
	m.mu.Lock()
	m.links = links
	m.mu.Unlock()
	slog.Info("loaded subscription cache", "count", len(links), "age", time.Since(c.FetchedAt).Round(time.Minute))
	return nil
}

func (m *Manager) saveCache(links []*link.ProxyLink) error {
	raws := make([]string, 0, len(links))
	for _, l := range links {
		// Store minimal URI for re-parsing on next startup
		raws = append(raws, fmt.Sprintf("%s://%s@%s:%d#%s", l.Protocol, l.User, l.Host, l.Port, l.Name))
	}
	c := Cache{FetchedAt: time.Now(), Links: raws}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := m.cacheFile + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, m.cacheFile)
}

func splitLines(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == '\r' })
}

func looseBase64(s string) ([]byte, error) {
	s = strings.NewReplacer("-", "+", "_", "/").Replace(s)
	if rem := len(s) % 4; rem != 0 {
		s += strings.Repeat("=", 4-rem)
	}
	return base64.StdEncoding.DecodeString(s)
}
