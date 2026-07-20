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
	subs       []config.SubscriptionConfig
	cacheFile  string
	client     *http.Client
	mu         sync.RWMutex
	links      []*link.ProxyLink
	extraLinks []*link.ProxyLink // from config.Links, always included
}

type Cache struct {
	FetchedAt time.Time `json:"fetched_at"`
	Links     []string  `json:"links"`
}

func New(subs []config.SubscriptionConfig, cacheFile string, links []string) *Manager {
	m := &Manager{
		subs:       subs,
		cacheFile:  cacheFile,
		client:     &http.Client{Timeout: 30 * time.Second},
		extraLinks: link.ParseLinks(links),
	}
	m.links = m.extraLinks
	if err := m.loadCache(); err != nil {
		slog.Debug("no subscription cache loaded", "err", err)
	}
	return m
}

func (m *Manager) Current() []*link.ProxyLink {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return mergeWithExtra(m.extraLinks, m.links)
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
			key := linkKey(l)
			if !seen[key] {
				seen[key] = true
				merged = append(merged, l)
			}
		}
	}

	if len(merged) == 0 && len(errs) == len(m.subs) && len(m.subs) > 0 {
		return nil, fmt.Errorf("all subscriptions failed: %s", strings.Join(errs, "; "))
	}

	combined := mergeWithExtra(m.extraLinks, merged)

	if len(merged) > 0 {
		if err := m.saveCache(merged); err != nil {
			slog.Warn("failed to save subscription cache", "err", err)
		}
		m.mu.Lock()
		m.links = merged
		m.mu.Unlock()
	}

	return combined, nil
}

// mergeWithExtra prepends extra links to base, deduplicating by linkKey.
// Extra links take precedence (appear first, duplicates in base are dropped).
func mergeWithExtra(extra, base []*link.ProxyLink) []*link.ProxyLink {
	if len(extra) == 0 {
		out := make([]*link.ProxyLink, len(base))
		copy(out, base)
		return out
	}
	seen := make(map[string]bool, len(extra))
	out := make([]*link.ProxyLink, 0, len(extra)+len(base))
	for _, l := range extra {
		k := linkKey(l)
		if !seen[k] {
			seen[k] = true
			out = append(out, l)
		}
	}
	for _, l := range base {
		k := linkKey(l)
		if !seen[k] {
			seen[k] = true
			out = append(out, l)
		}
	}
	return out
}

func linkKey(l *link.ProxyLink) string {
	return fmt.Sprintf("%s:%s:%d:%s", l.Protocol, l.Host, l.Port, l.User)
}

func (m *Manager) fetchOne(ctx context.Context, sub config.SubscriptionConfig) ([]*link.ProxyLink, error) {
	links, err := FetchLinks(ctx, m.client, sub)
	if err != nil {
		return nil, err
	}
	if sub.Filter != nil {
		kept := links[:0:0]
		for _, l := range links {
			if sub.Filter.Match(l) {
				kept = append(kept, l)
			}
		}
		if dropped := len(links) - len(kept); dropped > 0 {
			slog.Info("subscription links filtered", "name", sub.Name, "kept", len(kept), "dropped", dropped)
		}
		links = kept
	}
	return links, nil
}

// FetchLinks performs the HTTP GET for a subscription and decodes the body into
// proxy links. It does not apply the subscription's filter or touch any cache,
// so callers (e.g. the interactive `use` TUI) see the full, unfiltered list.
func FetchLinks(ctx context.Context, client *http.Client, sub config.SubscriptionConfig) ([]*link.ProxyLink, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sub.URL, nil)
	if err != nil {
		return nil, err
	}
	ua := sub.UserAgent
	if ua == "" {
		ua = "Mozilla/5.0"
	}
	req.Header.Set("User-Agent", ua)
	for k, v := range sub.Headers {
		req.Header.Set(k, v)
	}

	resp, err := client.Do(req)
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

	return decode(body), nil
}

func decode(body []byte) []*link.ProxyLink {
	if decoded, err := looseBase64(strings.TrimSpace(string(body))); err == nil {
		lines := splitLines(string(decoded))
		if links := link.ParseLinks(lines); len(links) > 0 {
			return links
		}
	}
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
		raws = append(raws, l.Raw)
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
