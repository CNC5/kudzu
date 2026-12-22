package subscription

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"kudzu/internal/config"
	"kudzu/internal/filter"
	"kudzu/internal/link"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Parser turns link lines into links: the core catalog, whose CoreConfigs
// declare the link schemes.
type Parser interface {
	ParseLinks(lines []string) []*link.ProxyLink
}

// Manager holds one pool's links: its subscriptions' (fetched, filtered,
// cached) and its standalone ones.
type Manager struct {
	pool       string
	subs       []config.SubscriptionConfig
	filter     *filter.Filter
	store      *Store
	client     *http.Client
	parser     Parser
	mu         sync.RWMutex
	links      []*link.ProxyLink
	extraLinks []*link.ProxyLink // the pool's standalone links, always included
}

// New returns the manager for pool, seeded from its cached links in store.
// filter (nil for none) applies to subscription links after each
// subscription's own filter. p parses its links, the cached ones too.
func New(pool string, subs []config.SubscriptionConfig, links []string, f *filter.Filter, store *Store, p Parser) *Manager {
	m := &Manager{
		pool:       pool,
		subs:       subs,
		filter:     f,
		store:      store,
		client:     &http.Client{Timeout: 30 * time.Second},
		parser:     p,
		extraLinks: p.ParseLinks(links),
	}
	if raws, at, ok := store.Links(pool); ok {
		m.links = m.keep(p.ParseLinks(raws))
		slog.Info("loaded subscription cache", "pool", pool, "count", len(m.links), "age", time.Since(at).Round(time.Minute))
	}
	return m
}

// keep applies the pool filter.
func (m *Manager) keep(links []*link.ProxyLink) []*link.ProxyLink {
	if m.filter == nil {
		return links
	}
	kept := links[:0:0]
	for _, l := range links {
		if m.filter.Match(l) {
			kept = append(kept, l)
		}
	}
	if dropped := len(links) - len(kept); dropped > 0 {
		slog.Info("pool filter dropped links", "pool", m.pool, "kept", len(kept), "dropped", dropped)
	}
	return kept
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
			slog.Warn("subscription fetch failed", "pool", m.pool, "name", m.subs[i].Name, "err", r.err)
			errs = append(errs, r.err.Error())
			continue
		}
		slog.Info("subscription fetched", "pool", m.pool, "name", m.subs[i].Name, "count", len(r.links))
		for _, l := range r.links {
			key := l.Key()
			if !seen[key] {
				seen[key] = true
				merged = append(merged, l)
			}
		}
	}

	if len(merged) == 0 && len(errs) == len(m.subs) && len(m.subs) > 0 {
		return nil, fmt.Errorf("all subscriptions failed: %s", strings.Join(errs, "; "))
	}

	if len(merged) > 0 {
		raws := make([]string, len(merged))
		for i, l := range merged {
			raws[i] = l.Raw
		}
		if err := m.store.Save(m.pool, raws); err != nil {
			slog.Warn("failed to save subscription cache", "err", err)
		}
		merged = m.keep(merged)
		m.mu.Lock()
		m.links = merged
		m.mu.Unlock()
	}
	combined := mergeWithExtra(m.extraLinks, merged)

	return combined, nil
}

// mergeWithExtra prepends extra links to base, deduplicating by link key.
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
		k := l.Key()
		if !seen[k] {
			seen[k] = true
			out = append(out, l)
		}
	}
	for _, l := range base {
		k := l.Key()
		if !seen[k] {
			seen[k] = true
			out = append(out, l)
		}
	}
	return out
}

func (m *Manager) fetchOne(ctx context.Context, sub config.SubscriptionConfig) ([]*link.ProxyLink, error) {
	links, err := FetchLinks(ctx, m.client, sub, m.parser)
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
// proxy links with p. It does not apply the subscription's filter or touch any cache,
// so callers (e.g. the interactive `use` TUI) see the full, unfiltered list.
func FetchLinks(ctx context.Context, client *http.Client, sub config.SubscriptionConfig, p Parser) ([]*link.ProxyLink, error) {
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

	return decode(body, p), nil
}

func decode(body []byte, p Parser) []*link.ProxyLink {
	if decoded, err := looseBase64(strings.TrimSpace(string(body))); err == nil {
		lines := splitLines(string(decoded))
		if links := p.ParseLinks(lines); len(links) > 0 {
			return links
		}
	}
	return p.ParseLinks(splitLines(string(body)))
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
