package subscription

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"kudzu/internal/config"
	"kudzu/internal/cores"
	"kudzu/internal/filter"
	"kudzu/internal/link"
)

const sampleLinks = "vless://11111111-1111-1111-1111-111111111111@us1.example:443?security=tls#US-01\n" +
	"vless://22222222-2222-2222-2222-222222222222@jp1.example:443?security=tls#JP-01\n" +
	"trojan://pass@us2.example:8443?security=tls#US-02\n"

func serveSub(t *testing.T, body string, b64 bool) *httptest.Server {
	t.Helper()
	payload := body
	if b64 {
		payload = base64.StdEncoding.EncodeToString([]byte(body))
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(payload))
	}))
}

func TestFetchLinksNoFilter(t *testing.T) {
	srv := serveSub(t, sampleLinks, true)
	defer srv.Close()

	links, err := FetchLinks(context.Background(), srv.Client(), config.SubscriptionConfig{URL: srv.URL}, catalog(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(links) != 3 {
		t.Fatalf("got %d links, want 3", len(links))
	}
}

func TestRefreshAppliesFilter(t *testing.T) {
	srv := serveSub(t, sampleLinks, true)
	defer srv.Close()

	sub := config.SubscriptionConfig{
		Name:   "t",
		URL:    srv.URL,
		Filter: &filter.Filter{Field: "name", Op: "prefix", Value: "US"},
	}
	m := New("p", []config.SubscriptionConfig{sub}, nil, nil, OpenStore(filepath.Join(t.TempDir(), "cache.json")), catalog(t))

	links, err := m.Refresh(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(links) != 2 {
		t.Fatalf("got %d links after US filter, want 2", len(links))
	}
	for _, l := range links {
		if l.Name != "US-01" && l.Name != "US-02" {
			t.Errorf("unexpected link kept: %q", l.Name)
		}
	}
}

// Each pool caches its own links in the one file, the pool filter applies on
// top of the subscription's, and a new manager starts from the cache.
func TestPoolsShareCacheFile(t *testing.T) {
	srv := serveSub(t, sampleLinks, true)
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "cache.json")
	store := OpenStore(path)
	sub := config.SubscriptionConfig{Name: "s", URL: srv.URL}
	us := New("us", []config.SubscriptionConfig{sub}, []string{"trojan://pw@extra.example:443#EXTRA"}, &filter.Filter{Field: "name", Op: "prefix", Value: "US"}, store, catalog(t))
	jp := New("jp", []config.SubscriptionConfig{sub}, nil, &filter.Filter{Field: "name", Op: "prefix", Value: "JP"}, store, catalog(t))
	got, err := us.Refresh(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].Name != "EXTRA" {
		t.Fatalf("us = %v", names(got))
	}
	if _, err := jp.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}

	srv.Close()
	again := OpenStore(path)
	if l := New("jp", nil, nil, &filter.Filter{Field: "name", Op: "prefix", Value: "JP"}, again, catalog(t)).Current(); len(l) != 1 || l[0].Name != "JP-01" {
		t.Fatalf("jp from cache = %v", names(l))
	}
}

func TestOldCacheFormatIgnored(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.json")
	os.WriteFile(path, []byte(`{"fetched_at":"2026-01-01T00:00:00Z","links":["vless://a@b:1"]}`), 0o600)
	if l := New("default", nil, nil, nil, OpenStore(path), catalog(t)).Current(); len(l) != 0 {
		t.Fatalf("old cache loaded: %v", names(l))
	}
}

func names(ls []*link.ProxyLink) []string {
	var out []string
	for _, l := range ls {
		out = append(out, l.Name)
	}
	return out
}

// catalog is the built-in cores, which parse the links.
func catalog(t *testing.T) *cores.Catalog {
	t.Helper()
	c, err := cores.Load(config.CoresConfig{})
	if err != nil {
		t.Fatal(err)
	}
	return c
}
