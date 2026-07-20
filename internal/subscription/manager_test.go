package subscription

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"kudzu/internal/config"
	"kudzu/internal/filter"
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

	links, err := FetchLinks(context.Background(), srv.Client(), config.SubscriptionConfig{URL: srv.URL})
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
	m := New([]config.SubscriptionConfig{sub}, filepath.Join(t.TempDir(), "cache.json"), nil)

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
