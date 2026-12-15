package daemon

import (
	"encoding/json"
	"kudzu/internal/config"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHandleStatus(t *testing.T) {
	cfg := &config.Config{
		Listeners: []config.ListenerConfig{
			{Name: "http", Type: config.ListenerHTTP, Listen: "127.0.0.1:8080", Route: "default"},
			{Name: "socks", Type: config.ListenerSOCKS, Listen: "0.0.0.0:1080", Route: "default/0"},
		},
		Subscriptions: []config.SubscriptionConfig{{URL: "https://x/sub"}},
		Links:         []string{"vless://a@h:443"},
	}
	d := New(cfg, "", "", nil)
	d.startTime = time.Now().Add(-90 * time.Second)
	d.pools = map[string]*pool{"default": {name: "default", cands: make([]candidate, 3)}}
	d.chains["default"] = &chainRun{name: "default", pools: []string{"default"}, hops: []*hop{{i: 0, pool: "default", idx: 1}}}
	d.publishChains()
	d.publishStatus()

	rec := httptest.NewRecorder()
	d.handleStatus(rec, httptest.NewRequest(http.MethodGet, "/status", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status code = %d", rec.Code)
	}
	var s Status
	if err := json.Unmarshal(rec.Body.Bytes(), &s); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if c := s.Chain("default"); c == nil || len(c.Hops) != 1 || c.Hops[0].Size != 3 || c.Hops[0].Index != 1 || c.Hops[0].Up || c.Up {
		t.Errorf("unexpected chains: %+v", s.Chains)
	}
	if len(s.Listeners) != 2 || s.Listeners[1].Route != "default/0" || s.Listeners[1].Addr != "0.0.0.0:1080" || s.Listeners[0].Running {
		t.Errorf("unexpected listeners: %+v", s.Listeners)
	}
	if s.Subscriptions != 1 || s.Links != 1 {
		t.Errorf("unexpected counts: subs=%d links=%d", s.Subscriptions, s.Links)
	}
	if s.Uptime == "" {
		t.Errorf("uptime should be populated")
	}
}

func TestHandleStatusUnavailable(t *testing.T) {
	d := New(&config.Config{}, "", "", nil)
	rec := httptest.NewRecorder()
	d.handleStatus(rec, httptest.NewRequest(http.MethodGet, "/status", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 before first publish, got %d", rec.Code)
	}
}
