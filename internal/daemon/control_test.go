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
		Listeners: config.ListenersConfig{
			HTTP:  &config.ListenerConfig{Listen: "127.0.0.1:8080"},
			SOCKS: &config.ListenerConfig{Listen: "0.0.0.0:1080"},
		},
		Subscriptions: []config.SubscriptionConfig{{URL: "https://x/sub"}},
		Links:         []string{"vless://a@h:443"},
	}
	d := New(cfg, "", "", nil)
	d.startTime = time.Now().Add(-90 * time.Second)
	d.proxyCount.Store(3)
	d.activeProxyIdx.Store(1)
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
	if s.ProxyCount != 3 || s.ActiveProxyIdx != 1 || s.ActiveTag != "proxy-1" {
		t.Errorf("unexpected proxy fields: %+v", s)
	}
	if s.Subscriptions != 1 || s.Links != 1 {
		t.Errorf("unexpected counts: subs=%d links=%d", s.Subscriptions, s.Links)
	}
	if s.XrayRunning {
		t.Errorf("xray should report not running with no active process")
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
