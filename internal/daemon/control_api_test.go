package daemon

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kudzu/internal/config"
	"kudzu/internal/control"
	"kudzu/internal/logring"
)

func TestControlSelectAndFailover(t *testing.T) {
	d, _ := chainDaemon(t, map[string][]string{"entry": {"e1", "e2", "e3"}, "exit": {"x1", "x2"}}, "entry", "exit")
	ctx := context.Background()
	events := recordedEvents(t, d, "from", "to", "trigger")
	d.start(ctx)

	if rep := d.control(ctx, ctlReq{op: "select", hop: 0, index: 2}); rep.err != nil || d.running()[0] != "e3" {
		t.Fatalf("select: %v, running %v", rep.err, d.running())
	}
	if rep := d.control(ctx, ctlReq{op: "select", hop: 0, index: 3}); rep.err == nil {
		t.Fatal("select past the pool's end accepted")
	}
	if rep := d.control(ctx, ctlReq{op: "failover", hop: 1}); rep.err != nil || d.running()[1] != "x2" {
		t.Fatalf("failover: %v, running %v", rep.err, d.running())
	}
	if rep := d.control(ctx, ctlReq{op: "failover", hop: 5}); rep.err == nil {
		t.Fatal("failover of a missing hop accepted")
	}
	if rep := d.control(ctx, ctlReq{op: "failover", chain: "nope", hop: 0}); rep.err == nil {
		t.Fatal("failover in a missing chain accepted")
	}
	if rep := d.control(ctx, ctlReq{op: "restart", chain: "main", hop: 0}); rep.err != nil || d.running()[0] != "e3" {
		t.Fatalf("restart: %v, running %v", rep.err, d.running())
	}
	if rep := d.control(ctx, ctlReq{op: "refresh", pool: "nope"}); rep.err == nil {
		t.Fatal("refresh of a missing pool accepted")
	}
	// Every link change is in the history, naming both links.
	want := "select:from=e1,to=e3,trigger=manual failover:from=x1,to=x2,trigger=manual restart:from=e3,to=e3,trigger=manual"
	if got := strings.Join(events(), " "); got != want {
		t.Errorf("events %s\nwant   %s", got, want)
	}

	rec := httptest.NewRecorder()
	d.handlePools(rec, httptest.NewRequest(http.MethodGet, "/pools", nil))
	var pools []control.PoolStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &pools); err != nil {
		t.Fatal(err)
	}
	if len(pools) != 2 || pools[0].Name != "entry" || len(pools[0].Links) != 3 || pools[0].Links[2].Server != "e3:443" || pools[0].Links[2].Core == "" {
		t.Fatalf("pools: %+v", pools)
	}
}

func asPeer(r *http.Request, uid int) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), peerKey{}, uid))
}

// Actions and the config are refused to anyone but root or the daemon's
// user; status stays readable.
func TestControlOwnerGate(t *testing.T) {
	d, _ := chainDaemon(t, map[string][]string{"p": {"a1"}}, "p")
	d.start(context.Background())
	mux := d.controlMux()
	stranger := os.Geteuid() + 4242
	for _, tc := range []struct {
		method, path string
		uid, want    int
	}{
		{"GET", "/status", stranger, 200},
		{"GET", "/pools", stranger, 200},
		{"GET", "/logs", stranger, 200},
		{"GET", "/history", stranger, 503}, // history off
		{"POST", "/diagnose", stranger, 403},
		{"GET", "/config", stranger, 403},
		{"POST", "/failover?hop=0", stranger, 403},
		{"POST", "/refresh", -1, 403},
		{"GET", "/config", os.Geteuid(), 404}, // no config file
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, asPeer(httptest.NewRequest(tc.method, tc.path, nil), tc.uid))
		if rec.Code != tc.want {
			t.Errorf("%s %s as %d: %d, want %d", tc.method, tc.path, tc.uid, rec.Code, tc.want)
		}
	}
}

const testConfig = `apiVersion: kudzu/v1
kind: NodeConfig
metadata:
  name: test
spec:
  links:
    - vless://11111111-2222-3333-4444-555555555555@h:443#h
`

func TestPutConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(testConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	d, _ := chainDaemon(t, map[string][]string{"p": {"a1"}}, "p")
	d.configPath = path
	mux := d.controlMux()
	put := func(content, base string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(control.PutConfigRequest{Content: content, BaseHash: base})
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, asPeer(httptest.NewRequest("PUT", "/config", strings.NewReader(string(b))), os.Geteuid()))
		return rec
	}
	base := hashHex([]byte(testConfig))
	edited := strings.Replace(testConfig, "name: test", "name: edited", 1)

	if rec := put(edited, "stale"); rec.Code != http.StatusConflict {
		t.Fatalf("stale hash: %d %s", rec.Code, rec.Body)
	}
	if rec := put("spec: {links: [nope]}\n", base); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid config: %d %s", rec.Code, rec.Body)
	}
	if rec := put(edited, base); rec.Code != http.StatusOK {
		t.Fatalf("write: %d %s", rec.Code, rec.Body)
	}
	got, _ := os.ReadFile(path)
	if string(got) != edited {
		t.Fatalf("file holds %q", got)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, asPeer(httptest.NewRequest("GET", "/config", nil), os.Geteuid()))
	var doc control.ConfigDoc
	json.Unmarshal(rec.Body.Bytes(), &doc)
	if doc.Content != edited || doc.Hash != hashHex([]byte(edited)) {
		t.Fatalf("GET /config after write: %+v", doc)
	}
}

func TestLogsEndpoint(t *testing.T) {
	d := New(&config.Config{}, "", "", nil)
	ring := logring.New(4)
	d.SetLogs(ring, nil)
	h := logring.NewHandler(slog.NewTextHandler(io.Discard, nil), ring, slog.LevelInfo)
	l := slog.New(h)
	for i := range 6 {
		l.Info("m", "i", i)
	}
	rec := httptest.NewRecorder()
	d.handleLogs(rec, httptest.NewRequest("GET", "/logs?after=0", nil))
	var recs []control.LogRecord
	json.Unmarshal(rec.Body.Bytes(), &recs)
	if len(recs) != 4 || recs[0].Seq != 3 || recs[3].Attrs["i"] != "5" {
		t.Fatalf("logs: %+v", recs)
	}
}
