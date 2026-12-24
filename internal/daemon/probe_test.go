package daemon

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"kudzu/internal/diag"
	"kudzu/internal/router"
)

// probeVia is a probe client whose every request lands on srv.
func probeVia(srv *httptest.Server, timeout time.Duration) *http.Client {
	c := probeClient(timeout, func(ctx context.Context, _ router.Addr) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	})
	c.Transport.(*http.Transport).TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig
	return c
}

// A body that stops short of what the probe reads fails it in the body stage
// with what got through; one that ends does not.
func TestProbeBodyFreeze(t *testing.T) {
	old := probeReadBound
	probeReadBound = func() int64 { return deepRead }
	defer func() { probeReadBound = old }()

	release := make(chan struct{})
	defer close(release)
	var enc string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enc = r.Header.Get("Accept-Encoding")
		n := 30 << 10
		if r.URL.Path == "/frozen" {
			n = 20 << 10
		}
		w.Write([]byte(strings.Repeat("x", n)))
		if r.URL.Path == "/frozen" {
			w.(http.Flusher).Flush()
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}
	}))
	defer srv.Close()
	d := &Daemon{}

	r := d.doProbe(context.Background(), probeVia(srv, time.Second), "https://example.com/frozen")
	if r.OK || r.Stage != diag.StageBody || r.Outcome != diag.Timeout || r.Body < 19<<10 || r.Body > 21<<10 {
		t.Fatalf("frozen body: %+v", r)
	}
	if !strings.Contains(enc, "gzip") {
		t.Errorf("Accept-Encoding = %q", enc)
	}
	r = d.doProbe(context.Background(), probeVia(srv, 5*time.Second), "https://example.com/whole")
	if !r.OK || r.Body != 30<<10 {
		t.Fatalf("whole body: %+v", r)
	}
}
