package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"kudzu/internal/history"
)

// Client talks to a daemon over its control socket.
type Client struct {
	Socket string
	hc     *http.Client
}

// NewClient returns a client for the daemon listening on socket.
func NewClient(socket string) *Client {
	return &Client{
		Socket: socket,
		hc: &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "unix", socket)
				},
			},
		},
	}
}

// callTimeout bounds a call whose context sets no deadline.
const callTimeout = 15 * time.Second

// ErrUnreachable is returned when no daemon answers on the socket.
var ErrUnreachable = errors.New("daemon not reachable")

// HTTPError is a non-2xx reply; Body is the daemon's message.
type HTTPError struct {
	Code int
	Body string
}

func (e *HTTPError) Error() string {
	if e.Body != "" {
		return e.Body
	}
	return http.StatusText(e.Code)
}

// IsCode reports whether err is a daemon reply with status code.
func IsCode(err error, code int) bool {
	var he *HTTPError
	return errors.As(err, &he) && he.Code == code
}

// Raw fetches path and returns the body as sent.
func (c *Client) Raw(ctx context.Context, path string) ([]byte, error) {
	return c.do(ctx, http.MethodGet, path, nil)
}

func (c *Client) do(ctx context.Context, method, path string, body any) ([]byte, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, callTimeout)
		defer cancel()
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://kudzu"+path, rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		var opErr *net.OpError
		if errors.Is(err, os.ErrNotExist) || errors.As(err, &opErr) {
			return nil, fmt.Errorf("%w at %s (is `kudzu run` running?)", ErrUnreachable, c.Socket)
		}
		return nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		return nil, &HTTPError{Code: resp.StatusCode, Body: strings.TrimSpace(string(out))}
	}
	return out, nil
}

func (c *Client) get(ctx context.Context, path string, v any) error {
	b, err := c.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func (c *Client) post(ctx context.Context, method, path string, body any) (ActionResult, error) {
	var r ActionResult
	b, err := c.do(ctx, method, path, body)
	if err != nil {
		return r, err
	}
	if len(bytes.TrimSpace(b)) > 0 {
		err = json.Unmarshal(b, &r)
	}
	return r, err
}

// Status returns the daemon's status.
func (c *Client) Status(ctx context.Context) (*Status, error) {
	var s Status
	return &s, c.get(ctx, "/status", &s)
}

// Pools returns every pool and its placed links.
func (c *Client) Pools(ctx context.Context) ([]PoolStatus, error) {
	var p []PoolStatus
	return p, c.get(ctx, "/pools", &p)
}

// Logs returns the buffered log records after seq.
func (c *Client) Logs(ctx context.Context, after uint64) ([]LogRecord, error) {
	var l []LogRecord
	return l, c.get(ctx, "/logs?after="+strconv.FormatUint(after, 10), &l)
}

func hopQuery(chain string, hop int) string {
	return "?chain=" + url.QueryEscape(chain) + "&hop=" + strconv.Itoa(hop)
}

// Failover moves a chain's hop to the next link of its pool.
func (c *Client) Failover(ctx context.Context, chain string, hop int) (ActionResult, error) {
	return c.post(ctx, http.MethodPost, "/failover"+hopQuery(chain, hop), nil)
}

// Restart restarts a chain's hop on its current link.
func (c *Client) Restart(ctx context.Context, chain string, hop int) (ActionResult, error) {
	return c.post(ctx, http.MethodPost, "/restart"+hopQuery(chain, hop), nil)
}

// Select moves a chain's hop to link index of its pool.
func (c *Client) Select(ctx context.Context, chain string, hop, index int) (ActionResult, error) {
	return c.post(ctx, http.MethodPost, "/select", SelectRequest{Chain: chain, Hop: hop, Index: index})
}

// Refresh refetches pool ("" for every pool).
func (c *Client) Refresh(ctx context.Context, pool string) (ActionResult, error) {
	return c.post(ctx, http.MethodPost, "/refresh?pool="+url.QueryEscape(pool), nil)
}

// Config returns the daemon's config file.
func (c *Client) Config(ctx context.Context) (*ConfigDoc, error) {
	var d ConfigDoc
	return &d, c.get(ctx, "/config", &d)
}

// PutConfig replaces the config file; it fails with 409 when the file no
// longer hashes to baseHash and 422 when content is invalid.
func (c *Client) PutConfig(ctx context.Context, content, baseHash string) (ActionResult, error) {
	return c.post(ctx, http.MethodPut, "/config", PutConfigRequest{Content: content, BaseHash: baseHash})
}

// HistoryQuery selects history records (zero fields: everything); Step
// sums samples into buckets of that length.
type HistoryQuery struct {
	From, To time.Time
	Chain    string
	Hop      *int
	Kind     string
	Causes   []string
	Step     time.Duration
	Limit    int
}

func (q HistoryQuery) values() url.Values {
	v := url.Values{}
	if !q.From.IsZero() {
		v.Set("from", q.From.UTC().Format(time.RFC3339))
	}
	if !q.To.IsZero() {
		v.Set("to", q.To.UTC().Format(time.RFC3339))
	}
	if q.Chain != "" {
		v.Set("chain", q.Chain)
	}
	if q.Hop != nil {
		v.Set("hop", strconv.Itoa(*q.Hop))
	}
	if q.Kind != "" {
		v.Set("kind", q.Kind)
	}
	if len(q.Causes) > 0 {
		v.Set("cause", strings.Join(q.Causes, ","))
	}
	if q.Step > 0 {
		v.Set("step", q.Step.String())
	}
	if q.Limit > 0 {
		v.Set("limit", strconv.Itoa(q.Limit))
	}
	return v
}

// History returns the daemon's history records matching q, oldest first.
func (c *Client) History(ctx context.Context, q HistoryQuery) ([]history.Record, error) {
	var out []history.Record
	return out, c.get(ctx, "/history?"+q.values().Encode(), &out)
}

// Diagnose diagnoses a chain now (hop < 0: the whole chain), without
// failing anything over.
func (c *Client) Diagnose(ctx context.Context, chain string, hop int) (*DiagnoseResult, error) {
	path := "/diagnose?chain=" + url.QueryEscape(chain)
	if hop >= 0 {
		path += "&hop=" + strconv.Itoa(hop)
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
	}
	b, err := c.do(ctx, http.MethodPost, path, nil)
	if err != nil {
		return nil, err
	}
	var r DiagnoseResult
	return &r, json.Unmarshal(b, &r)
}
