package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"

	"kudzu/internal/config"
	"kudzu/internal/control"
	"kudzu/internal/cores"
	"kudzu/internal/fsutil"
)

// maxLogs caps the records one /logs reply carries.
const maxLogs = 500

// ctlTimeout bounds how long an action waits for the main loop.
const ctlTimeout = 5 * time.Second

// ctlReq is an action for the main loop; its reply is buffered so the loop
// never blocks on a handler that gave up.
type ctlReq struct {
	op    string // failover | restart | select | refresh
	chain string
	hop   int
	index int
	pool  string
	reply chan ctlReply
}

type ctlReply struct {
	note string
	err  error
}

// controlMux routes the control socket. Reads anyone with access to the
// socket may make; actions and the config (which holds credentials, and whose
// cores.binaries the daemon executes) need the daemon's own user or root.
func (d *Daemon) controlMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", d.handleStatus)
	mux.HandleFunc("GET /pools", d.handlePools)
	mux.HandleFunc("GET /logs", d.handleLogs)
	mux.HandleFunc("GET /history", d.handleHistory)
	mux.HandleFunc("POST /diagnose", owner(d.handleDiagnose))
	mux.HandleFunc("POST /failover", owner(d.handleHopAction("failover")))
	mux.HandleFunc("POST /restart", owner(d.handleHopAction("restart")))
	mux.HandleFunc("POST /select", owner(d.handleSelect))
	mux.HandleFunc("POST /refresh", owner(d.handleRefresh))
	mux.HandleFunc("GET /config", owner(d.handleGetConfig))
	mux.HandleFunc("PUT /config", owner(d.handlePutConfig))
	return mux
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// peerKey carries the connecting process's uid (-1 when unknown).
type peerKey struct{}

func withPeer(ctx context.Context, c net.Conn) context.Context {
	return context.WithValue(ctx, peerKey{}, peerUID(c))
}

// allowPeer decides whether uid may act on the daemon; a seam for tests.
var allowPeer = func(uid int) bool { return uid == 0 || uid == os.Geteuid() }

// owner refuses requests from anyone but root or the daemon's own user.
// isOwner reports whether the request's peer may act on the daemon.
func isOwner(r *http.Request) bool {
	uid, ok := r.Context().Value(peerKey{}).(int)
	return ok && allowPeer(uid)
}

func owner(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !isOwner(r) {
			http.Error(w, "permission denied: only root or the daemon's user may do this", http.StatusForbidden)
			return
		}
		h(w, r)
	}
}

func (d *Daemon) handlePools(w http.ResponseWriter, r *http.Request) {
	p := d.poolsSnap.Load()
	if p == nil {
		http.Error(w, "pools not available yet", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, *p)
}

func (d *Daemon) handleLogs(w http.ResponseWriter, r *http.Request) {
	if d.logs == nil {
		writeJSON(w, []control.LogRecord{})
		return
	}
	after, _ := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
	recs := d.logs.After(after, maxLogs)
	if recs == nil {
		recs = []control.LogRecord{}
	}
	writeJSON(w, recs)
}

func (d *Daemon) handleHopAction(op string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hop, err := strconv.Atoi(r.URL.Query().Get("hop"))
		if err != nil {
			http.Error(w, "hop: "+err.Error(), http.StatusBadRequest)
			return
		}
		d.act(w, r, ctlReq{op: op, chain: r.URL.Query().Get("chain"), hop: hop})
	}
}

func (d *Daemon) handleSelect(w http.ResponseWriter, r *http.Request) {
	var req control.SelectRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	d.act(w, r, ctlReq{op: "select", chain: req.Chain, hop: req.Hop, index: req.Index})
}

func (d *Daemon) handleRefresh(w http.ResponseWriter, r *http.Request) {
	d.act(w, r, ctlReq{op: "refresh", pool: r.URL.Query().Get("pool")})
}

// act hands req to the main loop and writes its reply.
func (d *Daemon) act(w http.ResponseWriter, r *http.Request, req ctlReq) {
	req.reply = make(chan ctlReply, 1)
	ctx, cancel := context.WithTimeout(r.Context(), ctlTimeout)
	defer cancel()
	select {
	case d.ctlCh <- req:
	case <-ctx.Done():
		http.Error(w, "daemon busy, try again", http.StatusServiceUnavailable)
		return
	}
	select {
	case rep := <-req.reply:
		if rep.err != nil {
			http.Error(w, rep.err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, control.ActionResult{Note: rep.note})
	case <-ctx.Done():
		// The loop still carries it out; only the answer is lost.
		writeJSON(w, control.ActionResult{Note: "accepted; still in progress"})
	}
}

// control carries out an action on the main loop.
func (d *Daemon) control(ctx context.Context, req ctlReq) ctlReply {
	if req.op == "refresh" {
		if req.pool != "" && d.pools[req.pool] == nil {
			return ctlReply{err: fmt.Errorf("no pool %q", req.pool)}
		}
		d.requestRefresh(req.pool)
		return ctlReply{note: "refresh queued"}
	}
	if req.chain == "" && len(d.chains) == 1 {
		req.chain = d.chainNames()[0]
	}
	cr := d.chains[req.chain]
	if cr == nil {
		return ctlReply{err: fmt.Errorf("no chain %q (have %s)", req.chain, strings.Join(d.chainNames(), ", "))}
	}
	if req.hop < 0 || req.hop >= len(cr.hops) {
		return ctlReply{err: fmt.Errorf("no hop %d (chain %s has %d)", req.hop, cr.name, len(cr.hops))}
	}
	h := cr.hops[req.hop]
	switch req.op {
	case "failover":
		d.failHop(ctx, cr, req.hop, failWhy{trigger: "manual"})
	case "restart":
		sw := d.beginSwitch(cr, req.hop)
		d.replaceHop(ctx, cr, req.hop, true)
		sw.end(d, "restart", map[string]string{"trigger": "manual"})
		d.publishStatus()
	case "select":
		p := d.pools[h.pool]
		if p == nil || req.index < 0 || req.index >= len(p.cands) {
			return ctlReply{err: fmt.Errorf("pool %s has no link %d", h.pool, req.index)}
		}
		sw := d.beginSwitch(cr, req.hop)
		h.idx = req.index
		d.replaceHop(ctx, cr, req.hop, true)
		sw.end(d, "select", map[string]string{"trigger": "manual"})
		d.publishStatus()
		if h.idx != req.index {
			return ctlReply{note: fmt.Sprintf("link %d is unusable here; hop %d runs link %d", req.index+1, req.hop, h.idx+1)}
		}
	default:
		return ctlReply{err: fmt.Errorf("unknown action %q", req.op)}
	}
	if h.cand == nil {
		return ctlReply{note: fmt.Sprintf("%s hop %d is down: no link of pool %s started", cr.name, req.hop, h.pool)}
	}
	return ctlReply{note: fmt.Sprintf("%s hop %d on %s", cr.name, req.hop, h.cand.link.Name)}
}

func hashHex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (d *Daemon) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	if d.configPath == "" {
		http.Error(w, "the daemon runs without a config file", http.StatusNotFound)
		return
	}
	raw, err := os.ReadFile(d.configPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, control.ConfigDoc{Path: d.configPath, Content: string(raw), Hash: hashHex(raw)})
}

// handlePutConfig writes a new config file after checking it is still the
// one the client edited and that it loads; watchConfig then applies it like
// any other edit.
func (d *Daemon) handlePutConfig(w http.ResponseWriter, r *http.Request) {
	if d.configPath == "" {
		http.Error(w, "the daemon runs without a config file", http.StatusNotFound)
		return
	}
	var req control.PutConfigRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	d.configMu.Lock()
	defer d.configMu.Unlock()
	cur, err := os.ReadFile(d.configPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if hashHex(cur) != req.BaseHash {
		http.Error(w, "the config file changed since it was read", http.StatusConflict)
		return
	}
	if err := checkConfig([]byte(req.Content), d.config()); err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if err := fsutil.WriteFileAtomic(d.configPath, []byte(req.Content), 0o600); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, control.ActionResult{Note: "config written; the daemon reloads it within 2s", Hash: hashHex([]byte(req.Content))})
}

// checkConfig is what watchConfig would accept: the content parses and
// validates, and its cores load when they differ from the running ones.
func checkConfig(raw []byte, running *config.Config) error {
	c, err := config.Parse(raw)
	if err != nil {
		return err
	}
	c.Defaults()
	if err := c.Validate(); err != nil {
		return err
	}
	if running == nil || !reflect.DeepEqual(running.Cores, c.Cores) {
		if _, err := cores.Load(c.Cores); err != nil {
			return err
		}
	}
	return nil
}
