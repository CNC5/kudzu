# kudzu

Server-side daemon that manages xray-core as a load-balancing outbound proxy client.

## What it does

Consumes subscription URLs (base64-encoded proxy link lists), builds an xray-core config with a `leastload` balancer + observatory health checking, runs xray as a subprocess, and automatically re-fetches subscriptions when all outbounds die.

## Build

```
go build -o kudzu ./cmd/kudzu
```

## Run

```
cp example-config.yaml config.yaml
# edit subscriptions[] with real URLs
./kudzu --config config.yaml
```

## Package structure

| Package | Role |
|---|---|
| `internal/config` | YAML config loading and validation |
| `internal/link` | Proxy URI parsing: vless, vmess, trojan, shadowsocks |
| `internal/subscription` | HTTP fetch + base64 decode of subscription URLs; disk cache |
| `internal/xray/builder.go` | Builds client-mode xray JSON config (inbounds, outbounds, balancer, observatory) |
| `internal/xray/manager.go` | xray process lifecycle with blue-green restarts |
| `internal/xray/stats.go` | gRPC stats + observatory polling via raw protowire (no xray-core import) |
| `internal/daemon` | Orchestration loop: refresh trigger, stall detection, observatory polling |
| `internal/daemon/probe.go` | Active liveness probe: jittery, DPI/timing-resistant browser-like traffic through the active proxy |
| `internal/daemon/control.go` | Status snapshot + control server (Unix-socket HTTP/JSON `/status`) |

## Key behaviors

- **Balancer**: xray's built-in `leastload` strategy; all proxy outbounds tagged `proxy-{n}` so the balancer selector picks them by prefix
- **Observatory**: xray probes each outbound every 30s to `connectivitycheck.gstatic.com/generate_204`
- **Recovery triggers** (coalesced via buffered channel, re-fetch subscriptions on fire):
  - Observatory poller: all `proxy-*` outbounds `alive=false` (checked every 60s)
  - Stall detector: all proxy outbounds show zero traffic while inbound is active for 50 consecutive 100ms stats polls
- **Active liveness probe** (`internal/daemon/probe.go`): drives synthetic traffic through the active proxy via a dedicated loopback `probe-in` inbound (excluded from the passive stall/idle accounting), catching a dead link even while the user is idle; triggers failover after `probe.failure_threshold` consecutive failed requests. Anti-fingerprint: timing is a two-timescale ON/OFF process (short request bursts separated by heavy-tailed log-normal think-time gaps) rather than a fixed beacon, destinations/User-Agents rotate over a pool of popular HTTPS sites, response reads are randomly bounded to vary tunnel volume, and it stays silent (gap-filling only) while real user traffic is flowing
- **Blue-green restart**: old xray process gets 5s drain before SIGTERM when config changes
- **Cache**: fetched proxy links written atomically to `cache_file`; loaded at startup so xray can start without network
- **Control socket**: the main loop publishes a `Status` snapshot into an atomic pointer; a goroutine serves it as JSON over a Unix socket (`control_socket`, default `/run/kudzu/kudzu.sock` or `$XDG_RUNTIME_DIR/kudzu/kudzu.sock`) for `kudzu status`
- **Config safety**: `kudzu use` merges into an existing config (preserves listens/settings, dedups subs/links); `bootstrap systemd`/`install` won't overwrite an existing config without a TTY confirmation or `--force`

## gRPC stats trick

Xray's stats and observatory APIs are queried using a `rawBytesCodec` that names itself `"proto"` so xray accepts the `Content-Type` header, then raw `protowire` decoding — no generated stubs, no xray-core Go dependency.

## Config reference

See `example-config.yaml`. Required fields: `subscriptions[].url`. Everything else has defaults.

## Git commit rules

Format: `type: short description` (conventional commits, imperative mood, lowercase).

Types: `feat` `fix` `refactor` `chore` `docs` `test`

No co-author trailers. Tag releases as `vMAJOR.MINOR.PATCH`.
