# kudzu

Server-side daemon that manages xray-core as a failover outbound proxy client.

## What it does

Consumes subscription URLs (base64-encoded proxy link lists) and standalone links, builds an xray-core config that routes all traffic through a single active proxy, runs xray as a subprocess, fails over to the next proxy when the active one dies, and re-fetches subscriptions once every proxy has been exhausted.

## Build

```
go build -o kudzu ./cmd/kudzu
```

## Run

```
cp example-config.yaml config.yaml
# edit subscriptions[] with real URLs
./kudzu run --config config.yaml
```

## Package structure

| Package | Role |
|---|---|
| `internal/config` | YAML config loading and validation |
| `internal/link` | Proxy URI parsing: vless, vmess, trojan, shadowsocks, TrustTunnel (`tt://` TLV deep links) |
| `internal/subscription` | HTTP fetch + base64 decode of subscription URLs; disk cache |
| `internal/xray/builder.go` | Builds client-mode xray JSON config (inbounds, `proxy-N` outbounds, routing to the active proxy, stats API) |
| `internal/xray/manager.go` | xray process lifecycle with blue-green restarts |
| `internal/xray/stats.go` | gRPC `StatsService` polling (100ms) via raw protowire (no xray-core import) |
| `internal/xray/standalone.go` | One-off xray process (no blue-green/stats) used by `kudzu test` |
| `internal/trusttunnel` | Supervises the official `trusttunnel_client` (SOCKS5 listener mode) backing `tt://` outbounds; TOML config rendering; release download |
| `internal/netutil` | Loopback helpers: `FreePort`, `WaitPort` |
| `internal/daemon` | Orchestration loop: failover, subscription refresh, stall/RST detection, config hot-reload |
| `internal/daemon/probe.go` | Active liveness probe: jittery, DPI/timing-resistant browser-like traffic through the active proxy |
| `internal/daemon/control.go` | Status snapshot + control server (Unix-socket HTTP/JSON `/status`) |

## Key behaviors

- **Listeners** (`listeners:` config): `http`, `socks` and `tun` are all optional and uniform: a listener is on when its block is present (unless `enabled: false`), off when absent; omitting the whole section enables http+socks defaults; at least one must be on.
- **Single active proxy**: every valid link becomes an outbound tagged `proxy-{n}` (unsupported links are skipped, so indices stay dense); one catch-all routing rule sends all traffic to `proxy-{activeIdx}`, private ranges go `direct`. No balancer, no observatory
- **Failover**: triggers are coalesced via a buffered channel; on fire the main loop rebuilds the config with the next index (blue-green restart). When the index runs past the last proxy it resets to 0 and triggers a subscription refresh
- **Failover triggers** (passive, from per-outbound stats polled every 100ms; only while the user's `http-in`/`socks-in` traffic is active):
  - Stall: active proxy carries zero bytes in both directions for `stall_detection_window` (default 50) consecutive polls
  - RST/block: active proxy shows uplink but no downlink for 30 consecutive polls (~3s)
  - plus the active liveness probe below
- **Subscription refresh**: every `refresh_interval` (default 24h), on proxy exhaustion, and when the subscription set changes on reload
- **Config hot-reload**: the config file is hashed every 2s; a changed file that loads and validates is applied (log level, refresh interval, subscriptions/links, listens); an invalid one is logged and ignored
- **Active liveness probe** (`internal/daemon/probe.go`): drives synthetic traffic through the active proxy via a dedicated loopback `probe-in` inbound (excluded from the passive stall/idle accounting), catching a dead link even while the user is idle; triggers failover after `probe.failure_threshold` consecutive failed requests. Anti-fingerprint: timing is a two-timescale ON/OFF process (short request bursts separated by heavy-tailed log-normal think-time gaps) rather than a fixed beacon, destinations/User-Agents rotate over a pool of popular HTTPS sites, response reads are randomly bounded to vary tunnel volume, and it stays silent (gap-filling only) while real user traffic is flowing
- **TrustTunnel**: xray-core has no TrustTunnel outbound, so each `tt://` link maps to a plain xray `socks` outbound pointing at a stable loopback port. Only the active proxy's `trusttunnel_client` runs (`trusttunnel.Manager.Activate`, called before `xray.Manager.Apply`); it is restarted with backoff on any exit, outlives the old xray through the 5s drain, and runs with `killswitch_enabled = true` so a reconnect never leaks traffic direct. Multi-address deep links expand to one link per address
- **`kudzu test <link>`**: spawns a throwaway xray (plus a `trusttunnel_client` for tt links) on OS-chosen loopback ports via `xray.BuildTest`, requests `--url` (default `https://www.gstatic.com/generate_204`) through it, and exits 0 on any HTTP response. Shares no ports, files, or state with the daemon
- **Blue-green restart**: old xray process gets 5s drain before SIGTERM when config changes. Exception: with `tun.enabled` the old process is stopped and awaited first (a tun device name can't be held by two processes), so failover briefly interrupts traffic
- **TUN inbound** (`listeners.tun`): xray's `tun` inbound only takes `name`/`MTU` and just creates the device. After each `Apply`, `Daemon.configureTUN` runs `ip addr replace`, `ip link set ... up` and optionally `master <bridge>` (retried until the device appears). `tun-in` bytes count as user traffic for stall detection and probe silencing. Needs xray >= v26.1.13 (older releases reject/panic on the `tun` protocol) and CAP_NET_ADMIN; host routing into the device is the operator's job
- **Cache**: fetched proxy links written atomically to `cache_file`; loaded at startup so xray can start without network
- **Control socket**: the main loop publishes a `Status` snapshot into an atomic pointer; a goroutine serves it as JSON over a Unix socket (`control_socket`, default `/run/kudzu/kudzu.sock` or `$XDG_RUNTIME_DIR/kudzu/kudzu.sock`) for `kudzu status`
- **Config safety**: `kudzu use` merges into an existing config (preserves listens/settings, dedups subs/links); `bootstrap systemd`/`install` won't overwrite an existing config without a TTY confirmation or `--force`

## gRPC stats trick

Xray's `StatsService` is queried using a `rawBytesCodec` that names itself `"proto"` so xray accepts the `Content-Type` header, then raw `protowire` decoding — no generated stubs, no xray-core Go dependency.

## Config reference

See `example-config.yaml`. Required fields: `subscriptions[].url`. Everything else has defaults.

Auto-downloaded `xray`/`trusttunnel_client` archives are SHA-256 verified (fail closed): against `xray_sha256`/`trusttunnel_sha256` if pinned, else the release's published digest (xray `.dgst`, GitHub release asset digest). Files holding secrets (config, cache, xray temp config) are written 0600; a non-loopback `listen` logs a warning because the inbounds are unauthenticated.

## Git commit rules

Format: `type: short description` (conventional commits, imperative mood, lowercase).

Types: `feat` `fix` `refactor` `chore` `docs` `test`

No co-author trailers. Tag releases as `vMAJOR.MINOR.PATCH`.
