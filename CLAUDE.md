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
| `internal/cores` | Core catalog: `Core`/`CoreConfig` manifests (`apiVersion: kudzu/v1alpha1`; compiled-in `defaults/{xray,trusttunnel}.yaml` + `cores.files`), parsed strictly (`spec.go`, unknown keys refused), paired by `spec.core`, checked against `coreVersions` and dry-run with example settings at load; `render.go` renders one unit (context `.Address`, `.Paths`, `.Outbound`, `.Ingress`, `.Route`, `.Fragments`; funcs `quote`, `str`, `toJson`, `commaJoin`, `include`, `dict`, `default`, `joinHostPort`); `Binary` resolves an executable (`cores.binaries`, else `EnsureBinary`: asset over https, verified against the pin or the published digest, extracted from zip/tar.gz/raw into `<data_dir>/cores/<core>/<sha>/`) |
| `internal/cores/schema` | The JSON-schema subset settings schemas use (`type`, `properties`, `required`, `items`, `enum`, `minimum`/`maximum`, `minLength`, `default`, `format: pemCertificate`); `x-kudzu-role` (`dialAddress`, `dialPort`, `serverName`) marks what a chained hop rewrites, `x-kudzu-secret` what is never logged; undeclared settings are refused |
| `internal/link` | Proxy URI parsing: vless, vmess, trojan, shadowsocks, TrustTunnel (`tt://` TLV deep links); `Outbound()` maps a link to a typed outbound (`vless`/`vmess`/`trojan`/`shadowsocks`/`tt` + `tls`/`reality` security) that `cores.Catalog.Place` validates against the hosting core's schema |
| `internal/router` | Everything in front of the cores: http (CONNECT + absolute-URI), socks5 (CONNECT + UDP ASSOCIATE) and tun (kudzu-owned device, tun2socks gVisor stack) listeners plus an in-process `Dial` for the probe; private IPs go direct, the rest to the `exit` target (a core's SOCKS5 ingress, dialled with username/password by `target.go`; CONNECT passes domains on unresolved, UDP goes over UDP ASSOCIATE), failing closed when unset. `Flip` swaps a target and closes its old flows after the drain; `Relay` is a loopback TCP+UDP port with a fixed destination reached through another target (chained hops dial it instead of their server); `Counters` give user/probe/per-target bytes for failover detection |
| `internal/subscription` | HTTP fetch + base64 decode of subscription URLs; disk cache |
| `internal/xray/builder.go` | Builds client-mode xray JSON config (inbounds, `proxy-N` outbounds, routing to the active proxy, stats API) |
| `internal/xray/manager.go` | xray process lifecycle with blue-green restarts |
| `internal/xray/stats.go` | gRPC `StatsService` polling (100ms) via raw protowire (no xray-core import) |
| `internal/xray/standalone.go` | One-off xray process (no blue-green/stats) used by `kudzu test` |
| `internal/trusttunnel` | Supervises the official `trusttunnel_client` (SOCKS5 listener mode) backing `tt://` outbounds; TOML config rendering |
| `internal/coreunit` | Runs one chain hop: renders a `cores.Unit` (the hop's outbound, a SOCKS5 ingress on a free loopback port with a password HMAC-derived from a per-boot key, one route from the ingress to the outbound) into a private 0700 dir under the runtime dir, execs the core, waits for the ingress; `Target()` feeds `router.Flip`. One process lifetime; restarts/blue-green belong to the daemon |
| `internal/dhcp` | DHCPv4 server bound to a host bridge (`listeners.bridge`): lease pool, JSON lease store, bridge setup via `ip` |
| `internal/seal` | Seals a bridge into the tun device: per-bridge nft table, `ip rule` + routing table via the tun, prohibit fallback, DOCKER-USER accepts, state file, `kudzu unseal` teardown |
| `internal/fsutil` | Atomic 0600 file writes shared by the subscription cache and the lease store |
| `internal/netutil` | Loopback helpers: `FreePort`, `WaitPort`; `IP` (the one place that shells out to `ip`) |
| `internal/daemon` | Orchestration loop: failover, subscription refresh, stall/RST detection, config hot-reload |
| `internal/daemon/probe.go` | Active liveness probe: jittery, DPI/timing-resistant browser-like traffic through the active proxy |
| `internal/daemon/control.go` | Status snapshot + control server (Unix-socket HTTP/JSON `/status`) |

## Key behaviors

- **Listeners** (`listeners:` config): `http`, `socks` and `tun` are all optional and uniform: a listener is on when its block is present (unless `enabled: false`), off when absent; omitting the whole section enables http+socks defaults; at least one must be on (`bridge` is not a proxy inbound and does not count).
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
- **TUN inbound** (`listeners.tun`): xray's `tun` inbound only takes `name`/`MTU` and just creates the device. After each `Apply`, `Daemon.configureTUN` runs `ip addr replace`, and `ip link set ... up` (retried until the device appears). `tun-in` bytes count as user traffic for stall detection and probe silencing. Needs xray >= v26.1.13 (older releases reject/panic on the `tun` protocol) and CAP_NET_ADMIN; host routing into the device is the operator's job (except for a sealed `listeners.bridge`, see below)
- **Bridge + DHCP** (`listeners.bridge`): a TUN device is L3 and can't be a bridge port (the old `tun.bridge` is now a validation error), so kudzu is an L3 endpoint on the bridge instead: `dhcp.EnsureBridge` (optionally creates it, `ip addr replace`, up, disables IPv6 on it) then `dhcp.Server` answers DHCPv4 on that device only (SO_BINDTODEVICE via insomniacslk/dhcp `server4`), advertising the bridge IP as router and the tun MTU. `daemon.reconcileBridge` starts/restarts/stops it on startup and hot-reload, independent of xray/TUN failover so leases survive them. Leases persist to `<data_dir>/dhcp-leases.json` (0600) and show in `kudzu status`
- **Bridge seal** (`internal/seal`, always on for a bridge, which therefore requires `listeners.tun`): `reconcileBridge` installs the seal *before* the bridge gets an address (if sealing fails the bridge is left untouched). Per bridge: nft table `inet kudzu_seal_<bridge>` (topology only: guest-to-guest allowed, IPv6 dropped, source pinned to the bridge subnet, tun is the only forward target in or out, the host answers only UDP 67), `ip rule iif <bridge> lookup <route_table>` plus `... prohibit` one priority below it (never delete-then-add, so no unsealed window; an empty table falls through to prohibit = fail closed while xray recreates the TUN), `default dev <tun> table <route_table>` re-applied by `Daemon.attachSeal` after every `configureTUN` and by a 2s `Seal.Watch` loop (xray crashes / failed `Apply` have no hook), per-interface `forwarding` (+ `rp_filter=2` on the tun) instead of the global `ip_forward`, and `DOCKER-USER` accepts when that chain exists. **The seal deliberately outlives kudzu**: shutdown, hot-reload removal or rename of the block never un-seal; the bridge just has no connectivity. `<data_dir>/seal-state.json` (0600) records every sealed bridge (and whether kudzu created it) and `kudzu unseal` closes the bridge first (flush address, down, delete if created) and then removes rules, table, DOCKER-USER accepts and the nft table. Private destination ranges are not filtered by the seal: xray's `private -> direct` routing rule still applies to guest traffic, so guests can reach the host's LAN
- **`kudzu explain [-r] [key]`**: `kubectl explain`-style config reference. `config.Docs` (`internal/config/explain.go`) documents every yaml key; `TestDocsCoverConfig` fails when a field is added to `Config` without a doc entry, so update both together
- **Cache**: fetched proxy links written atomically to `cache_file`; loaded at startup so xray can start without network
- **Control socket**: the main loop publishes a `Status` snapshot into an atomic pointer; a goroutine serves it as JSON over a Unix socket (`control_socket`, default `/run/kudzu/kudzu.sock` or `$XDG_RUNTIME_DIR/kudzu/kudzu.sock`) for `kudzu status`
- **Config safety**: `kudzu use` merges into an existing config (preserves listens/settings, dedups subs/links); `bootstrap systemd`/`install` won't overwrite an existing config without a TTY confirmation or `--force`

## gRPC stats trick

Xray's `StatsService` is queried using a `rawBytesCodec` that names itself `"proto"` so xray accepts the `Content-Type` header, then raw `protowire` decoding — no generated stubs, no xray-core Go dependency.

## Config reference

See `example-config.yaml`. Required fields: `subscriptions[].url`. Everything else has defaults.

Core binaries come from the catalog (`internal/cores`): `Core` manifests pin every platform's SHA-256 (xray also names its `.dgst`), and `EnsureBinary` verifies fail-closed before installing. There are no `xray_*`/`trusttunnel_*` config keys any more (a config carrying one fails to load); override with `cores.files` or `cores.binaries`. The OCI sidecar resolves its xray through the same catalog (`runtime.json` names the kudzu config). Files holding secrets (config, cache, unit configs) are written 0600; a non-loopback `listen` logs a warning because the inbounds are unauthenticated.

## Git commit rules

Format: `type: short description` (conventional commits, imperative mood, lowercase).

Types: `feat` `fix` `refactor` `chore` `docs` `test`

No co-author trailers. Tag releases as `vMAJOR.MINOR.PATCH`.
