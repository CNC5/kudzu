# kudzu

Server-side daemon that runs proxy cores (xray, trusttunnel, or any core described by a Core/CoreConfig manifest) as a failover outbound proxy client, optionally chained over several hops.

## What it does

Consumes subscription URLs (base64-encoded proxy link lists) and standalone links, grouped into pools. A chain of pools (one pool by default) is run as a chain of hops: each hop is one core process hosting one link, and kudzu's own router feeds user traffic into the exit hop and carries each later hop's connection to its server through the hop before it. A dead hop fails over to the next link of its pool; a pool whose links are all exhausted is re-fetched.

## Build

```
go build -o kudzu ./cmd/kudzu
make build-bundled            # kudzu-bundled: the same binary with the cores' assets appended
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
| `internal/cores` | Core catalog: `Core`/`CoreConfig` manifests (`apiVersion: kudzu/v1alpha1`; compiled-in `defaults/{xray,trusttunnel}.yaml` + `cores.files`), parsed strictly (`spec.go`, unknown keys refused), paired by `spec.core`, checked against `coreVersions` and dry-run with example settings at load; `render.go` renders one unit (context `.Address`, `.Paths`, `.Outbound`, `.Ingress`, `.Route`, `.Fragments`; funcs `quote`, `str`, `toJson`, `commaJoin`, `include`, `dict`, `default`, `joinHostPort`); `Binary` resolves an executable (`cores.binaries`, else `EnsureBinary`: asset from the bundle or https, verified against the pin or the published digest, extracted from zip/tar.gz/raw into `<dataDir>/cores/<core>/<sha>/`) |
| `internal/cores/schema` | The JSON-schema subset settings schemas use (`type`, `properties`, `required`, `items`, `enum`, `minimum`/`maximum`, `minLength`, `default`, `format: pemCertificate`); `x-kudzu-role` (`dialAddress`, `dialPort`, `serverName`) marks what a chained hop rewrites, `x-kudzu-secret` what is never logged; undeclared settings are refused |
| `internal/bundle` | The zip appended to the executable (then a `KUDZUBND` + length trailer): `manifest.json` plus one entry per stored URL; `Self`/`Open`/`Use`/`Fetch`, `Writer`, `Append` (replaces an existing bundle), `Verify`, `Machine` |
| `internal/link` | Proxy URI parsing: vless, vmess, trojan, shadowsocks, TrustTunnel (`tt://` TLV deep links); `Outbound()` maps a link to a typed outbound (`vless`/`vmess`/`trojan`/`shadowsocks`/`tt` + `tls`/`reality` security) that `cores.Catalog.Place` validates against the hosting core's schema |
| `internal/router` | Everything in front of the cores: http (CONNECT + absolute-URI), socks5 (CONNECT + UDP ASSOCIATE) and tun (kudzu-owned device, tun2socks gVisor stack) listeners plus an in-process `Dial` for the probe; private IPs go direct, the rest to the `exit` target (a core's SOCKS5 ingress, dialled with username/password by `target.go`; CONNECT passes domains on unresolved, UDP goes over UDP ASSOCIATE), failing closed when unset. `Flip` swaps a target and closes its old flows after the drain; `Relay` is a loopback TCP+UDP port with a fixed destination reached through another target (chained hops dial it instead of their server); `Counters` give user/probe/per-target bytes for failover detection |
| `internal/subscription` | HTTP fetch + base64 decode of subscription URLs; one `Manager` per pool (its subscriptions, standalone links, pool filter); `Store` is the shared cache file `{pools: {name: {fetched_at, links}}}` |
| `internal/xray` | Only the OCI sidecar's xray config (`BuildSidecar`); the daemon's cores render from manifests |
| `internal/coreunit` | Runs one chain hop: renders a `cores.Unit` (the hop's outbound, a SOCKS5 ingress on a free loopback port with a password HMAC-derived from a per-boot key, one route from the ingress to the outbound) into a private 0700 dir under the runtime dir, execs the core, waits for the ingress; `Target()` feeds `router.Flip`. One process lifetime; restarts/blue-green belong to the daemon |
| `internal/dhcp` | DHCPv4 server bound to a host bridge (`listeners.bridge`): lease pool, JSON lease store, bridge setup via `ip` |
| `internal/seal` | Seals a bridge into the tun device: per-bridge nft table, `ip rule` + routing table via the tun, prohibit fallback, DOCKER-USER accepts, state file, `kudzu unseal` teardown |
| `internal/fsutil` | Atomic 0600 file writes shared by the subscription cache and the lease store |
| `internal/netutil` | Loopback helpers: `FreePort`, `WaitPort`; `IP` (the one place that shells out to `ip`) |
| `internal/daemon` | Orchestration loop: listeners, subscription refresh, stall/RST/dead-flow detection, config hot-reload |
| `internal/daemon/chain.go` | Pools and hops: placing links, starting hop units (relayed after the entry), per-hop failover, unit-death restarts, failure localisation by prefix probes |
| `internal/daemon/probe.go` | Active liveness probe: jittery, DPI/timing-resistant browser-like traffic through the chain |
| `internal/daemon/control.go` | Status snapshot + control server (Unix-socket HTTP/JSON `/status`) |

## Key behaviors

- **Listeners** (`listeners:` config): `http`, `socks` and `tun` are all optional and uniform: a listener is on when its block is present (unless `enabled: false`), off when absent; omitting the whole section enables http+socks defaults; at least one must be on (`bridge` is not a proxy inbound and does not count).
- **Pools and chain** (`pools:`, `chain:`): a pool is a failover group (named subscriptions, standalone links, a filter); `chain` lists pools entry first (at most 8). With no `pools`, one implicit `default` pool holds every subscription and link and the chain is `[default]`, i.e. a single active proxy. With pools, subscriptions need unique names and must all be in a pool, top-level `links` are refused, and `kudzu use` refuses to merge (it keeps `pools`/`chain` verbatim otherwise)
- **Hops** (`internal/daemon/chain.go`): each hop runs one link of its pool in its own core unit (`internal/coreunit`); the core is whichever declares the link's outbound type (`cores.prefer` for several). Links no core takes are skipped, so pool indices stay dense; adjacent hops never run the same link. Hop 0 dials its server; hop i>0 dials a router relay (`relay-<i>-<gen>`) that reaches its server through target `hop-<i-1>`, with the server's name moved into TLS serverName/transport host (`Placed.Relayed`). User flows go to target `exit` = the last hop
- **Failover**: replacing hop k starts its new unit (through a fresh relay), flips `hop-k` (and `exit` for the last hop), and drains the old unit and relay for 5s; the other hops keep running, since hop k+1's relay dials whatever `hop-k` points at. A link that fails to start is skipped; past the pool's last link the index wraps and that pool is refreshed. A pool with no startable link leaves its hop unset, so flows fail closed
- **Failover triggers** (passive, from router counters polled every 100ms; only while user traffic through http/socks/tun is active):
  - Stall: the exit carries zero bytes in both directions for `stallDetectionWindow` (default 50) consecutive polls
  - RST/block: the exit shows uplink but no downlink for 30 consecutive polls (~3s)
  - Dead flows: 5 user flows in a row closed by the chain without a byte back (a core reports an unreachable server by closing the flow, which byte counts to the core cannot show)
  - the active liveness probe below, and a unit exiting 3 times within a minute (fewer exits restart it on the same link with backoff)
- **Failure localisation**: with several hops, a trigger probes each chain prefix through `hop-k` (hop 0 alone, hops 0-1, ...); the first failing prefix's last hop fails over, else the exit does. Verdicts for a chain that changed meanwhile are dropped
- **Subscription refresh**: per pool, every `refreshInterval` (default 24h), on that pool's exhaustion, and when a pool's definition changes on reload. A hop keeps its link when the refreshed pool still lists it
- **Config hot-reload**: the config file is hashed every 2s; a changed file that loads and validates is applied (log level, refresh interval, listeners, bridge, cores, pools, chain); the chain is re-applied from the first hop whose pool changed (all hops when `cores` changed). An invalid file is logged and ignored
- **Active liveness probe** (`internal/daemon/probe.go`): drives synthetic traffic end to end through the chain, in-process via `router.Dial` with class `Probe` (counted apart from user traffic), catching a dead link even while the user is idle; triggers failover after `probe.failureThreshold` consecutive failed requests. Anti-fingerprint: timing is a two-timescale ON/OFF process (short request bursts separated by heavy-tailed log-normal think-time gaps) rather than a fixed beacon, destinations/User-Agents rotate over a pool of popular HTTPS sites, response reads are randomly bounded to vary tunnel volume, and it stays silent (gap-filling only) while real user traffic is flowing
- **TrustTunnel**: an ordinary core (`internal/cores/defaults/trusttunnel.yaml`): the official `trusttunnel_client` with the hop's `[endpoint]` and its SOCKS5 listener as the ingress, `killswitch_enabled = true` so a reconnect never leaks traffic direct. It only listens once connected, so a dead endpoint fails the unit's start. Multi-address deep links expand to one link per address
- **`kudzu test [--via <link>]... <link>`**: starts a throwaway unit per hop (OS-chosen loopback ports, a private runtime dir, its own router), chained like the daemon's, requests `--url` (default `https://www.gstatic.com/generate_204`) through the last one, and exits 0 on any HTTP response. Uses `--config` only for `cores` and `dataDir`; shares no ports, files, or state with the daemon
- **Core units** (`internal/coreunit`): config rendered from the core's CoreConfig into `<control socket dir>/units/<hop>-<core>-*/` (0700, removed on stop; the units dir is cleared at startup), logs forwarded to slog tagged `hop`/`core`, stopped with `boot.stop.signal` then SIGKILL after `boot.stop.timeout`
- **TUN inbound** (`listeners.tun`): kudzu creates and owns the device (tun2socks' gVisor stack inside the router), then `Daemon.configureTUN` runs `ip addr replace` and `ip link set ... up`. The device survives every failover; it is only recreated when its name/address/MTU change on reload. Its flows count as user traffic. Needs CAP_NET_ADMIN; host routing into the device is the operator's job (except for a sealed `listeners.bridge`, see below)
- **Bridge + DHCP** (`listeners.bridge`): a TUN device is L3 and can't be a bridge port (the old `tun.bridge` is now a validation error), so kudzu is an L3 endpoint on the bridge instead: `dhcp.EnsureBridge` (optionally creates it, `ip addr replace`, up, disables IPv6 on it) then `dhcp.Server` answers DHCPv4 on that device only (SO_BINDTODEVICE via insomniacslk/dhcp `server4`), advertising the bridge IP as router and the tun MTU. `daemon.reconcileBridge` starts/restarts/stops it on startup and hot-reload, independent of failover so leases survive it. Leases persist to `<dataDir>/dhcp-leases.json` (0600) and show in `kudzu status`
- **Bridge seal** (`internal/seal`, always on for a bridge, which therefore requires `listeners.tun`): `reconcileBridge` installs the seal *before* the bridge gets an address (if sealing fails the bridge is left untouched). Per bridge: nft table `inet kudzu_seal_<bridge>` (topology only: guest-to-guest allowed, IPv6 dropped, source pinned to the bridge subnet, tun is the only forward target in or out, the host answers only UDP 67), `ip rule iif <bridge> lookup <routeTable>` plus `... prohibit` one priority below it (never delete-then-add, so no unsealed window; an empty table falls through to prohibit = fail closed while the TUN is being recreated), `default dev <tun> table <routeTable>` re-applied by `Daemon.attachSeal` after every `configureTUN` and by a 2s `Seal.Watch` loop, per-interface `forwarding` (+ `rp_filter=2` on the tun) instead of the global `ip_forward`, and `DOCKER-USER` accepts when that chain exists. **The seal deliberately outlives kudzu**: shutdown, hot-reload removal or rename of the block never un-seal; the bridge just has no connectivity. `<dataDir>/seal-state.json` (0600) records every sealed bridge (and whether kudzu created it) and `kudzu unseal` closes the bridge first (flush address, down, delete if created) and then removes rules, table, DOCKER-USER accepts and the nft table. Private destination ranges are not filtered by the seal: the router sends private IPs direct, guest traffic included, so guests can reach the host's LAN
- **Bundle** (`kudzu bundle build|ls`, `cmd/kudzu/bundle.go`): `internal/bundle`'s zip appended past the ELF end, carrying each catalog core's release asset (and digest file) keyed by URL. `build` downloads and verifies exactly as `run` would (`cores.BundleCore`; `--core`, `--core-file`, `--platform`, `-o`/`--zip`) and reads the result back; `ls [-o table|yaml|json] [--verify]`. `run`, `test` and the OCI runtime call `useOwnBundle` (`bundle.Use(bundle.Self())`), so `EnsureBinary` installs from the bundle, still verified against the Core's pin; a broken bundle is fatal for `run`/`test`. The Docker image ships the bundled binary. Never strip a bundled binary
- **`kudzu explain [-r] [key]`**: `kubectl explain`-style config reference. With no key it shows the manifest envelope (`config.Envelope`); `spec` and `spec.<key>` (or just `<key>`) the spec. `config.Docs` (`internal/config/explain.go`) documents every spec key; `TestDocsCoverConfig` fails when a field is added to `Config` without a doc entry, so update both together
- **Cache**: every pool's fetched links written atomically to `cacheFile` (`{pools: ...}`; an old single-list file is ignored with a log line and rewritten); loaded at startup so the chain can start without network
- **Control socket**: the main loop publishes a `Status` snapshot into an atomic pointer; a goroutine serves it as JSON over a Unix socket (`controlSocket`, default `/run/kudzu/kudzu.sock` or `$XDG_RUNTIME_DIR/kudzu/kudzu.sock`) for `kudzu status`
- **Config safety**: `kudzu use` merges into the NodeConfig's spec of an existing config (preserves listens/settings, dedups subs/links; the envelope and inline Core documents are written back untouched; a flat config is refused); `bootstrap systemd`/`install` won't overwrite an existing config without a TTY confirmation or `--force`

## Config reference

The config file is a manifest stream (`internal/config.Parse`): exactly one `apiVersion: kudzu/v1alpha1`, `kind: NodeConfig` document (`metadata.name`, a DNS label shown by `kudzu status`; `spec` is `config.Config`, camelCase keys, decoded strictly), plus optional inline `Core`/`CoreConfig` documents, kept raw in `Cores.Inline` and loaded by the catalog after `cores.files` (so an edited inline core hot-reloads the catalog). A flat config from before manifests, an unknown kind, a second NodeConfig or a snake_case key fails to load. See `example-config.yaml`. Required fields: `spec.subscriptions[].url` (or links). Everything else has defaults.

Core binaries come from the catalog (`internal/cores`): `Core` manifests pin every platform's SHA-256 (xray also names its `.dgst`), and `EnsureBinary` verifies fail-closed before installing. There are no `xray_*`/`trusttunnel_*` config keys any more (a config carrying one fails to load); override with `cores.files` or `cores.binaries`. The OCI sidecar resolves its xray through the same catalog (`runtime.json` names the kudzu config). Files holding secrets (config, cache, unit configs) are written 0600; a non-loopback `listen` logs a warning because the inbounds are unauthenticated.

## Git commit rules

Format: `type: short description` (conventional commits, imperative mood, lowercase).

Types: `feat` `fix` `refactor` `chore` `docs` `test`

No co-author trailers. Tag releases as `vMAJOR.MINOR.PATCH`.
