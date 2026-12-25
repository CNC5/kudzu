# kudzu

A proxy client daemon that keeps you connected. Give it subscription URLs or
proxy links; it serves local HTTP, SOCKS5, TUN or bridge listeners, switches to
the next working link when one dies, and can chain several proxies.

Supported links: vless, vmess, trojan, shadowsocks (via xray), TrustTunnel
(`tt://`), OpenVPN (`openvpn://`) and openconnect (`oc://`). Other cores, and
the link schemes they take, can be added with a manifest (mieru is
[an example](docs/cores/mieru.yaml)).

## Install

As a systemd service, from the Docker image:

```sh
docker run --rm --privileged --pid=host \
  -v /usr/local/bin:/host/usr/local/bin \
  -v /etc/docker:/host/etc/docker \
  -v /etc/kudzu:/host/etc/kudzu \
  -v /etc/systemd/system:/host/etc/systemd/system \
  ghcr.io/cnc5/kudzu:latest \
  bootstrap install --root /host --restart
# add -v /path/to/config.yaml:/kudzu/config.yaml:ro and
# --config /kudzu/config.yaml to install your own config
```

Then add your subscriptions to `/etc/kudzu/config.yaml` and
`sudo systemctl restart kudzu`. An existing config is never overwritten
without `--force`.

Or grab a prebuilt binary (linux amd64/arm64, cores bundled, checksums in
`sha256sums.txt`) from the GitHub releases, or build it yourself:
`go build -o kudzu ./cmd/kudzu`. An unbundled kudzu downloads and verifies its
proxy cores on first run.

## Quick start

```sh
kudzu use https://example.com/your-subscription-url   # pick links interactively
kudzu use "vless://uuid@host:443?security=tls#node"   # or add a single link
kudzu run
```

Point your apps at `127.0.0.1:8080` (HTTP) or `127.0.0.1:1080` (SOCKS5).
`kudzu use` merges into an existing config and keeps your other settings.

The config file looks like this (all keys: `example-config.yaml` or
`kudzu explain spec`):

```yaml
apiVersion: kudzu/v1
kind: NodeConfig
metadata:
  name: edge-1
spec:
  listeners:
    - {name: http, type: http, listen: 127.0.0.1:8080}
  subscriptions:
    - name: provider-a
      url: https://example.com/your-subscription-url
  refreshInterval: 6h
```

Edits to the file are applied live.

## Chains

To send traffic through several proxies, group links into pools and list the
pools in hop order:

```yaml
spec:
  pools:
    entry: {subscriptions: [provider-a]}
    exit:  {subscriptions: [provider-b]}
  chains:
    main:  [entry, exit]
  listeners:
    - {name: private, type: socks, listen: 127.0.0.1:1080, route: main}    # entry -> exit
    - {name: fast,    type: socks, listen: 127.0.0.1:1081, route: main/0}  # entry only
```

Each hop fails over within its own pool. When traffic stops, kudzu finds the
broken hop and replaces only that one. Try a chain before configuring it:

```sh
kudzu test --via 'tt://?...' 'vless://uuid@exit.example.com:443?security=tls#exit'
```

## Monitoring

```sh
kudzu status          # summary of chains, hops, listeners and traffic
kudzu status --json
kudzu tui             # live dashboard: fail over, pick links, read logs, edit config
kudzu diag            # which hop fails and why: Wi-Fi/router, path, server, DPI, core
kudzu history --since 48h --kind event   # past diagnoses; --kind sample for per-hop stats
kudzu history export --since 7d          # post-mortem: kudzu-health-<node>-<time>.md and .json
```

When a chain fails, kudzu works out why before failing over. A fault in the
host's own network (link down, no route, the router not answering, the uplink
dead) holds failover until the network is back, rather than cycling every
pool. What it may send to find out is the `diagnostics.visibility` profile,
asked for when a config is first written (`kudzu diag profile` changes it):
`passive` sends nothing, `inTunnelHeartbeat` checks through the tunnel only,
`directOnFault` adds direct checks of the router, the internet and the entry
server while a fault is open, and `directHeartbeat` runs those periodically
too. Diagnoses and per-hop stats are kept in `<dataDir>/history` (compressed
and indexed, about 300 KB a day for a three-hop chain).

These talk to the daemon's control socket (`/run/kudzu/kudzu.sock`, or
`$XDG_RUNTIME_DIR/kudzu/kudzu.sock` when not root).

## OpenVPN and openconnect

These links use the host's own `openvpn` (2.6+) and `openconnect` (9+), so
install them from your distro. kudzu needs root (or CAP_NET_ADMIN and
CAP_SYS_ADMIN), `/dev/net/tun` and `iproute2`. Each VPN runs in its own network
namespace: your host's routes stay untouched, and a dropped tunnel fails
instead of leaking traffic.

```sh
kudzu link openvpn --user alice --password-file pw.txt office.ovpn   # prints openvpn:// links
```

## Custom cores

xray, trusttunnel, openvpn and openconnect are built in. Any other core can be
added with `Core` and `CoreConfig` manifests, no code change needed. A
CoreConfig also declares the link schemes it parses (`links:`, a template per
scheme), so a new core brings its own links. `kudzu bundle ls -o yaml` prints
the built-in manifests as examples. [docs/cores/mieru.yaml](docs/cores/mieru.yaml)
is a complete one: the mieru client, taking `mierus://` share links.

```yaml
spec:
  cores:
    files: [/etc/kudzu/cores/mieru.yaml]
    prefer: {vless: sing-box}                 # when several cores take a link type
    binaries: {xray: /usr/local/bin/xray}     # use your own build (not digest-checked)
```

## Per-container routing

Containers started with `--runtime=kudzu` are proxied transparently, with
everything going through the proxy by default. Split traffic with OCI
annotations:

```yaml
services:
  app:
    image: myapp
    runtime: kudzu
    annotations:
      kudzu.route.default: proxy                 # proxy | direct | block
      kudzu.route.proxy.domains: "netflix.com,youtube.com"
      kudzu.route.direct.domains: "internal.corp"
      kudzu.route.direct.cidrs: "10.0.0.0/8,192.168.0.0/16"
```

- Use `annotations:` (or `docker run --annotation ...`), not `labels:`. Docker
  doesn't pass labels to the runtime.
- The first match wins, in this order: proxy domains, direct domains, proxy
  CIDRs, direct CIDRs, then the default.
- DNS lookups are routed by CIDR or the default, not by domain.
- Routing fails closed: if the container's proxy can't start, the container
  gets no direct path.
- Containers reach kudzu over the Docker bridge, so `bootstrap docker` needs
  a socks listener that isn't on loopback. The installer's skeleton config
  adds one named `docker` on `172.17.0.1:1080`. It is unauthenticated, so any
  container on the default bridge can use it.
- `--network host` is refused: the runtime never touches the host's routes.
  A container started with `--network container:X` uses X's proxy and loses
  it (without leaking) when X stops.

## Development

```sh
make build            # ./kudzu
make build-bundled    # ./kudzu-bundled: cores packed in, installs offline (don't strip it)
make test
make e2e              # end-to-end against local xray servers
make docker-push      # multi-arch image to $IMAGE (default ghcr.io/cnc5/kudzu)
```

Pushing a `vX.Y.Z-stable` tag on a commit on `main` releases it: tests, the
image on ghcr.io and the bundled binaries on a GitHub release
(`.github/workflows/release.yml`).

Architecture notes are in [`CLAUDE.md`](CLAUDE.md).

## License

[MIT](LICENSE)
