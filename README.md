# kudzu

An unattended by design proxy daemon that runs proxy cores
(xray, AdGuard's trusttunnel_client, or any core described by a Core/CoreConfig manifest)
as a failover outbound proxy client, optionally chaining several proxies.
See `CLAUDE.md` for architecture details.

## Build

```sh
make build            # ./kudzu; downloads verified core binaries on first run
make build-bundled    # ./kudzu-bundled: the core binaries packed into the executable
make test             # unit tests
make e2e              # end-to-end: ./kudzu against local xray servers
```

A bundled binary installs its cores without network access (they are still
checked against the pinned SHA-256). Inspect one with `kudzu bundle ls --verify`.
Don't strip it: the bundle sits after the ELF end. The Docker image ships the
bundled binary.

`make e2e` runs the built binary unprivileged against local xray servers and an
origin, through subscriptions, chains, failover, the control socket and
hot-reload. The first run installs the pinned xray into `.e2e-cache` (needs
network); `KUDZU_E2E_XRAY=/path/to/xray` uses an existing one instead.

## Publish

```sh
IMAGE=registry.you.com/kudzu make docker-push
```

One-time buildx setup required for multi-arch images:

```sh
docker run --rm --privileged tonistiigi/binfmt --install all
docker buildx create --use
```

## Install on a host

The installer container writes only to the directories it needs — no root filesystem exposure. It requires `--privileged` and `--pid=host` so it can reload systemd on the host via `nsenter`.

**With an existing config:**

```sh
docker run --rm --privileged --pid=host \
  -v /usr/local/bin:/host/usr/local/bin \
  -v /etc/docker:/host/etc/docker \
  -v /etc/kudzu:/host/etc/kudzu \
  -v /etc/systemd/system:/host/etc/systemd/system \
  -v /path/to/config.yaml:/kudzu/config.yaml:ro \
  registry.you.com/kudzu:v0.8.0 \
  bootstrap install --root /host --config /kudzu/config.yaml --restart
```

**Without a config (writes skeleton to `/etc/kudzu/config.yaml`):**

```sh
docker run --rm --privileged --pid=host \
  -v /usr/local/bin:/host/usr/local/bin \
  -v /etc/docker:/host/etc/docker \
  -v /etc/kudzu:/host/etc/kudzu \
  -v /etc/systemd/system:/host/etc/systemd/system \
  registry.you.com/kudzu:v0.8.0 \
  bootstrap install --root /host --restart
```

Edit `/etc/kudzu/config.yaml` and add your subscription URLs, then:

```sh
sudo systemctl restart kudzu
```

## Configure

The config is a manifest: one `NodeConfig` document whose `spec` holds the
settings (see `example-config.yaml`; `kudzu explain spec` documents every key):

```yaml
apiVersion: kudzu/v1alpha1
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
  dataDir: /etc/kudzu
```

```sh
kudzu use https://example.com/your-subscription-url   # interactive picker
kudzu use "vless://uuid@host:443?security=tls#node"   # add a single link
```

`use` merges into an existing config rather than replacing it: your listeners and
other settings are preserved, and the new subscription/link is appended (deduped
by URL). If a subscription URL already exists with different settings you're asked
whether to replace it. A config with `pools` (below) is edited by hand; `use`
refuses to guess which pool a new entry belongs in.

## Chains

By default traffic leaves through one proxy, failing over across every link. To
chain proxies, group links into pools and name chains that list them in hop
order (in `spec`):

```yaml
spec:
  pools:
    entry: {subscriptions: [provider-a]}
    exit:  {subscriptions: [provider-b]}
  chains:
    main:  [entry, exit]
    short: [exit]
  listeners:
    - {name: private, type: socks, listen: 127.0.0.1:1080, route: main}
    - {name: fast,    type: socks, listen: 127.0.0.1:1081, route: main/0}
    - {name: web,     type: http,  listen: 127.0.0.1:8080, route: short}
```

The entry hop dials its server directly; each later hop reaches its server through
the hops before it, and traffic leaves from the last. Each hop fails over within
its own pool: when traffic stops, kudzu probes the chain hop by hop and replaces
only the hop that broke. Hops may run different cores, and every chain runs and
fails over on its own.

Each listener picks where its traffic leaves with `route`: `main` is the chain's
exit, `main/0` leaves after hop 0 (the entry alone), so one set of hops serves
both a long and a short path. A listener's failover only ever blames the hops
its traffic crosses. With a single chain `route` may be left out. Try a chain
before configuring it:

```sh
kudzu test --via 'tt://?...' 'vless://uuid@exit.example.com:443?security=tls#exit'
```

## Cores

xray (vless, vmess, trojan, shadowsocks) and trusttunnel (`tt://`) are built in.
Another core is a manifest away, with no code change: add its `Core` and
`CoreConfig` documents to the config file after the `NodeConfig` (separated by
`---`), or keep them in files:

```yaml
spec:
  cores:
    files: [/etc/kudzu/cores/sing-box.yaml]   # Core + CoreConfig documents
    prefer: {vless: sing-box}                 # when several cores take a link type
    binaries: {xray: /usr/local/bin/xray}     # run your own build (not digest-checked)
```

`kudzu explain spec.cores` documents the keys; `kudzu bundle ls -o yaml` prints
the built-in cores' manifests as a starting point.

### VPN cores: OpenVPN and openconnect (ocserv, AnyConnect)

`openvpn://` and `openconnect://` (or `oc://`) links run on the host's own
`openvpn` (2.6+) and `openconnect` (9+): install them from the distro's
packages. kudzu neither downloads nor bundles them, and a missing or too old
binary fails that hop's start (the pool moves on), not the daemon.

```
openvpn://[user:pass@]host[:1194]?proto=udp|tcp&profile=<base64url client profile>#name
openconnect://[user:pass@]host[:443][/path]?protocol=anyconnect&group=&servercert=sha256:...&address=#name
```

`kudzu link openvpn [--user U --password-file F] office.ovpn` prints one link per
`remote` of a profile. A profile is reduced to its crypto, timing and framing
options and its inline keys (`<ca>`, `<cert>`, `<key>`, `<tls-auth>`,
`<tls-crypt>`, ...); scripts, plugins, file references, routes and everything
else are dropped, since a profile from a subscription is untrusted.
`protocol` is any of openconnect's (`anyconnect` for ocserv, `gp`, `nc`, `pulse`,
`f5`, `fortinet`, `array`); `address` dials another address than the URL's host,
which still names the server for TLS.

Both clients only bring up a TUN device. kudzu gives each hop a private network
namespace (`kudzu-<id>`): the client runs kudzu as its up script, kudzu moves
the device into the namespace and configures it there, and serves the hop's
SOCKS5 ingress from inside it. The host's addresses and routes are never
touched, and when the tunnel drops its flows fail instead of leaking. This
needs root, or CAP_NET_ADMIN and CAP_SYS_ADMIN, plus `/dev/net/tun` and
`iproute2`; namespaces a crashed kudzu left behind are removed when it starts.
VPN hops chain like any other (`kudzu test --via 'vless://...' 'oc://...'`).

`bootstrap systemd`/`install` won't clobber an existing `/etc/kudzu/config.yaml`:
on a terminal it prompts, non-interactively it keeps the current file. Pass
`--force` to overwrite.

## Status

Query a running daemon over its control socket:

```sh
kudzu status          # human-readable summary
kudzu status --json   # machine-readable snapshot
```

Reports each chain (its hops' pools, links, cores and traffic, and its liveness
probe), each listener with its route, uptime and the last subscription refresh. The socket path defaults to
`/run/kudzu/kudzu.sock` (root) or `$XDG_RUNTIME_DIR/kudzu/kudzu.sock`, and can be
overridden with `controlSocket` in the config or `--socket`.

## Per-container routing

Any container started with `--runtime=kudzu` is transparently proxied. By default
**all** of its traffic goes through the proxy. To split traffic — send some SNIs or
subnets through the proxy and others directly — declare a policy with OCI
**annotations**. A per-container xray runs inside the container's network namespace,
sniffs the SNI/host, and routes each connection accordingly.

```yaml
# docker-compose.yml  (Compose v2.20+; use the service `annotations:` key)
services:
  app:
    image: myapp
    runtime: kudzu
    annotations:
      kudzu.route.default: proxy                 # proxy | direct | block (default: proxy)
      kudzu.route.proxy.domains: "netflix.com,youtube.com"
      kudzu.route.direct.domains: "internal.corp,.cn"
      kudzu.route.proxy.cidrs:  "104.16.0.0/12"
      kudzu.route.direct.cidrs: "10.0.0.0/8,192.168.0.0/16"
```

With `docker run`, pass each as `--annotation kudzu.route.default=proxy` etc.

> **Note:** kudzu reads the policy from OCI **annotations**, not Docker **labels**.
> Docker does not forward container `labels:` to the OCI runtime spec, so `labels:`
> are silently ignored — use `annotations:` (Compose) or `--annotation` (`docker run`).

Matching order is first-match-wins: proxy domains, direct domains, proxy CIDRs,
direct CIDRs, then `kudzu.route.default` for anything unmatched. Domain rules match
the sniffed SNI/host; CIDR rules match the destination IP. A container with no
`kudzu.route.*` annotations proxies everything (the default behavior).

Notes:
- **DNS** is routed by CIDR/default, not by domain (a raw DNS query has no sniffable
  SNI), so `proxy.domains` does not also proxy that domain's DNS lookup.
- Split routing is **fail-closed**: if the in-container xray cannot start, the
  container gets no direct/unproxied path.
