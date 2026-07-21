# kudzu

Server-side daemon that manages xray-core as a load-balancing outbound proxy client. See `CLAUDE.md` for architecture details.

## Build

```sh
make build
```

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

```sh
kudzu use https://example.com/your-subscription-url   # interactive picker
kudzu use "vless://uuid@host:443?security=tls#node"   # add a single link
```

`use` merges into an existing config rather than replacing it: your listens and
other settings are preserved, and the new subscription/link is appended (deduped
by URL). If a subscription URL already exists with different settings you're asked
whether to replace it.

`bootstrap systemd`/`install` won't clobber an existing `/etc/kudzu/config.yaml`:
on a terminal it prompts, non-interactively it keeps the current file. Pass
`--force` to overwrite.

## Status

Query a running daemon over its control socket:

```sh
kudzu status          # human-readable summary
kudzu status --json   # machine-readable snapshot
```

Reports the active proxy, proxy count, whether xray is up, listen addresses,
uptime, and last subscription refresh. The socket path defaults to
`/run/kudzu/kudzu.sock` (root) or `$XDG_RUNTIME_DIR/kudzu/kudzu.sock`, and can be
overridden with `control_socket` in the config or `--socket`.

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
