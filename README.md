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
