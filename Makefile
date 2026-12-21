VERSION := $(shell git describe --tags --always)
IMAGE   ?= harbor.lolava.xyz/kudzu/kudzu

TAG := $(shell git tag --points-at HEAD --sort=-version:refname | head -1)
ifeq ($(TAG),)
TAG := $(VERSION)
endif

.PHONY: build build-bundled test e2e docker-build docker-push

build:
	go build -o kudzu ./cmd/kudzu

# kudzu with the cores' release assets appended (see `kudzu bundle ls`).
# Do not strip the result: the bundle sits past the ELF end.
build-bundled: build
	./kudzu bundle build -o kudzu-bundled

test:
	go test ./...

# End to end: the built kudzu against local xray servers (e2e/). The pinned
# xray is installed into .e2e-cache on the first run (or set KUDZU_E2E_XRAY).
e2e: build
	KUDZU_BIN=$(CURDIR)/kudzu go test -tags e2e -count=1 -timeout 10m ./e2e/...

docker-build:
	docker buildx build --platform linux/amd64,linux/arm64 \
		-t "$(IMAGE):$(TAG)" .

docker-push:
	docker buildx build --platform linux/amd64,linux/arm64 \
		-t "$(IMAGE):$(TAG)" --push .
