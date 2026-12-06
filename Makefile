VERSION := $(shell git describe --tags --always)
IMAGE   ?= harbor.lolava.xyz/kudzu/kudzu

TAG := $(shell git tag --points-at HEAD --sort=-version:refname | head -1)
ifeq ($(TAG),)
TAG := $(VERSION)
endif

.PHONY: build build-bundled docker-build docker-push

build:
	go build -o kudzu ./cmd/kudzu

# kudzu with the cores' release assets appended (see `kudzu bundle ls`).
# Do not strip the result: the bundle sits past the ELF end.
build-bundled: build
	./kudzu bundle build -o kudzu-bundled

docker-build:
	docker buildx build --platform linux/amd64,linux/arm64 \
		-t "$(IMAGE):$(TAG)" .

docker-push:
	docker buildx build --platform linux/amd64,linux/arm64 \
		-t "$(IMAGE):$(TAG)" --push .
