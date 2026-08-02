VERSION := $(shell git describe --tags --always)
IMAGE   ?= harbor.lolava.xyz/kudzu/kudzu

TAG := $(shell git tag --points-at HEAD --sort=-version:refname | head -1)
ifeq ($(TAG),)
TAG := $(VERSION)
endif

.PHONY: build docker-build docker-push

build:
	go build -o kudzu ./cmd/kudzu

docker-build:
	docker buildx build --platform linux/amd64,linux/arm64 \
		-t "$(IMAGE):$(TAG)" .

docker-push:
	docker buildx build --platform linux/amd64,linux/arm64 \
		-t "$(IMAGE):$(TAG)" --push .
