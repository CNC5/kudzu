FROM golang:1.26-alpine AS builder
RUN apk add --no-cache gcc musl-dev git
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 go build \
    -ldflags '-linkmode external -extldflags "-static"' \
    -o /kudzu ./cmd/kudzu
# Pack the cores' release assets (verified against their pins) into the
# binary, so the image runs without fetching them. The builder runs as the
# target platform, so the bundle matches it. Never strip after this step:
# the bundle sits past the ELF end.
RUN /kudzu bundle build -o /kudzu-bundled

# `--target binary --output type=local,...` exports just the bundled binary
# (the release workflow's GitHub release assets).
FROM scratch AS binary
COPY --from=builder /kudzu-bundled /kudzu

FROM scratch
COPY --from=builder /kudzu-bundled /kudzu
ENTRYPOINT ["/kudzu"]
