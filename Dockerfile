FROM golang:1.25-alpine AS builder
RUN apk add --no-cache gcc musl-dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 go build \
    -ldflags '-linkmode external -extldflags "-static"' \
    -o /kudzu ./cmd/kudzu

FROM scratch
COPY --from=builder /kudzu /kudzu
ENTRYPOINT ["/kudzu"]
