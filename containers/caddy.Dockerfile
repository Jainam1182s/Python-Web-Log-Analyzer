FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder
WORKDIR /build
# Compile upstream standard modules with patched dependencies. Keep Go checksum verification on.
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN go mod init local.invalid/edge && \
    go get github.com/caddyserver/caddy/v2/cmd/caddy@v2.11.9 \
        github.com/smallstep/certificates@v0.31.0 \
        github.com/klauspost/compress@v1.21.0 \
        go.opentelemetry.io/otel/sdk@v1.48.0 \
        go.opentelemetry.io/otel/sdk/log@v1.48.0 \
        go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploggrpc@v0.24.0 \
        go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp@v0.24.0 \
        go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc@v1.48.0 \
        go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp@v1.48.0 \
        go.opentelemetry.io/otel/exporters/otlp/otlptrace@v1.48.0 \
        go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc@v1.48.0 \
        go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp@v1.48.0 \
        golang.org/x/crypto@v0.62.0 golang.org/x/net@v0.65.0 && \
    go mod verify && \
    go build -trimpath -o /out/caddy github.com/caddyserver/caddy/v2/cmd/caddy

FROM caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0
RUN apk upgrade --no-cache
COPY --from=builder /out/caddy /usr/bin/caddy
RUN setcap cap_net_bind_service=+ep /usr/bin/caddy && caddy version
