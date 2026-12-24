# syntax=docker/dockerfile:1

FROM golang:1.26-bookworm AS builder
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
COPY go.mod go.sum ./
COPY vendor ./vendor
COPY . .
RUN go build -mod=vendor -trimpath -ldflags="-s -w" -o /out/data-assess ./cmd/server \
 && go build -mod=vendor -trimpath -ldflags="-s -w" -o /out/mcp-demo ./cmd/mcp-demo

FROM debian:bookworm-slim
LABEL org.opencontainers.image.authors="Acczdy" \
      org.opencontainers.image.title="HengJian Compliance" \
      org.opencontainers.image.version="1.2.3" \
      org.opencontainers.image.source="https://github.com/Acczdy/HengJianCompliance" \
      org.opencontainers.image.licenses="Apache-2.0 AND LicenseRef-MITNC-1.1"
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates tzdata poppler-utils \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /out/data-assess /app/data-assess
COPY --from=builder /out/mcp-demo /app/mcp-demo
COPY skills /app/skills
COPY examples /app/examples
COPY builtin /app/builtin
RUN mkdir -p /app/data
ENV PORT=8092 \
    DATA_DIR=/app/data \
    SKILLS_DIR=/app/skills \
    TZ=Asia/Shanghai
VOLUME ["/app/data"]
EXPOSE 8092
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/app/data-assess", "-healthcheck", "-port", "8092"]
CMD ["/app/data-assess", "-port", "8092", "-data", "/app/data", "-skills", "/app/skills"]
