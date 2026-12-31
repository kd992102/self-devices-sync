# Stage 1: Build cross-platform Obsidian Plugin bundle (main.js, manifest.json, styles.css)
FROM --platform=$BUILDPLATFORM node:22-alpine AS plugin-builder

WORKDIR /plugin
COPY plugin/package.json plugin/package-lock.json* ./
RUN npm ci

COPY plugin/ ./
RUN npm run build

# Stage 2: Build static Go server binary (supports linux/amd64 and linux/arm64)
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS go-builder

WORKDIR /src
COPY server/go.mod server/go.sum* ./
RUN go mod download

COPY server/ ./
ARG TARGETOS=linux
ARG TARGETARCH
ARG APP_VERSION=0.3.1
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w -X main.serverVersion=${APP_VERSION}" -o /out/obsidian-sync-server .

# Stage 3: Minimal runtime image (~30MB, includes git for optional plain-text Git Mirror)
FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata wget git \
    && addgroup -S app && adduser -S -G app app \
    && mkdir -p /data /app/plugin-dist && chown -R app:app /data /app

WORKDIR /app
COPY --from=go-builder /out/obsidian-sync-server /app/obsidian-sync-server
COPY --from=plugin-builder /plugin/dist/main.js /app/plugin-dist/main.js
COPY --from=plugin-builder /plugin/dist/manifest.json /app/plugin-dist/manifest.json
COPY --from=plugin-builder /plugin/dist/styles.css /app/plugin-dist/styles.css

USER app
VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null 2>&1 || exit 1

ENTRYPOINT ["/app/obsidian-sync-server"]
