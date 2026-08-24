# --- Stage 1: Build Frontend B (Svelte) ---
FROM node:20-slim AS frontend-builder
WORKDIR /app/frontend-b
COPY frontend-b/package*.json ./
RUN npm install
COPY frontend-b/ ./
RUN npm run build

# --- Stage 2: Build Backend (Go) ---
FROM golang:1.24-alpine AS backend-builder

# Install build dependencies
RUN apk add --no-cache \
    gcc \
    musl-dev \
    sqlite-dev \
    git

WORKDIR /app/backend
COPY backend/go.mod backend/go.sum ./

# Download dependencies
RUN go mod download

COPY backend/ ./

# Build with CGO for SQLite support
RUN CGO_ENABLED=1 go build -ldflags="-s -w" -o shadow-vault ./cmd/shadow-vault

# --- Stage 3: Final Production Image ---
FROM alpine:3.19

# Install runtime dependencies AND glibc compatibility for x86-64 host-built binary
RUN apk add --no-cache \
    ca-certificates \
    sqlite-libs \
    musl \
    gcompat

WORKDIR /app

COPY --from=backend-builder /app/backend/shadow-vault ./shadow-vault
COPY backend/web ./web
COPY frontend-a ./frontend-a
COPY backend/config.json ./config.json
COPY --from=frontend-builder /app/frontend-b/build ./web/static/b
# Copy Frontend A CSS directly (symlinks don't work in Docker)
COPY frontend-a/styles/theme.css ./web/static/css/theme.css
# Copy entrypoint script
COPY docker-entrypoint.sh /usr/local/bin/
RUN chmod +x /usr/local/bin/docker-entrypoint.sh && \
    mkdir -p shared data data/logs && chmod 700 shared data data/logs
EXPOSE 8080
ENV SHADOW_VAULT_MONERO_RPC_ENDPOINT="http://127.0.0.1:18083/json_rpc"
ENV PORT=8080
# Entrypoint auto-generates SHADOW_VAULT_GLOBAL_SALT if not set
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
