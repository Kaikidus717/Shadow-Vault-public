#!/bin/sh
# Shadow Vault Docker Entrypoint
# Auto-generates required environment variables if not set

set -e

# Generate a random base64 string
generate_salt() {
    # Use /dev/urandom to generate 32 bytes and base64 encode
    head -c 32 /dev/urandom | base64
}

# Check and set SHADOW_VAULT_GLOBAL_SALT (REQUIRED)
if [ -z "$SHADOW_VAULT_GLOBAL_SALT" ]; then
    export SHADOW_VAULT_GLOBAL_SALT=$(generate_salt)
    echo "⚠️  WARNING: SHADOW_VAULT_GLOBAL_SALT not set. Auto-generated for this session."
    echo "   For production, set this in .env file to persist across restarts."
fi

# Set Tor SOCKS address for Docker networking
# This allows the app to connect to the tor-socks container
if [ -z "$SHADOW_VAULT_TOR_SOCKS" ]; then
    export SHADOW_VAULT_TOR_SOCKS="tor-socks:9050"
    echo "ℹ️  INFO: SHADOW_VAULT_TOR_SOCKS not set. Using default: tor-socks:9050"
fi

# DB encryption is DISABLED by default because it requires SQLCipher-compiled driver.
# Your files are STILL encrypted with AES-GCM - only metadata (filenames, sizes) is visible.
# To enable DB encryption, you need to:
# 1. Build with SQLCipher support (requires libsqlcipher-dev)
# 2. Set SHADOW_VAULT_DB_PASSWORD and SHADOW_VAULT_DB_SALT in .env

# Unset DB encryption vars to prevent errors with plain SQLite
if [ -n "$SHADOW_VAULT_DB_PASSWORD" ]; then
    echo "⚠️  NOTE: SHADOW_VAULT_DB_PASSWORD is set but SQLCipher is not available."
    echo "   Disabling DB encryption. Files remain encrypted with AES-GCM."
    unset SHADOW_VAULT_DB_PASSWORD
    unset SHADOW_VAULT_DB_SALT
fi

# Create required directories if they don't exist
mkdir -p /app/data /app/shared /app/data/logs
chmod 700 /app/data /app/shared /app/data/logs 2>/dev/null || true

# Display startup info
echo "================================================"
echo "  🛡️ Shadow Vault Initializing"
echo "================================================"
echo "  🏠 Local: http://localhost:${PORT:-8080}"
echo "  📂 Data: /app/data"
echo "  🌐 Tor Proxy: ${SHADOW_VAULT_TOR_SOCKS}"
echo "================================================"

# Background loop to wait for .onion address
(
    echo "  ⏳ Waiting for .onion address..."
    for i in $(seq 1 60); do
        ONION_PATH=$(find /app/tor-keys -name "hostname" | head -n 1)
        if [ -n "$ONION_PATH" ]; then
            ONION_ADDR=$(cat "$ONION_PATH")
            echo "  ================================================"
            echo "  🌐 ONION SERVICE ACTIVE"
            echo "  🔗 http://$ONION_ADDR"
            echo "  ================================================"
            break
        fi
        sleep 2
    done
) &

# Execute the main application
exec ./shadow-vault
