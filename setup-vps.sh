#!/bin/bash
# ==============================================================================
# Shadow Vault - 1-Click Deployment Script
# Use this on a fresh Ubuntu/Debian VPS to launch the entire stack.
# ==============================================================================

set -e

# --- Configuration ---
INSTALL_DIR="/opt/shadow-vault"
DOCKER_COMPOSE_VERSION="2.24.5"

# --- Colors ---
GREEN='\033[0-7;32m'
BLUE='\033[0-7;34m'
RED='\033[0-7;31m'
NC='\033[0m' # No Color

echo -e "${BLUE}=== Shadow Vault Deployment Initializing ===${NC}"

# 1. Install Docker & Docker Compose
if ! command -v docker &> /dev/null; then
    echo -e "${BLUE}[1/4] Installing Docker...${NC}"
    curl -fsSL https://get.docker.com -o get-docker.sh
    sh get-docker.sh
    rm get-docker.sh
fi

# 2. Setup Directory Structure
echo -e "${BLUE}[2/4] Setting up directories...${NC}"
mkdir -p "$INSTALL_DIR"
cd "$INSTALL_DIR"

# 3. Request Environment Variables
echo -e "${GREEN}Please provide the following security parameters:${NC}"
read -p "Global Salt (Press enter for random): " SALT
SALT=${SALT:-$(openssl rand -base64 32)}

read -p "Database Password (Press enter for random): " DBPASS
DBPASS=${DBPASS:-$(openssl rand -base64 16)}

# Save to .env
cat <<EOF > .env
SHADOW_VAULT_GLOBAL_SALT=$SALT
SHADOW_VAULT_DB_PASSWORD=$DBPASS
SHADOW_VAULT_DB_SALT=$(openssl rand -base64 16)
SHADOW_VAULT_TOR_SOCKS=tor-socks:9050
SHADOW_VAULT_MONERO_RPC_ENDPOINT=http://monero-wallet:18082/json_rpc
EOF

# 4. Final Launch
echo -e "${BLUE}[4/4] Starting containers...${NC}"
docker compose up -d

echo -e "${GREEN}SUCCESS! Shadow Vault is running.${NC}"
echo -e "Wait 30-60 seconds for Tor to generate your .onion address."
echo -e "To view your .onion address, run: ${BLUE}docker compose logs shadow-vault | grep .onion${NC}"
