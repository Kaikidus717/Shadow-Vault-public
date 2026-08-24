#!/bin/bash
# Simulate a Monero webhook payment directly to the backend.
# This uses the built-in development simulation bypass (requires SHADOW_VAULT_DEV_MODE=1).
# No browser or CSRF tokens required.

set -e

# Configuration
PORT=8080
URL="http://localhost:${PORT}/api/billing/webhook"

echo "=== Monero Payment Webhook Simulator ==="
echo "Note: You can find your User ID in the System Settings page."
echo ""

read -p "Enter the User ID (Vault ID) to increase quota for: " USER_ID

if [ -z "$USER_ID" ]; then
    echo "User ID is required."
    exit 1
fi

read -p "Enter amount in GB to add (default 10): " AMOUNT_GB
AMOUNT_GB=${AMOUNT_GB:-10}

# 1 GB = 1024 * 1024 * 1024 bytes = 1,073,741,824 bytes
# The webhook interprets amount in piconero where 1 piconero = 1 byte
# So we need to send the exact byte amount.
# Bc calculator to avoid bash parsing float errors or integer overflows
BYTES=$(echo "$AMOUNT_GB * 1024 * 1024 * 1024" | bc | cut -d'.' -f1)

# Format the payload values
TX_HASH="sim_$(date +%s)_$RANDOM"
PAYMENT_ID="shadowvault_${USER_ID}_$(date +%s)"
TIMESTAMP=$(date +%s)

echo ""
echo "Simulating payment of $AMOUNT_GB GB (10,737,418,240 bytes)..."
echo "Sending webhook to $URL..."

curl -i -X POST "$URL" \
  -H "Content-Type: application/json" \
  -H "X-Webhook-Signature: simulation-bypass" \
  -d "{
    \"tx_hash\": \"$TX_HASH\",
    \"amount\": $BYTES,
    \"payment_id\": \"$PAYMENT_ID\",
    \"block_height\": 1234567,
    \"timestamp\": $TIMESTAMP
  }"

echo ""
echo "Simulation request sent. Check the output above for the server response."
echo "If you saw a 'status: processed' message, the quota is updated."
echo "If you see HTML, the server didn't recognize the route (did you rebuild with --build?)."
