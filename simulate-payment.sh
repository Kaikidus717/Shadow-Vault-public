#!/bin/bash
# Simulate a Monero payment to increase the storage quota for testing purposes.
# This script only works when SHADOW_VAULT_DEV_MODE=1 is set in the .env file.

# Check if an amount was provided, default to 1GB
AMOUNT_GB=${1:-1}

# Create a temporary file to store the cookie
COOKIE_FILE=$(mktemp)

echo "1. Getting session CSRF token..."
# We need to get a valid CSRF token. The easiest way is to hit the root or login page and extract it.
# We'll just login instead to keep things simple. Since this is for dev testing,
# please login to the UI first and copy your session cookie value if you want to run this manually.
# But let's build out a full login flow so this script works standalone

read -p "Enter your Vault ID / Mnemonic to simulate payment for: " MNEMONIC

if [ -z "$MNEMONIC" ]; then
    echo "Mnemonic is required."
    exit 1
fi

echo "Authenticating..."

csrf_resp=$(curl -s -c $COOKIE_FILE http://localhost:8080/api/auth/login)
# The login route requires CSRF but wait, the auth/login requires CSRF, this is tricky via curl.
# Actually, the user can just run this inside the browser console!

echo "--------------------------------------------------------"
echo "To simulate a payment, open your browser's Developer Tools (F12) while logged into Shadow Vault."
echo "Paste the following Javascript into the Console and hit Enter:"
echo ""
echo "fetch('/api/dev/simulate-payment', {"
echo "  method: 'POST',"
echo "  headers: {"
echo "    'Content-Type': 'application/json',"
echo "    'X-CSRF-Token': document.cookie.split('csrf_token=')[1]?.split(';')[0]"
echo "  },"
echo "  body: JSON.stringify({ amount_gb: $AMOUNT_GB })"
echo "}).then(res => res.json()).then(console.log);"
echo "--------------------------------------------------------"
echo "After running the script, refresh the page and your quota will be updated."
