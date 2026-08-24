#!/bin/sh
# NOTE: This script is DEPRECATED.
# The docker-compose.yml now uses the Seth for Privacy Docker image directly
# with command-line arguments. This script is kept for reference only.
#
# The monero-wallet container is configured in docker-compose.yml with:
#   - image: ghcr.io/sethforprivacy/simple-monero-wallet-rpc:latest
#   - Environment variables from .env (SHADOW_VAULT_MONERO_*)
#   - Direct command arguments (--daemon-address, --wallet-file, etc.)
#
# To modify Monero configuration, update .env or docker-compose.yml
# instead of this script.

echo "WARNING: This script is deprecated. See docker-compose.yml for current config."
echo "The Seth for Privacy image is started directly via docker-compose command args."

# Exit with error to prevent accidental usage
exit 1
