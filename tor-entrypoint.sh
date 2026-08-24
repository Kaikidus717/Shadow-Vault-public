#!/bin/bash
set -e

# Create torrc config
cat > /etc/tor/torrc << 'EOF'
SocksPort 9050
DataDirectory /var/lib/tor
RunAsDaemon 1
# Reduce circuit build timeouts
CircuitBuildTimeout 10
# Use newer protocols
SafeSocks 0
# Logging
Log notice stdout
EOF

# Start Tor
exec /usr/bin/tor -f /etc/tor/torrc
