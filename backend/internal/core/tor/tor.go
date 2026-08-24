// Package tor centralizes all Tor client and onion service logic
// for Shadow Vault.
//
// This package is the single source of truth for:
//   - Tor process / daemon lifecycle management (from the app's POV)
//   - Onion service configuration and status reporting
//   - Network dialers/proxies used by other subsystems (Monero, RPC, etc.)
//
// Both Frontend A (raw HTML/CSS) and Frontend B (Svelte) must interact
// with Tor exclusively through this package to avoid duplication and
// security drift.
package tor

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Status represents the health and identity of the Tor connection.
type Status struct {
	Running bool   `json:"running"`
	Address string `json:"address"` // The .onion address
	Error   string `json:"error,omitempty"`
}

// DefaultSocksAddress is the default Tor SOCKS endpoint on most systems.
const DefaultSocksAddress = "127.0.0.1:9050"

// GetSocksAddress returns the Tor SOCKS address from environment or default.
func GetSocksAddress() string {
	if addr := os.Getenv("SHADOW_VAULT_TOR_SOCKS"); addr != "" {
		return addr
	}
	return DefaultSocksAddress
}

// OnionPath is the default location where the Tor daemon writes the
// hidden service hostname. In Docker, this is mapped to a shared volume.
const OnionPath = "/app/tor-keys/hostname"

// GetOnionAddress reads the hidden service hostname from the filesystem.
// It searches /app/tor-keys/ for any file named 'hostname' and returns the first one found.
// This handles cases where different Tor images use different directory structures.
func GetOnionAddress() string {
	// Root level check
	if data, err := os.ReadFile(OnionPath); err == nil {
		return strings.TrimSpace(string(data))
	}

	// Recursive search for cases where it's in a subdirectory (like goldy/tor-hidden-service)
	// We search up to 2 levels deep
	dirEntries, err := os.ReadDir(filepath.Dir(OnionPath))
	if err != nil {
		return ""
	}

	for _, entry := range dirEntries {
		if entry.IsDir() {
			subPath := filepath.Join(filepath.Dir(OnionPath), entry.Name(), "hostname")
			if data, err := os.ReadFile(subPath); err == nil {
				return strings.TrimSpace(string(data))
			}
		}
	}

	return ""
}

// CheckStatus performs a lightweight health check against the Tor
// SOCKS listener. It does not require control-port access and is
// safe to call frequently.
func CheckStatus(ctx context.Context, addr string) Status {
	if addr == "" {
		addr = GetSocksAddress()
	}

	dialer := &net.Dialer{
		Timeout: 2 * time.Second,
	}

	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return Status{
			Running: false,
			Address: addr,
			Error:   err.Error(),
		}
	}
	_ = conn.Close()

	// Try to get the onion address for status reporting
	onion := GetOnionAddress()

	return Status{
		Running: true,
		Address: onion,
	}
}
