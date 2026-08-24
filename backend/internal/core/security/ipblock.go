package security

import (
	"context"
	"net"
	"net/http"
	"sync"
	"time"
)

// IPBlocker manages blocked IPs for DDoS protection
type IPBlocker struct {
	blockedIPs         map[string]BlockedIPInfo
	mu                 sync.RWMutex
	autoBlock          bool
	autoBlockThreshold int // Number of violations before auto-block
	autoBlockDuration  time.Duration
	violations         map[string]int
	violationsMu       sync.Mutex
}

// BlockedIPInfo contains information about a blocked IP
type BlockedIPInfo struct {
	IP          string
	Reason      string
	BlockedAt   time.Time
	ExpiresAt   time.Time
	Violations  int
	AutoBlocked bool
}

// NewIPBlocker creates a new IP blocker
func NewIPBlocker(autoBlock bool, threshold int, duration time.Duration) *IPBlocker {
	blocker := &IPBlocker{
		blockedIPs:         make(map[string]BlockedIPInfo),
		autoBlock:          autoBlock,
		autoBlockThreshold: threshold,
		autoBlockDuration:  duration,
		violations:         make(map[string]int),
	}

	// Start cleanup goroutine
	go blocker.cleanupExpired()

	return blocker
}

// BlockIP blocks an IP address
func (b *IPBlocker) BlockIP(ip, reason string, duration time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()

	blockedIP := BlockedIPInfo{
		IP:          ip,
		Reason:      reason,
		BlockedAt:   time.Now(),
		ExpiresAt:   time.Now().Add(duration),
		AutoBlocked: false,
	}

	b.blockedIPs[ip] = blockedIP

	// Log the block
	LogSecurityEvent(context.Background(), EventIPBlocked, "", ip, map[string]interface{}{
		"reason":   reason,
		"duration": duration.String(),
		"expires":  blockedIP.ExpiresAt.Format(time.RFC3339),
	})
}

// UnblockIP removes an IP from the block list
func (b *IPBlocker) UnblockIP(ip string) {
	b.mu.Lock()
	defer b.mu.Unlock()

	delete(b.blockedIPs, ip)

	// Log the unblock
	LogSecurityEvent(context.Background(), EventIPUnblocked, "", ip, nil)
}

// IsBlocked checks if an IP is blocked
func (b *IPBlocker) IsBlocked(ip string) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()

	info, exists := b.blockedIPs[ip]
	if !exists {
		return false
	}

	// Check if block has expired
	if time.Now().After(info.ExpiresAt) {
		return false
	}

	return true
}

// GetBlockedIPs returns all currently blocked IPs
func (b *IPBlocker) GetBlockedIPs() []BlockedIPInfo {
	b.mu.RLock()
	defer b.mu.RUnlock()

	now := time.Now()
	var result []BlockedIPInfo
	for _, info := range b.blockedIPs {
		if now.Before(info.ExpiresAt) {
			result = append(result, info)
		}
	}
	return result
}

// RecordViolation records a security violation for an IP
// Returns true if the IP was auto-blocked
func (b *IPBlocker) RecordViolation(ip string, violationType string) bool {
	if !b.autoBlock {
		return false
	}

	b.violationsMu.Lock()
	defer b.violationsMu.Unlock()

	b.violations[ip]++

	if b.violations[ip] >= b.autoBlockThreshold {
		// Auto-block the IP
		b.BlockIP(ip, "auto-block: "+violationType, b.autoBlockDuration)
		delete(b.violations, ip)
		return true
	}

	return false
}

// ClearViolations clears violations for an IP (e.g., after successful auth)
func (b *IPBlocker) ClearViolations(ip string) {
	b.violationsMu.Lock()
	defer b.violationsMu.Unlock()
	delete(b.violations, ip)
}

// cleanupExpired periodically removes expired blocks
func (b *IPBlocker) cleanupExpired() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for range ticker.C {
		b.mu.Lock()
		now := time.Now()
		for ip, info := range b.blockedIPs {
			if now.After(info.ExpiresAt) {
				delete(b.blockedIPs, ip)
			}
		}
		b.mu.Unlock()
	}
}

// BlockMiddleware is middleware that blocks requests from blocked IPs
func BlockMiddleware(blocker *IPBlocker, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := GetRealIP(r)

		if blocker.IsBlocked(ip) {
			// Log the blocked attempt
			LogSecurityEventWithRequest(r.Context(), EventRateLimited, "", r, map[string]interface{}{
				"reason": "ip_blocked",
			})

			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"error": "access denied", "code": "IP_BLOCKED"}`))
			return
		}

		next.ServeHTTP(w, r)
	})
}

// IsPrivateIP checks if an IP address is private (local network)
func IsPrivateIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}

	// Check for localhost
	if ip.IsLoopback() {
		return true
	}

	// Check for private networks
	privateNetworks := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
		"::1/128",
		"fc00::/7",
	}

	for _, cidr := range privateNetworks {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		if network.Contains(ip) {
			return true
		}
	}

	return false
}

// GlobalIPBlocker is the global IP blocker instance
var GlobalIPBlocker *IPBlocker

// InitGlobalIPBlocker initializes the global IP blocker
func InitGlobalIPBlocker(autoBlock bool, threshold int, duration time.Duration) {
	GlobalIPBlocker = NewIPBlocker(autoBlock, threshold, duration)
}
