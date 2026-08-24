package security

import (
	"context"
	"log"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// ConnectionLimiter limits the total number of concurrent connections.
// This protects against connection exhaustion attacks.
type ConnectionLimiter struct {
	maxConnections    int64
	activeConnections int64
	connections       map[string]int64 // IP -> count
	mu                sync.RWMutex
	waitTimeout       time.Duration
}

// NewConnectionLimiter creates a new connection limiter.
// maxConnections is the total maximum concurrent connections.
func NewConnectionLimiter(maxConnections int64) *ConnectionLimiter {
	return &ConnectionLimiter{
		maxConnections: maxConnections,
		connections:    make(map[string]int64),
		waitTimeout:    5 * time.Second,
	}
}

// Wait waits for a connection slot to be available.
// Returns true if a slot was acquired, false if timeout or server shutting down.
func (cl *ConnectionLimiter) Wait(ctx context.Context, ip string) bool {
	// Check if we can immediately acquire
	if atomic.LoadInt64(&cl.activeConnections) < cl.maxConnections {
		cl.acquire(ip)
		return true
	}

	// Wait for a slot with timeout
	ctx, cancel := context.WithTimeout(ctx, cl.waitTimeout)
	defer cancel()

	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
			if atomic.LoadInt64(&cl.activeConnections) < cl.maxConnections {
				cl.acquire(ip)
				return true
			}
		}
	}
}

// acquire increments the connection counter.
func (cl *ConnectionLimiter) acquire(ip string) {
	atomic.AddInt64(&cl.activeConnections, 1)
	cl.mu.Lock()
	cl.connections[ip]++
	cl.mu.Unlock()
}

// Release decrements the connection counter.
func (cl *ConnectionLimiter) Release(ip string) {
	atomic.AddInt64(&cl.activeConnections, -1)
	cl.mu.Lock()
	if cl.connections[ip] > 0 {
		cl.connections[ip]--
	}
	cl.mu.Unlock()
}

// ActiveConnections returns the current number of active connections.
func (cl *ConnectionLimiter) ActiveConnections() int64 {
	return atomic.LoadInt64(&cl.activeConnections)
}

// ConnectionsByIP returns the number of connections from a specific IP.
func (cl *ConnectionLimiter) ConnectionsByIP(ip string) int64 {
	cl.mu.RLock()
	defer cl.mu.RUnlock()
	return cl.connections[ip]
}

// MaxConnections returns the maximum allowed connections.
func (cl *ConnectionLimiter) MaxConnections() int64 {
	return cl.maxConnections
}

// ConnectionLimitMiddleware wraps an http.Handler with connection limiting.
// If the connection limit is reached, it returns 503 Service Unavailable.
func ConnectionLimitMiddleware(limiter *ConnectionLimiter, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := GetClientIP(r)

		// Try to acquire a connection slot
		if !limiter.Wait(r.Context(), ip) {
			log.Printf("Connection limit reached, rejecting request from %s", ip)
			http.Error(w, "Service temporarily unavailable - connection limit reached", http.StatusServiceUnavailable)
			return
		}

		// Release the connection when done
		defer limiter.Release(ip)

		next.ServeHTTP(w, r)
	})
}

// PerIPConnectionLimiter limits connections per IP address.
type PerIPConnectionLimiter struct {
	maxPerIP    int64
	connections map[string]int64
	mu          sync.RWMutex
}

// NewPerIPConnectionLimiter creates a per-IP connection limiter.
func NewPerIPConnectionLimiter(maxPerIP int64) *PerIPConnectionLimiter {
	return &PerIPConnectionLimiter{
		maxPerIP:    maxPerIP,
		connections: make(map[string]int64),
	}
}

// TryAcquire attempts to acquire a connection slot for the given IP.
// Returns true if successful, false if the IP has too many connections.
func (p *PerIPConnectionLimiter) TryAcquire(ip string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.connections[ip] >= p.maxPerIP {
		return false
	}

	p.connections[ip]++
	return true
}

// Release releases a connection slot for the given IP.
func (p *PerIPConnectionLimiter) Release(ip string) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.connections[ip] > 0 {
		p.connections[ip]--
		if p.connections[ip] == 0 {
			delete(p.connections, ip)
		}
	}
}

// PerIPConnectionLimitMiddleware limits concurrent connections per IP.
func PerIPConnectionLimitMiddleware(limiter *PerIPConnectionLimiter, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := GetClientIP(r)

		if !limiter.TryAcquire(ip) {
			log.Printf("Per-IP connection limit reached for %s", ip)
			http.Error(w, "Too many connections from your IP", http.StatusTooManyRequests)
			return
		}

		defer limiter.Release(ip)
		next.ServeHTTP(w, r)
	})
}

// GetClientIP extracts the client IP from a request.
// It checks X-Forwarded-For, X-Real-IP, and falls back to RemoteAddr.
func GetClientIP(r *http.Request) string {
	// Check X-Forwarded-For header (may contain multiple IPs)
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		// Take the first IP (original client)
		if idx := len(xff); idx > 0 {
			ips := splitIPs(xff)
			if len(ips) > 0 && ips[0] != "" {
				return ips[0]
			}
		}
	}

	// Check X-Real-IP header
	if xri := r.Header.Get("X-Real-IP"); xri != "" {
		return xri
	}

	// Fall back to RemoteAddr
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

// splitIPs splits a comma-separated list of IPs.
func splitIPs(s string) []string {
	var ips []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ',' {
			ip := trimSpace(s[start:i])
			if ip != "" {
				ips = append(ips, ip)
			}
			start = i + 1
		}
	}
	return ips
}

// trimSpace trims whitespace from a string.
func trimSpace(s string) string {
	start := 0
	end := len(s)
	for start < end && isSpace(s[start]) {
		start++
	}
	for end > start && isSpace(s[end-1]) {
		end--
	}
	return s[start:end]
}

// isSpace reports whether the byte is a whitespace character.
func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}
