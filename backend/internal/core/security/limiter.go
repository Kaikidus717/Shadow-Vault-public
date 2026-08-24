package security

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// TrustedProxiesConfig holds configuration for trusted proxy IPs.
// When behind a trusted proxy, we can safely extract the real client IP
// from X-Forwarded-For headers.
type TrustedProxiesConfig struct {
	// Enabled determines whether to trust proxy headers
	Enabled bool
	// TrustedProxies is a list of IP addresses/CIDRs that are trusted proxies
	TrustedProxies []string
	// trustedNets is the parsed CIDR networks
	trustedNets []*net.IPNet
}

// DefaultTrustedProxies returns a config with localhost as the only trusted proxy.
// This is safe for Tor hidden services where the proxy runs locally.
func DefaultTrustedProxies() *TrustedProxiesConfig {
	return &TrustedProxiesConfig{
		Enabled: true,
		TrustedProxies: []string{
			"127.0.0.0/8",   // localhost
			"::1/128",       // localhost IPv6
			"10.0.0.0/8",    // private network
			"172.16.0.0/12", // private network
			"192.168.0.0/16", // private network
		},
	}
}

// IPRateLimiter handles rate limiting based on IP address.
type IPRateLimiter struct {
	ips            map[string]*visitor
	mu             sync.Mutex
	r              rate.Limit
	b              int
	trustedProxies *TrustedProxiesConfig
}

type visitor struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// NewIPRateLimiter creates a new rate limiter.
func NewIPRateLimiter(r rate.Limit, b int) *IPRateLimiter {
	return NewIPRateLimiterWithTrustedProxies(r, b, DefaultTrustedProxies())
}

// NewIPRateLimiterWithTrustedProxies creates a rate limiter with custom trusted proxy config.
func NewIPRateLimiterWithTrustedProxies(r rate.Limit, b int, trustedProxies *TrustedProxiesConfig) *IPRateLimiter {
	i := &IPRateLimiter{
		ips:            make(map[string]*visitor),
		r:              r,
		b:              b,
		trustedProxies: trustedProxies,
	}

	// Parse trusted proxy CIDRs
	if trustedProxies.Enabled && len(trustedProxies.TrustedProxies) > 0 {
		for _, cidr := range trustedProxies.TrustedProxies {
			_, net, err := net.ParseCIDR(cidr)
			if err == nil {
				trustedProxies.trustedNets = append(trustedProxies.trustedNets, net)
			}
		}
	}

	go i.cleanupVisitors()

	return i
}

// GetLimiter returns the rate limiter for a specific IP.
func (i *IPRateLimiter) GetLimiter(ip string) *rate.Limiter {
	i.mu.Lock()
	defer i.mu.Unlock()

	v, exists := i.ips[ip]
	if !exists {
		limiter := rate.NewLimiter(i.r, i.b)
		i.ips[ip] = &visitor{limiter, time.Now()}
		return limiter
	}

	v.lastSeen = time.Now()
	return v.limiter
}

func (i *IPRateLimiter) cleanupVisitors() {
	for {
		time.Sleep(time.Minute)

		i.mu.Lock()
		for ip, v := range i.ips {
			if time.Since(v.lastSeen) > 3*time.Minute {
				delete(i.ips, ip)
			}
		}
		i.mu.Unlock()
	}
}

// isTrustedProxy checks if an IP address is in the trusted proxy list.
func (c *TrustedProxiesConfig) isTrustedProxy(ip net.IP) bool {
	if !c.Enabled {
		return false
	}
	for _, net := range c.trustedNets {
		if net.Contains(ip) {
			return true
		}
	}
	return false
}

// GetRealIP extracts the real client IP from a request, handling proxies.
// SECURITY: Only trusts X-Forwarded-For header if the request comes from a trusted proxy.
// For Tor hidden services, the RemoteAddr is typically the Tor client identifier.
func GetRealIP(r *http.Request) string {
	return GetRealIPWithTrustedProxies(r, DefaultTrustedProxies())
}

// GetRealIPWithTrustedProxies extracts the real client IP with custom trusted proxy config.
func GetRealIPWithTrustedProxies(r *http.Request, config *TrustedProxiesConfig) string {
	// First, get the immediate source IP from RemoteAddr
	remoteIP, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remoteIP = r.RemoteAddr
	}

	// Parse the remote IP
	ip := net.ParseIP(remoteIP)
	if ip == nil {
		// Invalid IP, use as-is
		return remoteIP
	}

	// Only trust proxy headers if the request comes from a trusted proxy
	// This prevents IP spoofing via X-Forwarded-For header injection
	if config.isTrustedProxy(ip) {
		// Check X-Forwarded-For header (most common)
		// Format: client, proxy1, proxy2, ...
		// We want the first (leftmost) IP which is the original client
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			ips := strings.Split(xff, ",")
			if len(ips) > 0 {
				// Take the first IP and trim whitespace
				clientIP := strings.TrimSpace(ips[0])
				if clientIP != "" {
					// Validate it's a valid IP address
					if net.ParseIP(clientIP) != nil {
						return clientIP
					}
				}
			}
		}

		// Check X-Real-IP header (used by some proxies)
		if xri := r.Header.Get("X-Real-IP"); xri != "" {
			clientIP := strings.TrimSpace(xri)
			if net.ParseIP(clientIP) != nil {
				return clientIP
			}
		}

		// Check True-Client-IP header (used by Cloudflare)
		if tci := r.Header.Get("True-Client-IP"); tci != "" {
			clientIP := strings.TrimSpace(tci)
			if net.ParseIP(clientIP) != nil {
				return clientIP
			}
		}
	}

	// For Tor hidden services or untrusted sources, use RemoteAddr directly
	// This is the safest option as it cannot be spoofed
	return remoteIP
}

// LimitMiddleware is a middleware that applies rate limiting.
func LimitMiddleware(limiter *IPRateLimiter, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := GetRealIP(r)
		l := limiter.GetLimiter(ip)
		if !l.Allow() {
			http.Error(w, http.StatusText(http.StatusTooManyRequests), http.StatusTooManyRequests)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// AuthRateLimiter provides stricter rate limiting for authentication endpoints.
// This prevents brute force attacks on login/register.
type AuthRateLimiter struct {
	limiter *IPRateLimiter
	// Track failed attempts for account lockout
	failedAttempts map[string]int
	lockoutUntil   map[string]time.Time
	mu             sync.Mutex
	maxAttempts    int
	lockoutDuration time.Duration
}

// NewAuthRateLimiter creates a rate limiter specifically for auth endpoints.
// r = requests per second, b = burst size, maxAttempts = failed attempts before lockout
func NewAuthRateLimiter(r rate.Limit, b int, maxAttempts int, lockoutDuration time.Duration) *AuthRateLimiter {
	return &AuthRateLimiter{
		limiter:         NewIPRateLimiter(r, b),
		failedAttempts:  make(map[string]int),
		lockoutUntil:    make(map[string]time.Time),
		maxAttempts:     maxAttempts,
		lockoutDuration: lockoutDuration,
	}
}

// Allow checks if the request should be allowed.
func (a *AuthRateLimiter) Allow(r *http.Request) bool {
	ip := GetRealIP(r)

	// Check if IP is locked out
	a.mu.Lock()
	if lockoutTime, locked := a.lockoutUntil[ip]; locked {
		if time.Now().Before(lockoutTime) {
			a.mu.Unlock()
			return false
		}
		// Lockout expired, clear it
		delete(a.lockoutUntil, ip)
		delete(a.failedAttempts, ip)
	}
	a.mu.Unlock()

	// Check rate limit
	return a.limiter.GetLimiter(ip).Allow()
}

// RecordFailure records a failed authentication attempt.
// Returns true if the IP is now locked out.
func (a *AuthRateLimiter) RecordFailure(r *http.Request) bool {
	ip := GetRealIP(r)

	a.mu.Lock()
	defer a.mu.Unlock()

	a.failedAttempts[ip]++
	if a.failedAttempts[ip] >= a.maxAttempts {
		a.lockoutUntil[ip] = time.Now().Add(a.lockoutDuration)
		return true
	}
	return false
}

// RecordSuccess clears any failed attempts for the IP.
func (a *AuthRateLimiter) RecordSuccess(r *http.Request) {
	ip := GetRealIP(r)

	a.mu.Lock()
	defer a.mu.Unlock()

	delete(a.failedAttempts, ip)
	delete(a.lockoutUntil, ip)
}

// GetLockoutRemaining returns the remaining lockout time for an IP.
func (a *AuthRateLimiter) GetLockoutRemaining(r *http.Request) time.Duration {
	ip := GetRealIP(r)

	a.mu.Lock()
	defer a.mu.Unlock()

	if lockoutTime, locked := a.lockoutUntil[ip]; locked {
		remaining := time.Until(lockoutTime)
		if remaining > 0 {
			return remaining
		}
	}
	return 0
}

// AuthLimitMiddleware is middleware for auth endpoints with brute force protection.
func AuthLimitMiddleware(authLimiter *AuthRateLimiter, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !authLimiter.Allow(r) {
			remaining := authLimiter.GetLockoutRemaining(r)
			w.Header().Set("Retry-After", remaining.String())
			http.Error(w, "Too many failed attempts. Please try again later.", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}
