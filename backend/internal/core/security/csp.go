package security

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// CSPPolicy defines the Content Security Policy type.
type CSPPolicy int

const (
	// CSPNoLeak is the strictest policy - no scripts allowed at all.
	// Use for pages that should have zero JavaScript (e.g., after breach).
	CSPNoLeak CSPPolicy = iota
	// CSPCommander allows scripts for the command center bridge.
	// Use for authenticated dashboard pages.
	CSPCommander
)

// NonceManager manages CSP nonces for requests.
type NonceManager struct {
	nonces map[string]string
	mu     sync.RWMutex
}

// NewNonceManager creates a new nonce manager.
func NewNonceManager() *NonceManager {
	return &NonceManager{
		nonces: make(map[string]string),
	}
}

// GenerateNonce creates a cryptographically secure nonce.
func GenerateNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// If crypto/rand fails, this is a critical system failure
		// Log error and use time-based fallback (still better than static string)
		// This should never happen on properly configured systems
		timeBytes := []byte(fmt.Sprintf("%d-%d", time.Now().UnixNano(), time.Now().Unix()))
		hash := sha256.Sum256(timeBytes)
		return base64.StdEncoding.EncodeToString(hash[:16])
	}
	return base64.StdEncoding.EncodeToString(b)
}

// GetCSPHeader returns the CSP header value with nonce support.
// For Svelte SPAs, we use nonce-based CSP to allow inline scripts securely.
func GetCSPHeader(policy CSPPolicy, nonce string) string {
	switch policy {
	case CSPCommander:
		// Svelte SPA with nonce-based CSP:
		// - script-src 'self' 'nonce-...' - allows external JS files and nonce-tagged inline scripts
		// - style-src 'self' 'unsafe-inline' - Svelte requires inline styles for component styling
		// - img-src 'self' data: - allows inline SVG data URIs
		// - report-uri - CSP violation reporting endpoint
		// Note: 'unsafe-inline' for styles is required by Svelte's CSS scoping mechanism
		if nonce != "" {
			return "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'nonce-" + nonce + "'; font-src 'self'; img-src 'self' data:; media-src 'self' data:; connect-src 'self'; object-src 'none'; frame-src 'none'; base-uri 'self'; form-action 'self'; report-uri /api/csp-report;"
		}
		// Fallback to 'unsafe-inline' if nonce not available (shouldn't happen)
		return "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; media-src 'self' data:; connect-src 'self'; object-src 'none'; frame-src 'none'; base-uri 'self'; form-action 'self'; report-uri /api/csp-report;"
	case CSPNoLeak:
		// Strictest policy - no scripts at all
		return "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'none'; font-src 'self'; img-src 'self' data:; media-src 'self' data:; connect-src 'self'; object-src 'none'; frame-src 'none'; base-uri 'self'; form-action 'self'; report-uri /api/csp-report;"
	default:
		return "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'none'; font-src 'self'; img-src 'self' data:; media-src 'self' data:; connect-src 'self'; object-src 'none'; frame-src 'none'; base-uri 'self'; form-action 'self'; report-uri /api/csp-report;"
	}
}

// AllowedOrigins contains the list of allowed CORS origins.
// For Tor hidden services, this should be configured dynamically.
var AllowedOrigins = []string{
	"", // Same-origin requests (empty origin for Tor hidden services)
}

// AddAllowedOrigin adds an origin to the allowed list.
func AddAllowedOrigin(origin string) {
	AllowedOrigins = append(AllowedOrigins, origin)
}

// isOriginAllowed checks if an origin is in the allowed list.
func isOriginAllowed(origin string) bool {
	// Allow same-origin requests (empty origin)
	if origin == "" {
		return true
	}
	// Allow requests from the same Tor hidden service
	if strings.HasSuffix(origin, ".onion") {
		return true
	}
	// Check against allowed list
	for _, allowed := range AllowedOrigins {
		if origin == allowed {
			return true
		}
		// Allow localhost for development
		if strings.HasPrefix(origin, "http://localhost") || strings.HasPrefix(origin, "http://127.0.0.1") {
			return true
		}
	}
	return false
}

// SecurityHeadersMiddleware adds security headers including CSP, HSTS, and others.
func SecurityHeadersMiddleware(policy CSPPolicy, nonceManager *NonceManager) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Generate nonce for this request
			nonce := GenerateNonce()

			// --- Content Security Policy ---
			cspHeader := GetCSPHeader(policy, nonce)
			w.Header().Set("Content-Security-Policy", cspHeader)

			// NOTE: HSTS header removed - pointless for Tor HTTP hidden services
			// Tor provides end-to-end encryption, HTTPS is not used

			// --- X-Content-Type-Options ---
			// Prevents MIME type sniffing
			w.Header().Set("X-Content-Type-Options", "nosniff")

			// --- X-Frame-Options ---
			// Prevents clickjacking
			w.Header().Set("X-Frame-Options", "DENY")

			// --- X-XSS-Protection ---
			// Enables browser's XSS filter (legacy but still useful)
			w.Header().Set("X-XSS-Protection", "1; mode=block")

			// --- Referrer-Policy ---
			// Controls how much referrer info is sent
			w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")

			// --- Permissions-Policy (formerly Feature-Policy) ---
			// Disable unnecessary browser features
			w.Header().Set("Permissions-Policy", "geolocation=(), microphone=(), camera=(), payment=(), usb=(), magnetometer=(), gyroscope=(), accelerometer=()")

			// --- Cache Control ---
			// Prevent caching of sensitive data
			w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, proxy-revalidate, max-age=0")
			w.Header().Set("Pragma", "no-cache")
			w.Header().Set("Expires", "0")

			// Store nonce in response header for frontend to use
			// The frontend must read this and add it to inline scripts
			w.Header().Set("X-CSP-Nonce", nonce)

			// --- CORS for API endpoints ---
			origin := r.Header.Get("Origin")
			if origin != "" && isOriginAllowed(origin) {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
				w.Header().Set("Access-Control-Allow-Methods", "POST, GET, OPTIONS, PUT, DELETE")
				w.Header().Set("Access-Control-Allow-Headers", "Accept, Content-Type, Content-Length, Accept-Encoding, X-CSRF-Token, Authorization, X-CSP-Nonce")
				w.Header().Set("Access-Control-Max-Age", "86400") // 24 hours
			}

			// Handle preflight requests
			if r.Method == "OPTIONS" {
				w.WriteHeader(http.StatusNoContent)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// GetNonceFromResponse extracts the nonce from response headers.
// This is a helper for server-side rendering.
func GetNonceFromResponse(w http.ResponseWriter) string {
	return w.Header().Get("X-CSP-Nonce")
}
