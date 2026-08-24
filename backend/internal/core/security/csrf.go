package security

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// CSRF token storage with expiration
type csrfToken struct {
	value     string
	expiresAt time.Time
}

var (
	csrfTokens      = make(map[string]csrfToken)
	csrfTokensMu    sync.RWMutex
	csrfTokenTTL    = 30 * time.Minute
	csrfTokenLength = 32
)

// generateRandomHex generates a cryptographically secure random hex string
func generateRandomHex(length int) (string, error) {
	bytes := make([]byte, length)
	n, err := rand.Read(bytes)
	if err != nil || n != length {
		return "", fmt.Errorf("csrf: crypto/rand failed: %w", err)
	}
	return hex.EncodeToString(bytes), nil
}

// GenerateCSRFToken creates a new CSRF token and returns it
// The token is stored with expiration time keyed by the provided sessionID
func GenerateCSRFToken(sessionID string) (string, error) {
	token, err := generateRandomHex(csrfTokenLength)
	if err != nil {
		return "", err
	}

	csrfTokensMu.Lock()
	defer csrfTokensMu.Unlock()

	csrfTokens[sessionID] = csrfToken{
		value:     token,
		expiresAt: time.Now().Add(csrfTokenTTL),
	}

	return token, nil
}

// ValidateCSRFToken checks if the provided token matches the stored token for the session
func ValidateCSRFToken(sessionID, token string) bool {
	csrfTokensMu.RLock()
	defer csrfTokensMu.RUnlock()

	stored, exists := csrfTokens[sessionID]
	if !exists {
		return false
	}

	// Check expiration
	if time.Now().After(stored.expiresAt) {
		return false
	}

	// Constant-time comparison to prevent timing attacks
	return subtle.ConstantTimeCompare([]byte(stored.value), []byte(token)) == 1
}

// DeleteCSRFToken removes a CSRF token (on logout)
func DeleteCSRFToken(sessionID string) {
	csrfTokensMu.Lock()
	defer csrfTokensMu.Unlock()
	delete(csrfTokens, sessionID)
}

// CleanExpiredCSRFTokens removes all expired tokens
func CleanExpiredCSRFTokens() {
	csrfTokensMu.Lock()
	defer csrfTokensMu.Unlock()

	now := time.Now()
	for sessionID, token := range csrfTokens {
		if now.After(token.expiresAt) {
			delete(csrfTokens, sessionID)
		}
	}
}

// StartCSRFCleanup starts a goroutine that periodically cleans expired tokens
func StartCSRFCleanup(interval time.Duration) chan struct{} {
	stop := make(chan struct{})
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				CleanExpiredCSRFTokens()
			case <-stop:
				return
			}
		}
	}()
	return stop
}

// CSRFMiddleware provides CSRF protection for HTML forms
// It generates a token and adds it to the request context
func CSRFMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Skip validation for safe methods
		if r.Method == "GET" || r.Method == "HEAD" || r.Method == "OPTIONS" {
			next(w, r)
			return
		}

		// Validate CSRF token using double-submit pattern
		if !ValidateCSRFDoubleSubmit(r) {
			http.Error(w, `{"error": "CSRF validation failed", "code": "CSRF_INVALID"}`, http.StatusForbidden)
			return
		}

		next(w, r)
	}
}

// GetCSRFTokenFromRequest retrieves or generates a CSRF token for the current session
func GetCSRFTokenFromRequest(r *http.Request) string {
	cookie, err := r.Cookie("session")
	if err != nil {
		// No session yet, generate a temporary token for anonymous forms
		token, err := GenerateCSRFToken("anonymous-" + r.RemoteAddr)
		if err != nil {
			return ""
		}
		return token
	}
	token, err := GenerateCSRFToken(cookie.Value)
	if err != nil {
		return ""
	}
	return token
}

// ValidateCSRFFromRequest validates CSRF token from form data
func ValidateCSRFFromRequest(r *http.Request) bool {
	cookie, err := r.Cookie("session")
	if err != nil {
		// Check anonymous token
		return ValidateCSRFToken("anonymous-"+r.RemoteAddr, r.FormValue("csrf_token"))
	}
	return ValidateCSRFToken(cookie.Value, r.FormValue("csrf_token"))
}

// ValidateCSRFForAnonymous validates CSRF token for anonymous users (login/register)
func ValidateCSRFForAnonymous(r *http.Request, sessionKey string) bool {
	return ValidateCSRFToken("anonymous-"+r.RemoteAddr, sessionKey)
}

// GetTokenCount returns the number of stored CSRF tokens (for monitoring)
func GetTokenCount() int {
	csrfTokensMu.RLock()
	defer csrfTokensMu.RUnlock()
	return len(csrfTokens)
}

// ErrCSRFTokenMissing is returned when CSRF token is not provided
var ErrCSRFTokenMissing = errors.New("CSRF token missing")

// ErrCSRFTokenInvalid is returned when CSRF token validation fails
var ErrCSRFTokenInvalid = errors.New("CSRF token invalid")

// === Tor-Compatible Double-Submit CSRF Pattern ===
// This pattern works without JavaScript needing to read cookies,
// making it compatible with Tor hidden services and strict CSP.

// SetCSRFCookie sets a CSRF token cookie for double-submit pattern
// This is Tor-compatible as it doesn't require Secure=true (Tor uses HTTP internally)
// The cookie is readable by JavaScript (HttpOnly=false) for frontend-b to read and send as header.
// This implements a stateless double-submit pattern to avoid global collisions.
func SetCSRFCookie(w http.ResponseWriter) string {
	token, err := generateRandomHex(csrfTokenLength)
	if err != nil {
		// Log error but continue with empty token - cookie will still be set
		token = ""
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "csrf_token",
		Value:    token,
		Path:     "/",
		HttpOnly: false, // Must be false so JavaScript can read it for headers
		Secure:   false, // Must be false for Tor HTTP access
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(csrfTokenTTL.Seconds()),
	})

	return token
}

// ValidateCSRFDoubleSubmit validates CSRF using the double-submit cookie pattern
// Works by comparing the cookie value with either:
// 1. X-CSRF-Token header (preferred for AJAX/API)
// 2. csrf_token form field (for traditional form submissions)
// This is Tor-compatible and works with HttpOnly session cookies
func ValidateCSRFDoubleSubmit(r *http.Request) bool {
	// Get token from cookie
	cookie, err := r.Cookie("csrf_token")
	if err != nil {
		return false
	}

	// Get token from header (preferred)
	headerToken := r.Header.Get("X-CSRF-Token")

	// Fallback: get from form field
	if headerToken == "" {
		headerToken = r.FormValue("csrf_token")
	}

	if headerToken == "" {
		return false
	}

	// Constant-time comparison to prevent timing attacks
	return subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(headerToken)) == 1
}

// CSRFProtected wraps a handler with CSRF validation for state-changing operations
// For Tor compatibility, it uses double-submit pattern instead of server-side session tokens
func CSRFProtected(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Only validate on state-changing methods
		if r.Method != "GET" && r.Method != "HEAD" && r.Method != "OPTIONS" {
			if !ValidateCSRFDoubleSubmit(r) {
				http.Error(w, `{"error": "CSRF validation failed", "code": "CSRF_INVALID"}`, http.StatusForbidden)
				return
			}
		}
		next(w, r)
	}
}

// GetCSRFTokenFromCookie extracts the CSRF token from the request cookie
// Useful for embedding in forms for Frontend A (JS-free)
func GetCSRFTokenFromCookie(r *http.Request) string {
	cookie, err := r.Cookie("csrf_token")
	if err != nil {
		return ""
	}
	return cookie.Value
}
