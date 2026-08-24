package security

import (
	"bytes"
	"html"
	"image"
	"image/jpeg"
	"image/png"
	"regexp"
	"strings"
	"unicode"
)

// SanitizationConfig holds configuration for input sanitization
type SanitizationConfig struct {
	MaxStringLength   int
	AllowHTML         bool
	AllowSpecialChars bool
}

// DefaultSanitizationConfig provides sensible defaults
var DefaultSanitizationConfig = SanitizationConfig{
	MaxStringLength:   10000,
	AllowHTML:         false,
	AllowSpecialChars: true,
}

// SanitizeString removes potentially dangerous characters from input
func SanitizeString(input string, config SanitizationConfig) string {
	// Truncate to max length
	if len(input) > config.MaxStringLength {
		input = input[:config.MaxStringLength]
	}

	// Remove null bytes
	input = strings.ReplaceAll(input, "\x00", "")

	// Remove control characters except newlines and tabs
	input = removeControlChars(input)

	// If HTML is not allowed, escape HTML entities
	if !config.AllowHTML {
		input = EscapeHTML(input)
	}

	return strings.TrimSpace(input)
}

// removeControlChars removes control characters except newlines and tabs
func removeControlChars(input string) string {
	var result strings.Builder
	for _, r := range input {
		if r == '\n' || r == '\t' || r == '\r' || !unicode.IsControl(r) {
			result.WriteRune(r)
		}
	}
	return result.String()
}

// EscapeHTML escapes HTML special characters using the standard library
func EscapeHTML(input string) string {
	return html.EscapeString(input)
}

// SanitizeFilename removes dangerous characters from filenames
func SanitizeFilename(filename string) string {
	// Remove path separators and null bytes
	filename = strings.ReplaceAll(filename, "/", "")
	filename = strings.ReplaceAll(filename, "\\", "")
	filename = strings.ReplaceAll(filename, "\x00", "")

	// Remove leading dots (hidden files)
	for strings.HasPrefix(filename, ".") {
		filename = strings.TrimPrefix(filename, ".")
	}

	// Limit length
	if len(filename) > 255 {
		filename = filename[:255]
	}

	// Remove any remaining dangerous characters
	dangerous := regexp.MustCompile(`[<>:"|?*\x00-\x1f]`)
	filename = dangerous.ReplaceAllString(filename, "_")

	return filename
}

// SanitizeEmail validates and sanitizes email addresses
func SanitizeEmail(email string) string {
	email = strings.TrimSpace(email)
	email = strings.ToLower(email)

	// Basic email validation
	emailRegex := regexp.MustCompile(`^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$`)
	if !emailRegex.MatchString(email) {
		return ""
	}

	// Limit length
	if len(email) > 254 {
		return ""
	}

	return email
}

// SanitizeMnemonic sanitizes a 12-word mnemonic phrase
func SanitizeMnemonic(mnemonic string) string {
	// Convert to lowercase and trim
	mnemonic = strings.ToLower(strings.TrimSpace(mnemonic))

	// Remove extra whitespace
	words := strings.Fields(mnemonic)
	mnemonic = strings.Join(words, " ")

	// Limit to reasonable length (12 words * 10 chars max each + spaces)
	if len(mnemonic) > 200 {
		mnemonic = mnemonic[:200]
	}

	return mnemonic
}

// SanitizeAddress sanitizes a cryptocurrency address
func SanitizeAddress(address string) string {
	address = strings.TrimSpace(address)

	// Allow alphanumeric plus common address/email characters (@, ., -, +)
	validChars := regexp.MustCompile(`[^a-zA-Z0-9@.\-+]`)
	address = validChars.ReplaceAllString(address, "")

	// Limit length (Monero addresses are 95 chars, Bitcoin is ~35)
	if len(address) > 120 {
		address = address[:120]
	}

	return address
}

// SanitizeURL validates and sanitizes URLs
func SanitizeURL(url string) string {
	url = strings.TrimSpace(url)

	// Only allow http and https schemes
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		return ""
	}

	// Remove dangerous characters
	dangerous := regexp.MustCompile(`[\x00-\x1f<>"]`)
	url = dangerous.ReplaceAllString(url, "")

	// Limit length
	if len(url) > 2048 {
		url = url[:2048]
	}

	return url
}

// SanitizeJSONKey sanitizes a JSON key name
func SanitizeJSONKey(key string) string {
	// Only allow alphanumeric, underscore, and hyphen
	validChars := regexp.MustCompile(`[^a-zA-Z0-9_-]`)
	key = validChars.ReplaceAllString(key, "_")

	// Limit length
	if len(key) > 100 {
		key = key[:100]
	}

	return key
}

// StripTags removes HTML/XML tags from input
func StripTags(input string) string {
	// Simple tag stripping - removes anything between < and >
	tagRegex := regexp.MustCompile(`<[^>]*>`)
	return tagRegex.ReplaceAllString(input, "")
}

// ValidateAndSanitizeHex validates and sanitizes hexadecimal strings
func ValidateAndSanitizeHex(input string, expectedLength int) string {
	input = strings.TrimSpace(input)

	// Remove any 0x prefix
	input = strings.TrimPrefix(input, "0x")

	// Only allow hex characters
	hexRegex := regexp.MustCompile(`^[a-fA-F0-9]+$`)
	if !hexRegex.MatchString(input) {
		return ""
	}

	// Check expected length if specified
	if expectedLength > 0 && len(input) != expectedLength {
		return ""
	}

	return strings.ToLower(input)
}

// SanitizeUserID validates user ID format (UUID)
func SanitizeUserID(userID string) string {
	userID = strings.TrimSpace(userID)

	// UUID format: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
	uuidRegex := regexp.MustCompile(`^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$`)
	if !uuidRegex.MatchString(userID) {
		return ""
	}

	return strings.ToLower(userID)
}

// SanitizeSessionID validates session ID format
func SanitizeSessionID(sessionID string) string {
	sessionID = strings.TrimSpace(sessionID)

	// Session IDs are hex strings (32 chars = 16 bytes)
	hexRegex := regexp.MustCompile(`^[a-fA-F0-9]{32,64}$`)
	if !hexRegex.MatchString(sessionID) {
		return ""
	}

	return strings.ToLower(sessionID)
}

// InputValidator provides validation methods
type InputValidator struct {
	config SanitizationConfig
}

// NewInputValidator creates a new input validator
func NewInputValidator(config SanitizationConfig) *InputValidator {
	return &InputValidator{config: config}
}

// ValidateString validates and sanitizes a string input
func (v *InputValidator) ValidateString(input string) (string, error) {
	sanitized := SanitizeString(input, v.config)
	return sanitized, nil
}

// ValidateRequired validates that a field is not empty
func (v *InputValidator) ValidateRequired(field, name string) error {
	if strings.TrimSpace(field) == "" {
		return &ValidationError{Field: name, Message: "is required"}
	}
	return nil
}

// ValidateLength validates string length
func (v *InputValidator) ValidateLength(field, name string, min, max int) error {
	length := len(field)
	if length < min || length > max {
		return &ValidationError{Field: name, Message: "must be between specified characters"}
	}
	return nil
}

// ValidationError represents a validation error
type ValidationError struct {
	Field   string
	Message string
}

func (e *ValidationError) Error() string {
	return e.Field + " " + e.Message
}

// ScrubMetadata removes EXIF/metadata from images (JPEG/PNG) by re-encoding them.
func ScrubMetadata(data []byte, ext string) ([]byte, error) {
	ext = strings.ToLower(ext)
	if ext != ".jpg" && ext != ".jpeg" && ext != ".png" {
		// Not a supported image for scrubbing, return original bytes
		return data, nil
	}

	reader := bytes.NewReader(data)
	img, _, err := image.Decode(reader)
	if err != nil {
		// If decoding fails, return original data (it might not be a valid image, let the later handlers decide)
		return data, nil
	}

	var buf bytes.Buffer
	if ext == ".png" {
		if err := png.Encode(&buf, img); err != nil {
			return data, nil
		}
	} else {
		// jpeg.Encode strips all metadata by default
		if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 90}); err != nil {
			return data, nil
		}
	}

	return buf.Bytes(), nil
}
