package security

import (
	"errors"
	"unicode/utf8"
)

// Input validation limits to prevent DoS attacks
const (
	MaxLabelLength      = 256   // Max length for labels (recipients, files, etc.)
	MaxAddressLength    = 1024  // Max length for addresses (email, crypto addresses)
	MaxMnemonicLength   = 500   // Max length for mnemonic phrases (24 words ~ 240 chars)
	MaxFileNameLength   = 255   // Max length for file names
	MaxDescriptionLength = 4096 // Max length for descriptions
	MaxEmailLength      = 320   // Max length for email addresses (RFC 5321)
	MaxDMSMessageLength = 2000  // Max length for DMS payload message
	MaxJSONBodySize     = 1024 * 1024 // 1MB max JSON body size
	MinPasswordLength   = 8     // Minimum length for emergency access password
)

var (
	ErrLabelTooLong      = errors.New("label exceeds maximum length")
	ErrAddressTooLong    = errors.New("address exceeds maximum length")
	ErrMnemonicTooLong   = errors.New("mnemonic exceeds maximum length")
	ErrFileNameTooLong   = errors.New("filename exceeds maximum length")
	ErrDescriptionTooLong = errors.New("description exceeds maximum length")
	ErrDMSMessageTooLong = errors.New("DMS payload message exceeds maximum length")
	ErrInputEmpty        = errors.New("input cannot be empty")
	ErrPasswordTooShort  = errors.New("password must be at least 8 characters")
)

// ValidateLabel validates a label string.
func ValidateLabel(label string) error {
	if label == "" {
		return ErrInputEmpty
	}
	if utf8.RuneCountInString(label) > MaxLabelLength {
		return ErrLabelTooLong
	}
	return nil
}

// ValidateAddress validates an address string (email, crypto, etc.).
func ValidateAddress(address string) error {
	if address == "" {
		return ErrInputEmpty
	}
	if utf8.RuneCountInString(address) > MaxAddressLength {
		return ErrAddressTooLong
	}
	return nil
}

// ValidateMnemonic validates a mnemonic phrase.
func ValidateMnemonic(mnemonic string) error {
	if mnemonic == "" {
		return ErrInputEmpty
	}
	if utf8.RuneCountInString(mnemonic) > MaxMnemonicLength {
		return ErrMnemonicTooLong
	}
	return nil
}

// ValidateFileName validates a file name.
func ValidateFileName(filename string) error {
	if filename == "" {
		return ErrInputEmpty
	}
	if utf8.RuneCountInString(filename) > MaxFileNameLength {
		return ErrFileNameTooLong
	}
	return nil
}

// ValidateDescription validates a description string.
func ValidateDescription(description string) error {
	if utf8.RuneCountInString(description) > MaxDescriptionLength {
		return ErrDescriptionTooLong
	}
	return nil
}

// SanitizeTruncate truncates a string to maxLen runes if it exceeds the limit.
// Returns the sanitized string.
func SanitizeTruncate(s string, maxLen int) string {
	if utf8.RuneCountInString(s) <= maxLen {
		return s
	}
	runes := []rune(s)
	return string(runes[:maxLen])
}

// ValidateDMSMessage validates a DMS payload message.
func ValidateDMSMessage(msg string) error {
	if utf8.RuneCountInString(msg) > MaxDMSMessageLength {
		return ErrDMSMessageTooLong
	}
	return nil
}

// ValidateEmergencyPassword validates an emergency access password.
// If password is provided, it must be at least MinPasswordLength characters.
func ValidateEmergencyPassword(password string) error {
	if password == "" {
		return nil // Password is optional
	}
	if utf8.RuneCountInString(password) < MinPasswordLength {
		return ErrPasswordTooShort
	}
	return nil
}
