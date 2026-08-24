package vault

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"shadow-vault/backend/internal/core/security"

	"github.com/google/uuid"
	"github.com/tyler-smith/go-bip39"
	"golang.org/x/crypto/argon2"
)

// Authenticator verifies user-provided secrets and returns sessions.
type Authenticator interface {
	Authenticate(ctx context.Context, secret string) (Session, []byte, error)
	AuthenticateWithHardwareKey(ctx context.Context, secret string) (Session, []byte, error)
	Register(ctx context.Context, secret string) (string, []byte, error)
}

// MnemonicAuthenticator handles 12-word phrase authentication.
type MnemonicAuthenticator struct {
	Store      Store
	SessionTTL time.Duration
	GlobalSalt []byte // A system-wide pepper to prevent rainbow tables even if DB is leaked
}

// NewMnemonicAuthenticator creates a 12-word authenticator.
// globalSalt MUST be provided via environment variable - no fallback for security.
// Returns an error if globalSalt is empty or if secure memory initialization fails.
func NewMnemonicAuthenticator(store Store, ttl time.Duration, globalSalt string) (*MnemonicAuthenticator, error) {
	if globalSalt == "" {
		return nil, errors.New("FATAL: SHADOW_VAULT_GLOBAL_SALT environment variable is required. " +
			"Generate a secure random value with: openssl rand -base64 32")
	}

	// Initialize secure memory for key protection
	if err := security.InitSecureMemory(); err != nil {
		return nil, fmt.Errorf("FATAL: Failed to initialize secure memory: %w", err)
	}

	return &MnemonicAuthenticator{
		Store:      store,
		SessionTTL: ttl,
		GlobalSalt: []byte(globalSalt),
	}, nil
}

// Register creates a new user from a 12-word mnemonic.
// It verifies the mnemonic format, hashes it, and stores the AuthHash.
func (a *MnemonicAuthenticator) Register(ctx context.Context, mnemonic string) (string, []byte, error) {
	mnemonic = strings.TrimSpace(mnemonic)
	if !bip39.IsMnemonicValid(mnemonic) {
		return "", nil, errors.New("invalid mnemonic phrase")
	}

	// Compute AuthHash = Argon2id(Mnemonic + GlobalSalt, StaticSalt)
	authHash := a.computeHash(mnemonic, "")

	// Check if this key has been burned
	burned, err := a.Store.IsKeyBurned(ctx, authHash)
	if err != nil {
		return "", nil, fmt.Errorf("failed to check burned keys: %w", err)
	}
	if burned {
		return "", nil, errors.New("this 12-word phrase has already been used and the account was destroyed. generate a new one")
	}

	// Derive Encryption Key (In-Memory Only)
	encKey := argon2.IDKey([]byte(mnemonic), a.GlobalSalt, 5, 64*1024, 4, 32)

	// Zero the mnemonic from memory as soon as possible
	defer security.SecureZero([]byte(mnemonic))

	// Generate salt for this user
	userSalt := make([]byte, 16)
	if _, err := rand.Read(userSalt); err != nil {
		security.SecureZero(encKey)
		return "", nil, err
	}
	userSaltHex := hex.EncodeToString(userSalt)

	// Create User
	userID := uuid.New().String()
	if err := a.Store.CreateUser(ctx, userID, authHash, userSaltHex); err != nil {
		security.SecureZero(encKey)
		return "", nil, fmt.Errorf("failed to create user: %w", err)
	}

	return userID, encKey, nil
}

// Authenticate checks if the mnemonic corresponds to an existing user.
func (a *MnemonicAuthenticator) Authenticate(ctx context.Context, mnemonic string) (Session, []byte, error) {
	return a.authenticate(ctx, mnemonic, false)
}

// AuthenticateWithHardwareKey checks mnemonic and marks session as hardware-backed.
func (a *MnemonicAuthenticator) AuthenticateWithHardwareKey(ctx context.Context, mnemonic string) (Session, []byte, error) {
	return a.authenticate(ctx, mnemonic, true)
}

func (a *MnemonicAuthenticator) authenticate(ctx context.Context, mnemonic string, useHardware bool) (Session, []byte, error) {
	mnemonic = strings.TrimSpace(mnemonic)
	authHash := a.computeDeterministicHash(mnemonic)

	user, err := a.Store.GetUserByAuthHash(ctx, authHash)
	if err != nil {
		return Session{}, nil, errors.New("invalid credentials")
	}

	// Derive Encryption Key (In-Memory Only)
	encKey := argon2.IDKey([]byte(mnemonic), a.GlobalSalt, 5, 64*1024, 4, 32)

	// Zero the mnemonic from memory as soon as possible
	defer security.SecureZero([]byte(mnemonic))

	now := time.Now()
	ttl := a.SessionTTL
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}

	sess := Session{
		ID:                  newSessionID(),
		UserID:              user.ID,
		RequiresHardwareKey: useHardware,
		CreatedAt:           now,
		ExpiresAt:           now.Add(ttl),
	}

	// Persist Session
	if err := a.Store.CreateSession(ctx, sess); err != nil {
		security.SecureZero(encKey)
		return Session{}, nil, fmt.Errorf("failed to create session: %w", err)
	}

	return sess, encKey, nil
}

// computeHash computes Argon2id hash.
// For the "Lookup" problem, we simply use the Global Salt as the salt.
// We ignore the per-user salt for the PRIMARY lookup hash.
// Security Note: Since 12 words have ~128 bits of entropy, rainbow tables are infeasible
// even with a static GlobalSalt, provided the GlobalSalt is kept secret or length is sufficient.
func (a *MnemonicAuthenticator) computeDeterministicHash(mnemonic string) string {
	// Params: Time=5, Memory=64MB, Threads=4, KeyLen=32 (increased from Time=3 for better security)
	hash := argon2.IDKey([]byte(mnemonic), a.GlobalSalt, 5, 64*1024, 4, 32)
	result := hex.EncodeToString(hash)
	// Zero the hash bytes (we only need the hex string)
	security.SecureZero(hash)
	return result
}

// Keeping compatibility helper
func (a *MnemonicAuthenticator) computeHash(mnemonic, _ string) string {
	return a.computeDeterministicHash(mnemonic)
}

func newSessionID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	return hex.EncodeToString(b[:])
}

// ComputeAuthHash computes the Argon2id hash of a mnemonic with the given global salt.
// This is exported so it can be used by other packages (like handlers) for verification.
func ComputeAuthHash(mnemonic, globalSalt string) string {
	// Params: Time=5, Memory=64MB, Threads=4, KeyLen=32
	hash := argon2.IDKey([]byte(mnemonic), []byte(globalSalt), 5, 64*1024, 4, 32)
	result := hex.EncodeToString(hash)
	// Zero the hash bytes (we only need the hex string)
	security.SecureZero(hash)
	return result
}

// PasswordHashPrefix is the prefix used to identify password hashes in storage
const PasswordHashPrefix = "PWHASH:"

// HashEmergencyPassword hashes an emergency access password using Argon2id.
// The globalSalt is used as a pepper to prevent rainbow table attacks.
// Returns a string prefixed with "PWHASH:" for identification.
func HashEmergencyPassword(password, globalSalt string) string {
	// Use a different memory parameter for password hashing to make it faster
	// while still secure (passwords should be >= 8 chars)
	hash := argon2.IDKey([]byte(password), []byte(globalSalt), 2, 32*1024, 2, 32)
	result := PasswordHashPrefix + hex.EncodeToString(hash)
	// Zero the hash bytes
	security.SecureZero(hash)
	return result
}

// VerifyEmergencyPassword verifies a password against a stored hash.
// Returns true if the password matches the stored hash.
func VerifyEmergencyPassword(password, storedHash, globalSalt string) bool {
	// Check if this is a password hash (not the old plaintext format)
	if !strings.HasPrefix(storedHash, PasswordHashPrefix) {
		return false
	}

	// Hash the provided password with the same parameters
	hashedPassword := HashEmergencyPassword(password, globalSalt)

	// Constant-time comparison to prevent timing attacks
	return subtle.ConstantTimeCompare([]byte(hashedPassword), []byte(storedHash)) == 1
}

// IsValidPasswordFormat validates that a password meets minimum requirements.
// Returns true if the password is at least 8 characters.
func IsValidPasswordFormat(password string) bool {
	return len(password) >= 8
}

// Keeping EnvAuthenticator for backward compat if needed?
// No, the requirement is to switch to 12-word system.
// We remove EnvAuthenticator to enforce the new system.
