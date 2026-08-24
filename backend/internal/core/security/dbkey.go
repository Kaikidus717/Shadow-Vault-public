package security

import (
	"fmt"
	"os"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
	mlocker "github.com/AlyRagab/Mlocker"
)

// dbKeyBuf holds the encrypted database key entirely in locked memory.
// It is initialized once from environment variables and never written
// to disk. This aligns with the requirement that the SQLCipher key
// lives only in RAM while still allowing encrypted persistence.
var (
	dbKeyOnce sync.Once
	dbKeyBuf  mlocker.SecureBuffer
	dbKeyErr  error
)

// InitDBKeyFromEnv derives the database encryption key from the
// SHADOW_VAULT_DB_PASSWORD and SHADOW_VAULT_DB_SALT environment
// variables using Argon2id and stores it in a locked SecureBuffer.
//
// If SHADOW_VAULT_DB_PASSWORD is empty, no key is configured and the
// database will operate in plaintext mode (still via SQLite).
//
// SECURITY: SHADOW_VAULT_DB_SALT is REQUIRED when SHADOW_VAULT_DB_PASSWORD is set.
// No fallback salt is permitted - this prevents weak key derivation.
func InitDBKeyFromEnv() error {
	dbKeyOnce.Do(func() {
		pass := os.Getenv("SHADOW_VAULT_DB_PASSWORD")
		if pass == "" {
			// No password → no encryption; operate in plaintext mode.
			dbKeyErr = nil
			return
		}

		salt := []byte(os.Getenv("SHADOW_VAULT_DB_SALT"))
		if len(salt) == 0 {
			// SECURITY: Salt is REQUIRED when DB password is set.
			// No fallback salt is permitted - this prevents weak key derivation.
			dbKeyErr = fmt.Errorf("FATAL: SHADOW_VAULT_DB_SALT environment variable is not set. " +
				"When SHADOW_VAULT_DB_PASSWORD is set, you MUST also provide SHADOW_VAULT_DB_SALT. " +
				"Generate a secure random value with: openssl rand -base64 32")
			return
		}
		if len(salt) < 16 {
			// SECURITY: Salt must be at least 16 bytes for proper key derivation
			dbKeyErr = fmt.Errorf("FATAL: SHADOW_VAULT_DB_SALT is too short (minimum 16 bytes required, got %d). "+
				"Generate a secure random value with: openssl rand -base64 32", len(salt))
			return
		}

		// Argon2id parameters per design doc:
		// Time: 2, Memory: 64MB, Threads: 4, KeyLen: 32 bytes.
		key := argon2.IDKey([]byte(pass), salt, 2, 64*1024, 4, 32)

		mlocker.ZeroPlaintext = true
		mlocker.IntegrityCheck = true

		buf, err := mlocker.EncryptToMemory(key)
		mlocker.Zero(key)
		if err != nil {
			dbKeyErr = err
			return
		}

		// For extra safety, schedule destruction far in the future; a
		// breach handler can still force immediate scrubbing.
		buf.DestroyAfter(24 * time.Hour)
		dbKeyBuf = buf
	})
	return dbKeyErr
}

// UseDBKey decrypts the database key into locked memory, passes it to
// the provided callback, and wipes it immediately after use. If no key
// is configured, fn is invoked with nil.
func UseDBKey(fn func([]byte) error) error {
	if fn == nil {
		return nil
	}
	pass := os.Getenv("SHADOW_VAULT_DB_PASSWORD")
	if pass == "" {
		return fn(nil)
	}
	return dbKeyBuf.Use(fn)
}

// ScrubDBKey performs an aggressive scrub of the in-memory key. It
// destroys the existing buffer and reinitializes the key machinery,
// suitable for use in breach-handling flows.
func ScrubDBKey() error {
	pass := os.Getenv("SHADOW_VAULT_DB_PASSWORD")
	if pass == "" {
		return nil
	}
	if err := dbKeyBuf.Destroy(); err != nil {
		return err
	}
	// Allow reinitialization if needed.
	dbKeyOnce = sync.Once{}
	return nil
}
