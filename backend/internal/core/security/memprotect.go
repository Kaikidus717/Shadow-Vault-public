package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"sync"
)

// SecureMemory provides protected memory storage for sensitive data.
// This module implements memory protection strategies to mitigate
// memory dump attacks.
//
// Security Features:
// - Keys are stored in encrypted form in memory
// - Decryption happens on-demand only
// - Memory is zeroed after use
// - Uses AES-GCM for authenticated encryption
type SecureMemory struct {
	mu        sync.RWMutex
	entries   map[string]*protectedEntry
	masterKey []byte // Derived from system entropy
}

type protectedEntry struct {
	encryptedData []byte
	nonce         [12]byte
	checksum      [32]byte // Integrity check
}

// Global secure memory instance
var (
	globalSecureMem  *SecureMemory
	secureMemOnce    sync.Once
	secureMemInitErr error
)

// InitSecureMemory initializes the global secure memory instance.
// This should be called once at application startup.
func InitSecureMemory() error {
	secureMemOnce.Do(func() {
		globalSecureMem, secureMemInitErr = NewSecureMemory()
	})
	return secureMemInitErr
}

// NewSecureMemory creates a new secure memory instance.
func NewSecureMemory() (*SecureMemory, error) {
	// Generate master key from system entropy
	masterKey := make([]byte, 32)
	if _, err := rand.Read(masterKey); err != nil {
		return nil, fmt.Errorf("failed to generate master key: %w", err)
	}

	return &SecureMemory{
		entries:   make(map[string]*protectedEntry),
		masterKey: masterKey,
	}, nil
}

// Store securely stores a key-value pair.
// The value is encrypted before being stored in memory.
func (sm *SecureMemory) Store(key string, value []byte) error {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	// Encrypt the value
	encrypted, nonce, err := sm.encrypt(value)
	if err != nil {
		return err
	}

	// Compute checksum for integrity
	checksum := sha256.Sum256(value)

	sm.entries[key] = &protectedEntry{
		encryptedData: encrypted,
		nonce:         nonce,
		checksum:      checksum,
	}

	return nil
}

// Retrieve retrieves and decrypts a value from secure memory.
// The returned value should be zeroed after use.
func (sm *SecureMemory) Retrieve(key string) ([]byte, error) {
	sm.mu.RLock()
	defer sm.mu.RUnlock()

	entry, exists := sm.entries[key]
	if !exists {
		return nil, errors.New("key not found")
	}

	// Decrypt the value
	value, err := sm.decrypt(entry.encryptedData, entry.nonce)
	if err != nil {
		return nil, err
	}

	// Verify checksum
	checksum := sha256.Sum256(value)

	if subtle.ConstantTimeCompare(checksum[:], entry.checksum[:]) != 1 {
		// Zero the value before returning error
		SecureZero(value)
		return nil, errors.New("integrity check failed - possible memory corruption")
	}

	return value, nil
}

// Delete removes a key from secure memory.
// The memory is securely zeroed before deletion.
func (sm *SecureMemory) Delete(key string) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	if entry, exists := sm.entries[key]; exists {
		// Zero the encrypted data
		SecureZero(entry.encryptedData)
		SecureZero(entry.nonce[:])
		SecureZero(entry.checksum[:])
		delete(sm.entries, key)
	}
}

// encrypt encrypts data using AES-GCM.
func (sm *SecureMemory) encrypt(plaintext []byte) ([]byte, [12]byte, error) {
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, nonce, err
	}

	block, err := aes.NewCipher(sm.masterKey)
	if err != nil {
		return nil, nonce, err
	}

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nonce, err
	}

	// Seal appends the ciphertext to the nonce, so we need to copy
	ciphertext := aesgcm.Seal(nil, nonce[:], plaintext, nil)

	return ciphertext, nonce, nil
}

// decrypt decrypts data using AES-GCM.
func (sm *SecureMemory) decrypt(ciphertext []byte, nonce [12]byte) ([]byte, error) {
	block, err := aes.NewCipher(sm.masterKey)
	if err != nil {
		return nil, err
	}

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	plaintext, err := aesgcm.Open(nil, nonce[:], ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("decryption failed: %w", err)
	}

	return plaintext, nil
}

// SecureZero securely zeros a byte slice.
// This function uses runtime.KeepAlive to prevent compiler optimization.
func SecureZero(b []byte) {
	if len(b) == 0 {
		return
	}
	for i := range b {
		b[i] = 0x00
	}
	runtime.KeepAlive(b)
}

// SecureString is a wrapper for strings that should be protected in memory.
type SecureString struct {
	sm  *SecureMemory
	key string
}

// NewSecureString creates a new secure string.
func NewSecureString(value string) (*SecureString, error) {
	sm, err := getGlobalSecureMem()
	if err != nil {
		return nil, err
	}

	key := generateSecureKey()
	if err := sm.Store(key, []byte(value)); err != nil {
		return nil, err
	}

	return &SecureString{sm: sm, key: key}, nil
}

// GetBytes retrieves the decrypted bytes.
// SECURITY: The returned bytes must be zeroed using SecureZero after use.
func (ss *SecureString) GetBytes() ([]byte, error) {
	return ss.sm.Retrieve(ss.key)
}

// Use executes a function with the decrypted bytes, then zeros them.
// This is the preferred way to access sensitive data safely.
func (ss *SecureString) Use(fn func(data []byte) error) error {
	data, err := ss.sm.Retrieve(ss.key)
	if err != nil {
		return err
	}
	defer SecureZero(data)
	return fn(data)
}

// Destroy securely destroys the string.
func (ss *SecureString) Destroy() {
	ss.sm.Delete(ss.key)
	ss.key = ""
}

// SecureBytes is a wrapper for byte slices that should be protected in memory.
type SecureBytes struct {
	sm  *SecureMemory
	key string
}

// NewSecureBytes creates a new secure byte slice.
func NewSecureBytes(value []byte) (*SecureBytes, error) {
	sm, err := getGlobalSecureMem()
	if err != nil {
		return nil, err
	}

	key := generateSecureKey()
	if err := sm.Store(key, value); err != nil {
		return nil, err
	}

	return &SecureBytes{sm: sm, key: key}, nil
}

// Get retrieves the byte slice. The returned bytes should be zeroed after use.
func (sb *SecureBytes) Get() ([]byte, error) {
	return sb.sm.Retrieve(sb.key)
}

// Destroy securely destroys the byte slice.
func (sb *SecureBytes) Destroy() {
	sb.sm.Delete(sb.key)
	sb.key = ""
}

// getGlobalSecureMem returns the global secure memory instance.
func getGlobalSecureMem() (*SecureMemory, error) {
	if globalSecureMem == nil {
		if err := InitSecureMemory(); err != nil {
			return nil, err
		}
	}
	return globalSecureMem, nil
}

// generateSecureKey generates a random key for internal use.
func generateSecureKey() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// Panic on entropy failure in a security-critical component
		panic(fmt.Sprintf("CRITICAL: entropy failure: %v", err))
	}
	return hex.EncodeToString(b)
}

// ProtectedEncryptionKey wraps an encryption key with memory protection.
// Use this for storing sensitive encryption keys in memory.
type ProtectedEncryptionKey struct {
	sm    *SecureMemory
	keyID string
}

// NewProtectedEncryptionKey creates a new protected encryption key.
func NewProtectedEncryptionKey(key []byte) (*ProtectedEncryptionKey, error) {
	sm, err := getGlobalSecureMem()
	if err != nil {
		return nil, err
	}

	keyID := generateSecureKey()
	if err := sm.Store(keyID, key); err != nil {
		return nil, err
	}

	// Zero the original key
	SecureZero(key)

	return &ProtectedEncryptionKey{sm: sm, keyID: keyID}, nil
}

// Use executes a function with the decrypted key, then zeros it.
// This ensures the key is only exposed briefly in memory.
func (pek *ProtectedEncryptionKey) Use(fn func(key []byte) error) error {
	key, err := pek.sm.Retrieve(pek.keyID)
	if err != nil {
		return err
	}
	defer SecureZero(key)

	return fn(key)
}

// Destroy securely destroys the key.
func (pek *ProtectedEncryptionKey) Destroy() {
	pek.sm.Delete(pek.keyID)
	pek.keyID = ""
}
