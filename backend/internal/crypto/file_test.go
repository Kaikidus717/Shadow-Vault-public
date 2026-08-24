package crypto

import (
	"bytes"
	"testing"
)

// TestEncryptDecrypt tests basic encryption and decryption
func TestEncryptDecrypt(t *testing.T) {
	key := DeriveKey("test-secret", []byte("test-salt"))
	plaintext := []byte("Hello, Shadow Vault!")

	ciphertext, err := Encrypt(plaintext, key)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	// Ciphertext should be different from plaintext
	if bytes.Equal(plaintext, ciphertext) {
		t.Error("ciphertext should not equal plaintext")
	}

	// Ciphertext should be longer (includes nonce + tag)
	if len(ciphertext) <= len(plaintext) {
		t.Error("ciphertext should be longer than plaintext due to nonce and tag")
	}

	decrypted, err := Decrypt(ciphertext, key)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}

	if !bytes.Equal(plaintext, decrypted) {
		t.Errorf("decrypted text doesn't match: got %s, want %s", decrypted, plaintext)
	}
}

// TestEncryptDecryptWrongKey tests that decryption fails with wrong key
func TestEncryptDecryptWrongKey(t *testing.T) {
	key1 := DeriveKey("secret1", []byte("salt"))
	key2 := DeriveKey("secret2", []byte("salt"))

	plaintext := []byte("Secret message")
	ciphertext, err := Encrypt(plaintext, key1)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	_, err = Decrypt(ciphertext, key2)
	if err == nil {
		t.Error("expected error when decrypting with wrong key")
	}
}

// TestEncryptDecryptEmpty tests encryption of empty data
func TestEncryptDecryptEmpty(t *testing.T) {
	key := DeriveKey("test-secret", []byte("test-salt"))
	plaintext := []byte("")

	ciphertext, err := Encrypt(plaintext, key)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	decrypted, err := Decrypt(ciphertext, key)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}

	if !bytes.Equal(plaintext, decrypted) {
		t.Error("decrypted empty text doesn't match")
	}
}

// TestDecryptTooShort tests that decryption fails with too-short ciphertext
func TestDecryptTooShort(t *testing.T) {
	key := DeriveKey("test-secret", []byte("test-salt"))
	ciphertext := []byte("short") // Too short to contain nonce

	_, err := Decrypt(ciphertext, key)
	if err == nil {
		t.Error("expected error when decrypting too-short ciphertext")
	}
}

// TestDeriveKeyConsistency tests that DeriveKey produces consistent results
func TestDeriveKeyConsistency(t *testing.T) {
	secret := "my-secret-passphrase"
	salt := []byte("unique-salt-value")

	key1 := DeriveKey(secret, salt)
	key2 := DeriveKey(secret, salt)

	if !bytes.Equal(key1, key2) {
		t.Error("same secret and salt should produce same key")
	}

	// Key should be 32 bytes (AES-256)
	if len(key1) != 32 {
		t.Errorf("key should be 32 bytes, got %d", len(key1))
	}
}

// TestDeriveKeyDifferentSalts tests that different salts produce different keys
func TestDeriveKeyDifferentSalts(t *testing.T) {
	secret := "my-secret-passphrase"

	key1 := DeriveKey(secret, []byte("salt1"))
	key2 := DeriveKey(secret, []byte("salt2"))

	if bytes.Equal(key1, key2) {
		t.Error("different salts should produce different keys")
	}
}

// TestEncryptDecryptStream tests streaming encryption and decryption
func TestEncryptDecryptStream(t *testing.T) {
	key := DeriveKey("test-secret", []byte("test-salt"))
	plaintext := []byte("This is a longer message for streaming encryption test. " +
		"It contains multiple sentences and should work correctly with the stream API.")

	// Encrypt to buffer
	var encryptedBuf bytes.Buffer
	err := EncryptStream(bytes.NewReader(plaintext), &encryptedBuf, key)
	if err != nil {
		t.Fatalf("EncryptStream failed: %v", err)
	}

	// Decrypt from buffer
	var decryptedBuf bytes.Buffer
	err = DecryptStream(&encryptedBuf, &decryptedBuf, key)
	if err != nil {
		t.Fatalf("DecryptStream failed: %v", err)
	}

	if !bytes.Equal(plaintext, decryptedBuf.Bytes()) {
		t.Error("decrypted stream doesn't match original plaintext")
	}
}

// TestHashFilename tests filename hashing
func TestHashFilename(t *testing.T) {
	key := DeriveKey("test-secret", []byte("test-salt"))
	filename := "my-secret-document.pdf"

	hashed := HashFilename(filename, key)

	// Hash should be hex-encoded SHA256 (64 characters)
	if len(hashed) != 64 {
		t.Errorf("hashed filename should be 64 chars, got %d", len(hashed))
	}

	// Same input should produce same hash
	hashed2 := HashFilename(filename, key)
	if hashed != hashed2 {
		t.Error("same filename and key should produce same hash")
	}

	// Different filename should produce different hash
	hashed3 := HashFilename("other-file.pdf", key)
	if hashed == hashed3 {
		t.Error("different filenames should produce different hashes")
	}

	// Different key should produce different hash
	key2 := DeriveKey("different-secret", []byte("test-salt"))
	hashed4 := HashFilename(filename, key2)
	if hashed == hashed4 {
		t.Error("different keys should produce different hashes")
	}
}
