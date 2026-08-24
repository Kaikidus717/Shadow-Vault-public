package vault

import (
	"context"
	"os"
	"testing"
	"time"
)

// TestMnemonicAuthenticator tests the mnemonic-based authentication
func TestMnemonicAuthenticator(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "shadow-vault-auth-test-*.db")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	tmpPath := tmpFile.Name()
	tmpFile.Close()
	defer os.Remove(tmpPath)

	store, err := OpenStore(tmpPath)
	if err != nil {
		t.Fatalf("failed to open store: %v", err)
	}
	defer store.Close()

	// Create authenticator with test salt
	testSalt := "test-salt-for-auth-tests"
	auth, err := NewMnemonicAuthenticator(store, 15*time.Minute, testSalt)
	if err != nil {
		t.Fatal(err)
	}

	// Test mnemonic (12 words - valid BIP39)
	testMnemonic := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

	ctx := context.Background()

	// Register the mnemonic
	userID, _, err := auth.Register(ctx, testMnemonic)
	if err != nil {
		t.Fatalf("failed to register: %v", err)
	}

	if userID == "" {
		t.Error("expected non-empty user ID")
	}

	// Authenticate with the same mnemonic
	session, _, err := auth.Authenticate(ctx, testMnemonic)
	if err != nil {
		t.Fatalf("failed to authenticate: %v", err)
	}

	if session.UserID != userID {
		t.Errorf("expected UserID '%s', got '%s'", userID, session.UserID)
	}

	// Verify session hasn't expired
	if session.ExpiresAt.Before(time.Now()) {
		t.Error("session should not be expired immediately after creation")
	}
}

// TestMnemonicAuthenticator_WrongMnemonic tests authentication with wrong mnemonic
func TestMnemonicAuthenticator_WrongMnemonic(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "shadow-vault-auth-test-*.db")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	tmpPath := tmpFile.Name()
	tmpFile.Close()
	defer os.Remove(tmpPath)

	store, err := OpenStore(tmpPath)
	if err != nil {
		t.Fatalf("failed to open store: %v", err)
	}
	defer store.Close()

	testSalt := "test-salt-for-auth-tests"
	auth, err := NewMnemonicAuthenticator(store, 15*time.Minute, testSalt)
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	// Valid BIP39 mnemonics
	correctMnemonic := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	wrongMnemonic := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"

	// Register with correct mnemonic
	_, _, err = auth.Register(ctx, correctMnemonic)
	if err != nil {
		t.Fatalf("failed to register: %v", err)
	}

	// Try to authenticate with wrong mnemonic
	_, _, err = auth.Authenticate(ctx, wrongMnemonic)
	if err == nil {
		t.Error("expected error when authenticating with wrong mnemonic")
	}
}

// TestMnemonicAuthenticator_InvalidMnemonic tests with invalid mnemonics
func TestMnemonicAuthenticator_InvalidMnemonic(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "shadow-vault-auth-test-*.db")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	tmpPath := tmpFile.Name()
	tmpFile.Close()
	defer os.Remove(tmpPath)

	store, err := OpenStore(tmpPath)
	if err != nil {
		t.Fatalf("failed to open store: %v", err)
	}
	defer store.Close()

	testSalt := "test-salt-for-auth-tests"
	auth, err := NewMnemonicAuthenticator(store, 15*time.Minute, testSalt)
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	tests := []struct {
		name     string
		mnemonic string
	}{
		{"too few words", "abandon abandon abandon"},
		{"empty string", ""},
		{"invalid words", "zzzz zzzz zzzz zzzz zzzz zzzz zzzz zzzz zzzz zzzz zzzz zzzz"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := auth.Register(ctx, tt.mnemonic)
			if err == nil {
				t.Errorf("expected error for mnemonic: %s", tt.name)
			}
		})
	}
}

// TestMnemonicAuthenticator_SaltConsistency tests that the same salt produces consistent results
func TestMnemonicAuthenticator_SaltConsistency(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "shadow-vault-auth-test-*.db")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	tmpPath := tmpFile.Name()
	tmpFile.Close()
	defer os.Remove(tmpPath)

	store, err := OpenStore(tmpPath)
	if err != nil {
		t.Fatalf("failed to open store: %v", err)
	}
	defer store.Close()

	testSalt := "consistent-test-salt"
	auth1, err := NewMnemonicAuthenticator(store, 15*time.Minute, testSalt)
	if err != nil {
		t.Fatal(err)
	}
	auth2, err := NewMnemonicAuthenticator(store, 15*time.Minute, testSalt)
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	testMnemonic := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

	// Register with auth1
	userID1, _, err := auth1.Register(ctx, testMnemonic)
	if err != nil {
		t.Fatalf("failed to register: %v", err)
	}

	// Authenticate with auth2 (same salt)
	session, _, err := auth2.Authenticate(ctx, testMnemonic)
	if err != nil {
		t.Fatalf("failed to authenticate with same salt: %v", err)
	}

	if session.UserID != userID1 {
		t.Error("same mnemonic with same salt should produce same user ID")
	}
}
