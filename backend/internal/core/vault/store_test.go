package vault

import (
	"context"
	"os"
	"testing"
	"time"
)

// TestOpenStore creates a temporary database and verifies the schema
func TestOpenStore(t *testing.T) {
	// Create temp file
	tmpFile, err := os.CreateTemp("", "shadow-vault-test-*.db")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	tmpPath := tmpFile.Name()
	tmpFile.Close()
	defer os.Remove(tmpPath)

	// Open store
	store, err := OpenStore(tmpPath)
	if err != nil {
		t.Fatalf("failed to open store: %v", err)
	}
	defer store.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Create a user first (needed for foreign key constraint)
	userID := "test-user-id"
	err = store.CreateUser(ctx, userID, "test-auth-hash", "test-salt")
	if err != nil {
		t.Fatalf("failed to create user: %v", err)
	}

	// Verify we can create a session (tests that schema exists)
	sess := Session{
		ID:        "test-session-id",
		UserID:    userID,
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(1 * time.Hour),
	}

	err = store.CreateSession(ctx, sess)
	if err != nil {
		t.Fatalf("failed to create session: %v", err)
	}

	// Retrieve the session
	retrieved, err := store.GetSession(ctx, "test-session-id")
	if err != nil {
		t.Fatalf("failed to get session: %v", err)
	}

	if retrieved.UserID != userID {
		t.Errorf("expected UserID '%s', got '%s'", userID, retrieved.UserID)
	}
}

// TestCreateUser tests user creation and retrieval
func TestCreateUser(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "shadow-vault-test-*.db")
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

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Create a user
	userID := "test-user-123"
	authHash := "test-hash-abc"
	salt := "test-salt-xyz"

	err = store.CreateUser(ctx, userID, authHash, salt)
	if err != nil {
		t.Fatalf("failed to create user: %v", err)
	}

	// Retrieve by auth hash
	user, err := store.GetUserByAuthHash(ctx, authHash)
	if err != nil {
		t.Fatalf("failed to get user by auth hash: %v", err)
	}

	if user.ID != userID {
		t.Errorf("expected ID '%s', got '%s'", userID, user.ID)
	}

	// Retrieve by ID
	user2, err := store.GetUserByID(ctx, userID)
	if err != nil {
		t.Fatalf("failed to get user by ID: %v", err)
	}

	if user2.ID != userID {
		t.Errorf("expected ID '%s', got '%s'", userID, user2.ID)
	}
}

// TestCanaryEvent tests canary event logging and retrieval
func TestCanaryEvent(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "shadow-vault-test-*.db")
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

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	userID := "canary-test-user"

	// Create user first (needed for foreign key in some cases)
	_ = store.CreateUser(ctx, userID, "hash", "salt")

	// Log a canary event
	err = store.LogCanaryEvent(ctx, userID, "/shared/secret.txt", "WRITE")
	if err != nil {
		t.Fatalf("failed to log canary event: %v", err)
	}

	// Retrieve events
	events, err := store.ListCanaryEvents(ctx, userID, 10)
	if err != nil {
		t.Fatalf("failed to list canary events: %v", err)
	}

	if len(events) != 1 {
		t.Errorf("expected 1 event, got %d", len(events))
	}

	if events[0].Path != "/shared/secret.txt" {
		t.Errorf("expected path '/shared/secret.txt', got '%s'", events[0].Path)
	}

	// Test count
	count, err := store.CountCanaryEvents(ctx, userID)
	if err != nil {
		t.Fatalf("failed to count canary events: %v", err)
	}

	if count != 1 {
		t.Errorf("expected count 1, got %d", count)
	}
}

// TestDMSRecipient tests recipient management
func TestDMSRecipient(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "shadow-vault-test-*.db")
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

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	userID := "dms-test-user"
	_ = store.CreateUser(ctx, userID, "hash", "salt")

	// Create recipient
	recipient := DMSRecipient{
		Label:   "Emergency Contact",
		Address: "trusted@example.com",
	}

	id, err := store.CreateRecipient(ctx, userID, recipient)
	if err != nil {
		t.Fatalf("failed to create recipient: %v", err)
	}

	if id == 0 {
		t.Error("expected non-zero recipient ID")
	}

	// List recipients
	recipients, err := store.ListRecipients(ctx, userID)
	if err != nil {
		t.Fatalf("failed to list recipients: %v", err)
	}

	if len(recipients) != 1 {
		t.Errorf("expected 1 recipient, got %d", len(recipients))
	}

	if recipients[0].Label != "Emergency Contact" {
		t.Errorf("expected label 'Emergency Contact', got '%s'", recipients[0].Label)
	}

	// Delete recipient
	err = store.DeleteRecipient(ctx, userID, id)
	if err != nil {
		t.Fatalf("failed to delete recipient: %v", err)
	}

	// Verify deletion
	recipients, err = store.ListRecipients(ctx, userID)
	if err != nil {
		t.Fatalf("failed to list recipients after delete: %v", err)
	}

	if len(recipients) != 0 {
		t.Errorf("expected 0 recipients after delete, got %d", len(recipients))
	}
}

// TestUserSettings tests user settings update
func TestUserSettings(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "shadow-vault-test-*.db")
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

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	userID := "settings-test-user"
	err = store.CreateUser(ctx, userID, "hash", "salt")
	if err != nil {
		t.Fatalf("failed to create user: %v", err)
	}

	// Update settings
	user := &User{
		DMSActive:           true,
		DMSDuration:         3600,
		AutoLockEnabled:     true,
		SecureDeleteEnabled: false,
		CanaryTrapEnabled:   true,
	}

	err = store.UpdateUserSettings(ctx, userID, user)
	if err != nil {
		t.Fatalf("failed to update settings: %v", err)
	}

	// Verify settings
	retrieved, err := store.GetUserByID(ctx, userID)
	if err != nil {
		t.Fatalf("failed to get user: %v", err)
	}

	if !retrieved.DMSActive {
		t.Error("expected DMSActive to be true")
	}
	if retrieved.DMSDuration != 3600 {
		t.Errorf("expected DMSDuration 3600, got %d", retrieved.DMSDuration)
	}
	if !retrieved.AutoLockEnabled {
		t.Error("expected AutoLockEnabled to be true")
	}
	if retrieved.SecureDeleteEnabled {
		t.Error("expected SecureDeleteEnabled to be false")
	}
	if !retrieved.CanaryTrapEnabled {
		t.Error("expected CanaryTrapEnabled to be true")
	}
}

// TestFileOperations tests file registration, listing, and deletion
func TestFileOperations(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "shadow-vault-test-*.db")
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

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	userID := "file-test-user"
	_ = store.CreateUser(ctx, userID, "hash", "salt")

	// Register a file
	file := VaultFile{
		OriginalName: "secret.txt",
		DiskName:     "encrypted-abc123",
		Size:         1024,
		IsTrap:       false,
		UserID:       userID,
	}

	err = store.RegisterFile(ctx, file)
	if err != nil {
		t.Fatalf("failed to register file: %v", err)
	}

	// List files
	files, err := store.ListFiles(ctx, userID)
	if err != nil {
		t.Fatalf("failed to list files: %v", err)
	}

	if len(files) != 1 {
		t.Errorf("expected 1 file, got %d", len(files))
	}

	if files[0].OriginalName != "secret.txt" {
		t.Errorf("expected filename 'secret.txt', got '%s'", files[0].OriginalName)
	}

	// Get specific file
	retrieved, err := store.GetFile(ctx, userID, "secret.txt")
	if err != nil {
		t.Fatalf("failed to get file: %v", err)
	}

	if retrieved.Size != 1024 {
		t.Errorf("expected size 1024, got %d", retrieved.Size)
	}

	// Delete file record
	err = store.DeleteFileRecord(ctx, userID, "secret.txt")
	if err != nil {
		t.Fatalf("failed to delete file record: %v", err)
	}

	// Verify deletion
	files, err = store.ListFiles(ctx, userID)
	if err != nil {
		t.Fatalf("failed to list files after delete: %v", err)
	}

	if len(files) != 0 {
		t.Errorf("expected 0 files after delete, got %d", len(files))
	}
}

// TestSessionOperations tests session creation, retrieval, and deletion
func TestSessionOperations(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "shadow-vault-test-*.db")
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

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	userID := "session-test-user"
	_ = store.CreateUser(ctx, userID, "hash", "salt")

	// Create session
	session := Session{
		ID:        "test-session-123",
		UserID:    userID,
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(1 * time.Hour),
	}

	err = store.CreateSession(ctx, session)
	if err != nil {
		t.Fatalf("failed to create session: %v", err)
	}

	// Retrieve session
	retrieved, err := store.GetSession(ctx, "test-session-123")
	if err != nil {
		t.Fatalf("failed to get session: %v", err)
	}

	if retrieved.ID != "test-session-123" {
		t.Errorf("expected session ID 'test-session-123', got '%s'", retrieved.ID)
	}

	// Delete session
	err = store.DeleteSession(ctx, "test-session-123")
	if err != nil {
		t.Fatalf("failed to delete session: %v", err)
	}

	// Verify deletion - should fail now
	_, err = store.GetSession(ctx, "test-session-123")
	if err == nil {
		t.Error("expected error when getting deleted session")
	}
}

// TestBillingOperations tests billing-related operations
func TestBillingOperations(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "shadow-vault-test-*.db")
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

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	userID := "billing-test-user"
	_ = store.CreateUser(ctx, userID, "hash", "salt")

	// Get initial billing (should have defaults)
	quota, used, totalRecv, err := store.GetUserBilling(ctx, userID)
	if err != nil {
		t.Fatalf("failed to get user billing: %v", err)
	}

	// Default quota should be 1GB (1073741824 bytes)
	if quota <= 0 {
		t.Errorf("expected positive quota, got %d", quota)
	}

	_ = used
	_ = totalRecv

	// Set Monero address
	err = store.SetUserMoneroAddress(ctx, userID, "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A", 0)
	if err != nil {
		t.Fatalf("failed to set monero address: %v", err)
	}

	// Get Monero address
	addr, err := store.GetUserMoneroAddress(ctx, userID)
	if err != nil {
		t.Fatalf("failed to get monero address: %v", err)
	}

	if addr == "" {
		t.Error("expected non-empty monero address")
	}

	// Update quota
	newQuota := int64(10 * 1024 * 1024 * 1024) // 10GB
	err = store.UpdateUserQuota(ctx, userID, newQuota)
	if err != nil {
		t.Fatalf("failed to update quota: %v", err)
	}

	// Verify quota update
	quota, _, _, _ = store.GetUserBilling(ctx, userID)
	if quota != newQuota {
		t.Errorf("expected quota %d, got %d", newQuota, quota)
	}

	// Increment used storage
	err = store.IncrementUsedStorage(ctx, userID, 1024)
	if err != nil {
		t.Fatalf("failed to increment storage: %v", err)
	}

	// Verify storage increment
	_, used, _, _ = store.GetUserBilling(ctx, userID)
	if used != 1024 {
		t.Errorf("expected used storage 1024, got %d", used)
	}

	// Reset storage
	err = store.ResetUserStorage(ctx, userID)
	if err != nil {
		t.Fatalf("failed to reset storage: %v", err)
	}

	// Verify reset
	_, used, _, _ = store.GetUserBilling(ctx, userID)
	if used != 0 {
		t.Errorf("expected used storage 0 after reset, got %d", used)
	}
}

// TestDMSOperations tests DMS heartbeat and deadline operations
func TestDMSOperations(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "shadow-vault-test-*.db")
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

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	userID := "dms-ops-test-user"
	_ = store.CreateUser(ctx, userID, "hash", "salt")

	// Update DMS settings first
	err = store.UpdateUserSettings(ctx, userID, &User{
		DMSActive:   true,
		DMSDuration: 86400, // 24 hours
	})
	if err != nil {
		t.Fatalf("failed to update DMS settings: %v", err)
	}

	// Create a recipient (this creates a DMS schedule)
	_, err = store.CreateRecipient(ctx, userID, DMSRecipient{
		Label:   "Test Recipient",
		Address: "test@example.com",
	})
	if err != nil {
		t.Fatalf("failed to create recipient: %v", err)
	}

	// Send heartbeat
	err = store.UpdateDMSHeartbeat(ctx, userID)
	if err != nil {
		t.Fatalf("failed to update DMS heartbeat: %v", err)
	}

	// Get deadline
	deadline, err := store.GetDMSDeadline(ctx, userID)
	if err != nil {
		t.Fatalf("failed to get DMS deadline: %v", err)
	}

	if deadline == nil {
		t.Error("expected non-nil deadline")
	} else {
		// Deadline should be in the future (about 24 hours from now)
		now := time.Now()
		if deadline.Before(now) {
			t.Error("expected deadline to be in the future")
		}
	}

	// Disable DMS
	err = store.DisableDMSForUser(ctx, userID)
	if err != nil {
		t.Fatalf("failed to disable DMS: %v", err)
	}

	// Verify DMS is disabled
	user, err := store.GetUserByID(ctx, userID)
	if err != nil {
		t.Fatalf("failed to get user: %v", err)
	}

	if user.DMSActive {
		t.Error("expected DMSActive to be false after disable")
	}
}

// TestBurnKeyOperations tests the burn key functionality
func TestBurnKeyOperations(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "shadow-vault-test-*.db")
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

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	authHash := "test-burn-hash"

	// Initially, key should not be burned
	burned, err := store.IsKeyBurned(ctx, authHash)
	if err != nil {
		t.Fatalf("failed to check if key is burned: %v", err)
	}

	if burned {
		t.Error("expected key to not be burned initially")
	}

	// Burn the key
	err = store.BurnKey(ctx, authHash)
	if err != nil {
		t.Fatalf("failed to burn key: %v", err)
	}

	// Verify key is burned
	burned, err = store.IsKeyBurned(ctx, authHash)
	if err != nil {
		t.Fatalf("failed to check if key is burned: %v", err)
	}

	if !burned {
		t.Error("expected key to be burned")
	}
}

// TestDeleteUserAccount tests user account deletion
func TestDeleteUserAccount(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "shadow-vault-test-*.db")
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

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	userID := "delete-test-user"
	_ = store.CreateUser(ctx, userID, "hash", "salt")

	// Add some data
	recipientID, err := store.CreateRecipient(ctx, userID, DMSRecipient{
		Label:   "Test",
		Address: "test@example.com",
	})
	if err != nil {
		t.Fatalf("failed to create recipient: %v", err)
	}
	_ = recipientID

	// Delete account
	err = store.DeleteUserAccount(ctx, userID)
	if err != nil {
		t.Fatalf("failed to delete user account: %v", err)
	}

	// Verify user is deleted
	_, err = store.GetUserByID(ctx, userID)
	if err == nil {
		t.Error("expected error when getting deleted user")
	}
}

// TestPurgeUserFiles tests purging all user files
func TestPurgeUserFiles(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "shadow-vault-test-*.db")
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

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	userID := "purge-test-user"
	_ = store.CreateUser(ctx, userID, "hash", "salt")

	// Add multiple files
	for i := 0; i < 3; i++ {
		err = store.RegisterFile(ctx, VaultFile{
			OriginalName: "file" + string(rune('0'+i)),
			DiskName:     "encrypted-" + string(rune('0'+i)),
			Size:         1024,
			UserID:       userID,
		})
		if err != nil {
			t.Fatalf("failed to register file: %v", err)
		}
	}

	// Verify files exist
	files, _ := store.ListFiles(ctx, userID)
	if len(files) != 3 {
		t.Errorf("expected 3 files, got %d", len(files))
	}

	// Purge files
	err = store.PurgeUserFiles(ctx, userID)
	if err != nil {
		t.Fatalf("failed to purge user files: %v", err)
	}

	// Verify files are purged
	files, _ = store.ListFiles(ctx, userID)
	if len(files) != 0 {
		t.Errorf("expected 0 files after purge, got %d", len(files))
	}
}

// TestExpiredSchedules tests getting expired DMS schedules
func TestExpiredSchedules(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "shadow-vault-test-*.db")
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

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	userID := "expired-test-user"
	_ = store.CreateUser(ctx, userID, "hash", "salt")

	// Update DMS to be active with short duration
	_ = store.UpdateUserSettings(ctx, userID, &User{
		DMSActive:   true,
		DMSDuration: 86400,
	})

	// Create a recipient with an already-expired trigger time
	_, err = store.CreateRecipient(ctx, userID, DMSRecipient{
		Label:     "Expired Recipient",
		Address:   "expired@example.com",
		TriggerAt: time.Now().Add(-48 * time.Hour), // 48 hours ago - already expired
	})
	if err != nil {
		t.Fatalf("failed to create recipient: %v", err)
	}

	// Get expired schedules
	schedules, err := store.GetExpiredSchedules(ctx)
	if err != nil {
		t.Fatalf("failed to get expired schedules: %v", err)
	}

	// Should find our expired schedule
	found := false
	for _, s := range schedules {
		if s.UserID == userID {
			found = true
			break
		}
	}

	if !found {
		t.Error("expected to find expired schedule for test user")
	}
}

// TestInvalidateAllSessions tests session invalidation
func TestInvalidateAllSessions(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "shadow-vault-test-*.db")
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

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	userID := "invalidate-test-user"
	_ = store.CreateUser(ctx, userID, "hash", "salt")

	// Create multiple sessions
	for i := 0; i < 3; i++ {
		err = store.CreateSession(ctx, Session{
			ID:        "session-" + string(rune('0'+i)),
			UserID:    userID,
			CreatedAt: time.Now(),
			ExpiresAt: time.Now().Add(1 * time.Hour),
		})
		if err != nil {
			t.Fatalf("failed to create session: %v", err)
		}
	}

	// Invalidate all sessions
	err = store.InvalidateAllSessions(ctx)
	if err != nil {
		t.Fatalf("failed to invalidate sessions: %v", err)
	}

	// Verify all sessions are deleted
	for i := 0; i < 3; i++ {
		_, err = store.GetSession(ctx, "session-"+string(rune('0'+i)))
		if err == nil {
			t.Error("expected error when getting invalidated session")
		}
	}
}

// BenchmarkStoreOpen benchmarks store opening
func BenchmarkStoreOpen(b *testing.B) {
	tmpFile, _ := os.CreateTemp("", "shadow-vault-bench-*.db")
	tmpPath := tmpFile.Name()
	tmpFile.Close()
	os.Remove(tmpPath)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		store, _ := OpenStore(tmpPath)
		if store != nil {
			store.Close()
		}
	}

	os.Remove(tmpPath)
}

// BenchmarkUserCreation benchmarks user creation
func BenchmarkUserCreation(b *testing.B) {
	tmpFile, _ := os.CreateTemp("", "shadow-vault-bench-*.db")
	tmpPath := tmpFile.Name()
	tmpFile.Close()
	defer os.Remove(tmpPath)

	store, _ := OpenStore(tmpPath)
	defer store.Close()

	ctx := context.Background()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		store.CreateUser(ctx, "user-"+string(rune(i)), "hash", "salt")
	}
}

// BenchmarkFileRegistration benchmarks file registration
func BenchmarkFileRegistration(b *testing.B) {
	tmpFile, _ := os.CreateTemp("", "shadow-vault-bench-*.db")
	tmpPath := tmpFile.Name()
	tmpFile.Close()
	defer os.Remove(tmpPath)

	store, _ := OpenStore(tmpPath)
	defer store.Close()

	ctx := context.Background()
	userID := "bench-user"
	store.CreateUser(ctx, userID, "hash", "salt")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		store.RegisterFile(ctx, VaultFile{
			OriginalName: "file-" + string(rune(i%26+'a')),
			DiskName:     "enc-" + string(rune(i%26+'a')),
			Size:         1024,
			UserID:       userID,
		})
	}
}
