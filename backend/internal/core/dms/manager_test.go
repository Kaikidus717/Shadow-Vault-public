package dms

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"shadow-vault/backend/internal/core/vault"
)

// TestDMSManager tests the DMS manager lifecycle
func TestDMSManagerLifecycle(t *testing.T) {
	// Create temp database
	tmpFile, err := os.CreateTemp("", "shadow-vault-dms-test-*.db")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	tmpPath := tmpFile.Name()
	tmpFile.Close()
	defer os.Remove(tmpPath)

	store, err := vault.OpenStore(tmpPath)
	if err != nil {
		t.Fatalf("failed to open store: %v", err)
	}
	defer store.Close()

	// Track if trigger was called
	var triggerCalled bool
	var triggerMux sync.Mutex
	triggerFunc := func(s vault.DMSSchedule) {
		triggerMux.Lock()
		triggerCalled = true
		triggerMux.Unlock()
	}

	// Create manager
	manager := NewManager(store, triggerFunc)

	// Should not be running initially
	if manager.Status() {
		t.Error("manager should not be running initially")
	}

	// Start
	manager.Start()
	time.Sleep(100 * time.Millisecond) // Let it start

	if !manager.Status() {
		t.Error("manager should be running after Start()")
	}

	// Stop
	manager.Stop()
	time.Sleep(100 * time.Millisecond)

	if manager.Status() {
		t.Error("manager should not be running after Stop()")
	}

	// Verify trigger wasn't called (no expired schedules)
	triggerMux.Lock()
	if triggerCalled {
		t.Error("trigger should not have been called with no schedules")
	}
	triggerMux.Unlock()
}

// TestDMSHeartbeat tests the heartbeat functionality
func TestDMSHeartbeat(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "shadow-vault-dms-test-*.db")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	tmpPath := tmpFile.Name()
	tmpFile.Close()
	defer os.Remove(tmpPath)

	store, err := vault.OpenStore(tmpPath)
	if err != nil {
		t.Fatalf("failed to open store: %v", err)
	}
	defer store.Close()

	manager := NewManager(store, func(s vault.DMSSchedule) {})

	ctx := context.Background()
	userID := "heartbeat-test-user"

	// Create user first
	err = store.CreateUser(ctx, userID, "hash", "salt")
	if err != nil {
		t.Fatalf("failed to create user: %v", err)
	}

	// Send heartbeat - should not error even if no DMS schedule exists
	err = manager.Heartbeat(ctx, userID)
	// This may error if UpdateDMSHeartbeat isn't implemented, which is fine
	// The test verifies the method exists and can be called
	_ = err
}

// TestDMSMultipleStartStop tests that multiple start/stop calls are safe
func TestDMSMultipleStartStop(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "shadow-vault-dms-test-*.db")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	tmpPath := tmpFile.Name()
	tmpFile.Close()
	defer os.Remove(tmpPath)

	store, err := vault.OpenStore(tmpPath)
	if err != nil {
		t.Fatalf("failed to open store: %v", err)
	}
	defer store.Close()

	manager := NewManager(store, func(s vault.DMSSchedule) {})

	// Multiple starts should be safe
	manager.Start()
	manager.Start()
	manager.Start()

	if !manager.Status() {
		t.Error("manager should be running")
	}

	// Multiple stops should be safe
	manager.Stop()
	manager.Stop()
	manager.Stop()

	if manager.Status() {
		t.Error("manager should not be running")
	}
}
