package dms

import (
	"context"
	"log"
	"sync"
	"time"

	"shadow-vault/backend/internal/core/vault"
)

// Manager handles the Dead Man's Switch polling and trigger logic for multiple users.
type Manager struct {
	mu           sync.Mutex
	store        vault.Store
	triggerFunc  func(vault.DMSSchedule)
	isRunning    bool
	stopChan     chan struct{}
	pollInterval time.Duration

	// Race condition fix: track in-flight triggers
	triggerWg  sync.WaitGroup
	triggering sync.Map // map[int64]bool - tracks schedule IDs currently being triggered
}

// NewManager creates a new Polling DMS Manager.
func NewManager(store vault.Store, triggerFunc func(vault.DMSSchedule)) *Manager {
	return &Manager{
		store:        store,
		triggerFunc:  triggerFunc,
		pollInterval: 1 * time.Minute, // Check every minute
		stopChan:     make(chan struct{}),
	}
}

// Start begins the polling loop.
func (m *Manager) Start() {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.isRunning {
		return
	}

	log.Println("DMS Manager: Starting Polling Loop...")
	m.isRunning = true
	go m.pollLoop()
}

// Stop halts the polling loop and waits for in-flight triggers to complete.
func (m *Manager) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.isRunning {
		return
	}

	close(m.stopChan)
	m.isRunning = false

	// Wait for all in-flight triggers to complete (with timeout)
	done := make(chan struct{})
	go func() {
		m.triggerWg.Wait()
		close(done)
	}()

	select {
	case <-done:
		log.Println("DMS Manager: Stopped (all triggers completed).")
	case <-time.After(30 * time.Second):
		log.Println("DMS Manager: Stopped (timeout waiting for triggers).")
	}
}

// Status returns true if the polling loop is running.
func (m *Manager) Status() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.isRunning
}

// Heartbeat updates the trigger time for a specific user.
func (m *Manager) Heartbeat(ctx context.Context, userID string) error {
	log.Printf("DMS: Heartbeat for user %s", userID)
	return m.store.UpdateDMSHeartbeat(ctx, userID)
}

func (m *Manager) pollLoop() {
	ticker := time.NewTicker(m.pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-m.stopChan:
			return
		case <-ticker.C:
			m.checkExpired()
		}
	}
}

func (m *Manager) checkExpired() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	schedules, err := m.store.GetExpiredSchedules(ctx)
	if err != nil {
		log.Printf("DMS Manager: Failed to check schedules: %v", err)
		return
	}

	for _, sched := range schedules {
		// RACE CONDITION FIX: Use atomic check-and-set to prevent duplicate triggers
		// LoadOrStore returns (existingValue, wasLoaded)
		// Use UserID instead of ScheduleID to deduplicate across recipients for the same user
		_, wasLoaded := m.triggering.LoadOrStore(sched.UserID, true)
		if wasLoaded {
			continue // Already triggering for this user
		}
		m.triggerWg.Add(1)

		log.Printf("DMS: EXPIRED SCHEDULE DETECTED for User %s (ID: %d)", sched.UserID, sched.ID)

		// Launch trigger in goroutine to not block poller
		go func(s vault.DMSSchedule) {
			defer m.triggerWg.Done()
			defer m.triggering.Delete(s.UserID)
			m.triggerFunc(s)
		}(sched)
	}
}
