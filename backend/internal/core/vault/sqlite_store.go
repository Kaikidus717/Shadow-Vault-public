package vault

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"strconv"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

// sqliteStore wraps the SQLite database that backs the Dead Man's Switch,
// Canary Trap, and other vault metadata.
type sqliteStore struct {
	db *sql.DB
}

// OpenStore opens (or creates) the SQLite database at the given path and
// ensures the schema is present. This variant does not enable encryption.
func OpenStore(path string) (Store, error) {
	return openStore(path, nil)
}

// OpenStoreWithKey opens (or creates) the database and applies a SQLCipher
// key if provided. The key must never be persisted to disk and should be
// supplied from locked RAM (e.g. via mlocker).
// Note: Requires go-sqlite3 to be compiled with SQLCipher support (-tags sqlcipher).
func OpenStoreWithKey(path string, key []byte) (Store, error) {
	return openStore(path, key)
}

func openStore(path string, key []byte) (Store, error) {
	dsn := fmt.Sprintf("%s?_foreign_keys=on&_journal_mode=WAL&_busy_timeout=5000", path)
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, err
	}

	// If a key is provided, try to apply SQLCipher PRAGMA.
	// On plain SQLite builds this will fail, so we log a warning and continue.
	if len(key) > 0 {
		if _, err := db.Exec(`PRAGMA key = ?`, string(key)); err != nil {
			_ = db.Close()
			// Return error - caller should handle this gracefully
			return nil, fmt.Errorf("SQLCipher not available: %w (to use DB encryption, compile with -tags sqlcipher)", err)
		}
		// Verify encryption is working
		var count int
		if err := db.QueryRow("SELECT count(*) FROM sqlite_master").Scan(&count); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("SQLCipher key verification failed: %w", err)
		}
		log.Printf("SQLCipher database encryption enabled successfully")
	}

	s := &sqliteStore{db: db}
	if err := s.initSchema(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close releases underlying database resources.
func (s *sqliteStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// ... (Constructors remain same)

func (s *sqliteStore) initSchema(ctx context.Context) error {
	schema := `
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  auth_hash TEXT NOT NULL UNIQUE,
  salt TEXT NOT NULL,
  monero_subaddr_index INTEGER DEFAULT 0,
  monero_subaddr TEXT DEFAULT '',
  storage_quota INTEGER DEFAULT 104857600, -- 100MB
  used_storage INTEGER DEFAULT 0,
  dms_active INTEGER DEFAULT 0,
  dms_duration INTEGER DEFAULT 86400,
  dms_payload_message TEXT DEFAULT '',
  auto_lock_enabled INTEGER DEFAULT 1,
  secure_delete_enabled INTEGER DEFAULT 1,
  canary_trap_enabled INTEGER DEFAULT 1,
  dms_token TEXT DEFAULT '',
  dms_token_expiry TIMESTAMP,
  created_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  hardware_key INTEGER DEFAULT 0,
  dms_recipient_id INTEGER DEFAULT 0,
  created_at TIMESTAMP NOT NULL,
  expires_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS vault_files (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  original_name TEXT NOT NULL,
  disk_name TEXT NOT NULL,
  size INTEGER NOT NULL,
  is_trap INTEGER DEFAULT 0,
  created_at TIMESTAMP NOT NULL,
  UNIQUE(user_id, original_name)
);

CREATE TABLE IF NOT EXISTS dms_recipients (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  label TEXT NOT NULL,
  address TEXT NOT NULL,
  retrieval_token TEXT DEFAULT '',
  token_expiry TIMESTAMP,
  payload_path TEXT DEFAULT '',
  payload_message TEXT DEFAULT '',
  created_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS dms_recipient_files (
  recipient_id INTEGER NOT NULL REFERENCES dms_recipients(id) ON DELETE CASCADE,
  file_id INTEGER NOT NULL REFERENCES vault_files(id) ON DELETE CASCADE,
  PRIMARY KEY(recipient_id, file_id)
);

CREATE TABLE IF NOT EXISTS dms_schedules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  recipient_id INTEGER NOT NULL REFERENCES dms_recipients(id) ON DELETE CASCADE,
  payload_path TEXT NOT NULL,
  trigger_at TIMESTAMP NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  created_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS canary_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
  path TEXT NOT NULL,
  op TEXT NOT NULL,
  confirmed INTEGER DEFAULT 0,
  occurred_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS burned_keys (
  auth_hash TEXT PRIMARY KEY,
  burned_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS processed_payments (
  tx_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  amount INTEGER NOT NULL,
  processed_at TIMESTAMP NOT NULL
);
`
	_, err := s.db.ExecContext(ctx, schema)

	// Keep migrations for existing installations
	s.migrateAddColumn(ctx, "canary_events", "confirmed", "INTEGER DEFAULT 0")
	s.migrateAddColumn(ctx, "canary_events", "user_id", "TEXT")
	s.migrateAddColumn(ctx, "users", "monero_subaddr_index", "INTEGER DEFAULT 0")
	s.migrateAddColumn(ctx, "users", "monero_subaddr", "TEXT DEFAULT ''")
	s.migrateAddColumn(ctx, "users", "storage_quota", "INTEGER DEFAULT 104857600")
	s.migrateAddColumn(ctx, "users", "used_storage", "INTEGER DEFAULT 0")
	s.migrateAddColumn(ctx, "users", "dms_active", "INTEGER DEFAULT 0")
	s.migrateAddColumn(ctx, "users", "dms_duration", "INTEGER DEFAULT 86400")
	s.migrateAddColumn(ctx, "users", "dms_payload_message", "TEXT DEFAULT ''")
	s.migrateAddColumn(ctx, "users", "auto_lock_enabled", "INTEGER DEFAULT 1")
	s.migrateAddColumn(ctx, "users", "secure_delete_enabled", "INTEGER DEFAULT 1")
	s.migrateAddColumn(ctx, "users", "canary_trap_enabled", "INTEGER DEFAULT 1")
	s.migrateAddColumn(ctx, "users", "dms_token", "TEXT DEFAULT ''")
	s.migrateAddColumn(ctx, "users", "dms_token_expiry", "TIMESTAMP")
	s.migrateAddColumn(ctx, "vault_files", "is_trap", "INTEGER DEFAULT 0")
	s.migrateAddColumn(ctx, "sessions", "hardware_key", "INTEGER DEFAULT 0")
	s.migrateAddColumn(ctx, "sessions", "dms_recipient_id", "INTEGER DEFAULT 0")
	s.migrateAddColumn(ctx, "dms_recipients", "retrieval_token", "TEXT DEFAULT ''")
	s.migrateAddColumn(ctx, "dms_recipients", "token_expiry", "TIMESTAMP")
	s.migrateAddColumn(ctx, "dms_recipients", "payload_path", "TEXT DEFAULT ''")
	s.migrateAddColumn(ctx, "dms_recipients", "payload_message", "TEXT DEFAULT ''")
	s.migrateAddColumn(ctx, "burned_keys", "burned_at", "DATETIME") // Migration for burned_keys table

	// Ensure UNIQUE constraint on vault_files (SQLite doesn't support ADD CONSTRAINT well, but we can try)
	// For existing tables without unique, this might fail or be skipped.
	// In production, we'd do a table swap if needed.
	_, _ = s.db.ExecContext(ctx, "CREATE UNIQUE INDEX IF NOT EXISTS idx_user_file ON vault_files(user_id, original_name)")

	// Performance optimization indexes
	_, _ = s.db.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_canary_user_time ON canary_events(user_id, occurred_at DESC)`)
	_, _ = s.db.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_vault_user ON vault_files(user_id)`)
	_, _ = s.db.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_dms_recip_user ON dms_recipients(user_id)`)

	return err
}

// ... (CreateSession/GetSession remain same)

// LogCanaryEvent records a filesystem event for later inspection.
func (s *sqliteStore) LogCanaryEvent(ctx context.Context, userID, path, op string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO canary_events(user_id, path, op, occurred_at) VALUES (?, ?, ?, ?)`,
		userID, path, op, time.Now().UTC(),
	)
	return err
}

// ListCanaryEvents returns the most recent N canary events for a specific user.
func (s *sqliteStore) ListCanaryEvents(ctx context.Context, userID string, limit int) ([]CanaryEvent, error) {
	if limit <= 0 {
		limit = 100
	}
	start := time.Now().UTC()
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, path, op, occurred_at, COALESCE(confirmed, 0) FROM canary_events WHERE user_id = ? ORDER BY occurred_at DESC LIMIT ?`,
		userID, limit,
	)
	if err != nil {
		log.Printf("DB Error: ListCanaryEvents failed for %s: %v", userID, err)
		return nil, err
	}
	defer rows.Close()
	took := time.Since(start)
	if took > 500*time.Millisecond {
		log.Printf("[SLOW] DB: ListCanaryEvents for %s took %v", userID, took)
	}

	var out = []CanaryEvent{}
	for rows.Next() {
		var e CanaryEvent
		var confirmed int
		if err := rows.Scan(&e.ID, &e.Path, &e.Op, &e.OccurredAt, &confirmed); err != nil {
			return nil, err
		}
		e.Confirmed = confirmed == 1
		out = append(out, e)
	}
	return out, rows.Err()
}

// CountUnconfirmedCanaryEvents returns the number of unconfirmed canary events (breaches).
func (s *sqliteStore) CountUnconfirmedCanaryEvents(ctx context.Context, userID string) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM canary_events WHERE user_id = ? AND (confirmed IS NULL OR confirmed = 0)", userID).Scan(&count)
	return count, err
}

// ConfirmCanaryEvent marks a canary event as confirmed (acknowledged by owner).
func (s *sqliteStore) ConfirmCanaryEvent(ctx context.Context, userID string, eventID int64) error {
	_, err := s.db.ExecContext(ctx, "UPDATE canary_events SET confirmed = 1 WHERE id = ? AND user_id = ?", eventID, userID)
	return err
}

// CountCanaryEvents returns the total number of canary events for a user.
func (s *sqliteStore) CountCanaryEvents(ctx context.Context, userID string) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM canary_events WHERE user_id = ?", userID).Scan(&count)
	return count, err
}

func (s *sqliteStore) CreateSession(ctx context.Context, session Session) error {
	hwKeyInt := 0
	if session.RequiresHardwareKey {
		hwKeyInt = 1
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions(id, user_id, hardware_key, dms_recipient_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)`,
		session.ID, session.UserID, hwKeyInt, session.DMSRecipientID, session.CreatedAt, session.ExpiresAt,
	)
	return err
}

func (s *sqliteStore) GetSession(ctx context.Context, id string) (*Session, error) {
	var sess Session
	var hwKeyInt int
	err := s.db.QueryRowContext(ctx,
		`SELECT id, user_id, hardware_key, dms_recipient_id, created_at, expires_at FROM sessions WHERE id = ? AND expires_at > ?`,
		id, time.Now().UTC(),
	).Scan(&sess.ID, &sess.UserID, &hwKeyInt, &sess.DMSRecipientID, &sess.CreatedAt, &sess.ExpiresAt)
	if err != nil {
		return nil, err
	}
	sess.RequiresHardwareKey = hwKeyInt != 0
	return &sess, nil
}

func (s *sqliteStore) DeleteSession(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, id)
	return err
}

// InvalidateAllSessions removes all sessions from the database.
// This is called on server startup to ensure all sessions are invalid
// after a restart (since encryption keys are only in memory).
func (s *sqliteStore) InvalidateAllSessions(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions`)
	if err != nil {
		log.Printf("Warning: Failed to invalidate sessions: %v", err)
	}
	return err
}

// RotateSession creates a new session with a new ID while preserving the user's session data.
// This is called periodically to limit the exposure window if a session is compromised.
func (s *sqliteStore) RotateSession(ctx context.Context, oldSessionID, newSessionID string, newExpiresAt time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Get the old session data to copy to new session
	var userID string
	var hwKeyInt int
	var dmsRecipientID int64
	var createdAt time.Time
	err = tx.QueryRowContext(ctx,
		`SELECT user_id, hardware_key, dms_recipient_id, created_at FROM sessions WHERE id = ?`,
		oldSessionID).Scan(&userID, &hwKeyInt, &dmsRecipientID, &createdAt)
	if err != nil {
		return fmt.Errorf("old session not found: %w", err)
	}

	// Insert new session with new ID but same data (including DMS recipient ID for emergency sessions)
	_, err = tx.ExecContext(ctx,
		`INSERT INTO sessions(id, user_id, hardware_key, dms_recipient_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)`,
		newSessionID, userID, hwKeyInt, dmsRecipientID, createdAt, newExpiresAt)
	if err != nil {
		return fmt.Errorf("failed to create new session: %w", err)
	}

	// Delete old session
	_, err = tx.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, oldSessionID)
	if err != nil {
		return fmt.Errorf("failed to delete old session: %w", err)
	}

	return tx.Commit()
}

func (s *sqliteStore) migrateAddColumn(ctx context.Context, table, col, colType string) {
	// Best effort migration (ignore error if column exists)
	query := fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, col, colType)
	_, _ = s.db.ExecContext(ctx, query)
}

// ... (CanaryEvent remains in store.go)

// CreateRecipient adds a new DMS recipient for a specific user and creates corresponding schedule.
func (s *sqliteStore) CreateRecipient(ctx context.Context, userID string, r DMSRecipient) (int64, error) {
	now := time.Now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx,
		`INSERT INTO dms_recipients(user_id, label, address, payload_path, payload_message, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		userID, r.Label, r.Address, r.PayloadPath, r.PayloadMessage, now,
	)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}

	for _, fid := range r.FileIDs {
		_, err := tx.ExecContext(ctx, `INSERT INTO dms_recipient_files (recipient_id, file_id) VALUES (?, ?)`, id, fid)
		if err != nil {
			return 0, err
		}
	}

	// Create corresponding dms_schedule entry
	// Default trigger_at to user's DMSDuration setting or 30 days if not set
	triggerAt := r.TriggerAt
	if triggerAt.IsZero() {
		// Look up user's DMS duration setting
		var dmsDuration int
		err := s.db.QueryRowContext(ctx,
			"SELECT COALESCE(dms_duration, 86400) FROM users WHERE id = ?", userID).Scan(&dmsDuration)
		if err != nil || dmsDuration <= 0 {
			dmsDuration = 86400 // Default to 1 day if not set
		}
		triggerAt = now.Add(time.Duration(dmsDuration) * time.Second)
	}
	payloadPath := r.PayloadPath
	if payloadPath == "" {
		payloadPath = "default_payload" // Will be set properly when files are added
	}

	_, err = tx.ExecContext(ctx,
		`INSERT INTO dms_schedules(user_id, recipient_id, payload_path, trigger_at, active, created_at) VALUES (?, ?, ?, ?, 1, ?)`,
		userID, id, payloadPath, triggerAt, now,
	)
	if err != nil {
		return 0, err
	}

	return id, tx.Commit()
}

// ListRecipients returns all configured recipients for a user ordered by creation.
func (s *sqliteStore) ListRecipients(ctx context.Context, userID string) ([]DMSRecipient, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, label, address, payload_path, payload_message, created_at FROM dms_recipients WHERE user_id = ? ORDER BY created_at ASC`,
		userID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out = []DMSRecipient{}
	for rows.Next() {
		var r DMSRecipient
		if err := rows.Scan(&r.ID, &r.Label, &r.Address, &r.PayloadPath, &r.PayloadMessage, &r.CreatedAt); err != nil {
			return nil, err
		}

		// Fetch file IDs
		frows, err := s.db.QueryContext(ctx, `SELECT file_id FROM dms_recipient_files WHERE recipient_id = ?`, r.ID)
		if err == nil {
			for frows.Next() {
				var fid int64
				if err := frows.Scan(&fid); err == nil {
					r.FileIDs = append(r.FileIDs, fid)
				}
			}
			frows.Close()
		}

		out = append(out, r)
	}
	return out, rows.Err()
}

// Deprecated global canary methods removed.

// ListSchedules returns all active DMS schedules.
func (s *sqliteStore) ListSchedules(ctx context.Context) ([]DMSSchedule, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, recipient_id, payload_path, trigger_at, active, created_at FROM dms_schedules WHERE active = 1`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []DMSSchedule
	for rows.Next() {
		var sched DMSSchedule
		var activeInt int
		if err := rows.Scan(&sched.ID, &sched.RecipientID, &sched.PayloadPath, &sched.TriggerAt, &activeInt, &sched.CreatedAt); err != nil {
			return nil, err
		}
		sched.Active = activeInt != 0
		out = append(out, sched)
	}
	return out, rows.Err()
}

// ... (User remains in store.go)

// CreateUser registers a new user via their hashed mnemonic.
func (s *sqliteStore) CreateUser(ctx context.Context, id, authHash, salt string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO users(id, auth_hash, salt, created_at) VALUES (?, ?, ?, ?)`,
		id, authHash, salt, time.Now().UTC(),
	)
	return err
}

// GetUserByAuthHash validates login by checking if the hash exists.
func (s *sqliteStore) GetUserByAuthHash(ctx context.Context, authHash string) (*User, error) {
	var u User
	var dmsActiveInt, autoLockInt, secureDelInt, canaryInt int
	err := s.db.QueryRowContext(ctx,
		`SELECT id, auth_hash, salt, created_at, dms_active, dms_duration, dms_payload_message, auto_lock_enabled, secure_delete_enabled, canary_trap_enabled FROM users WHERE auth_hash = ?`,
		authHash,
	).Scan(&u.ID, &u.AuthHash, &u.Salt, &u.CreatedAt, &dmsActiveInt, &u.DMSDuration, &u.DMSPayloadMessage, &autoLockInt, &secureDelInt, &canaryInt)
	if err != nil {
		return nil, err
	}
	u.DMSActive = dmsActiveInt != 0
	u.AutoLockEnabled = autoLockInt != 0
	u.SecureDeleteEnabled = secureDelInt != 0
	u.CanaryTrapEnabled = canaryInt != 0
	return &u, nil
}

// GetUserByID retrieves a user by ID.
func (s *sqliteStore) GetUserByID(ctx context.Context, id string) (*User, error) {
	var u User
	var dmsActiveInt, autoLockInt, secureDelInt, canaryInt int
	err := s.db.QueryRowContext(ctx,
		`SELECT id, created_at, dms_active, dms_duration, dms_payload_message, auto_lock_enabled, secure_delete_enabled, canary_trap_enabled FROM users WHERE id = ?`,
		id,
	).Scan(&u.ID, &u.CreatedAt, &dmsActiveInt, &u.DMSDuration, &u.DMSPayloadMessage, &autoLockInt, &secureDelInt, &canaryInt)
	if err != nil {
		return nil, err
	}
	u.DMSActive = dmsActiveInt != 0
	u.AutoLockEnabled = autoLockInt != 0
	u.SecureDeleteEnabled = secureDelInt != 0
	u.CanaryTrapEnabled = canaryInt != 0
	return &u, nil
}

func (s *sqliteStore) SetRecipientToken(ctx context.Context, recipientID int64, token string, expiry time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE dms_recipients SET retrieval_token = ?, token_expiry = ? WHERE id = ?`,
		token, expiry, recipientID,
	)
	return err
}

func (s *sqliteStore) GetRecipientByToken(ctx context.Context, token string) (*DMSRecipient, string, error) {
	var r DMSRecipient
	var userID string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, user_id, label, address, payload_path, payload_message, created_at, retrieval_token, token_expiry FROM dms_recipients WHERE retrieval_token = ?`,
		token,
	).Scan(&r.ID, &userID, &r.Label, &r.Address, &r.PayloadPath, &r.PayloadMessage, &r.CreatedAt, &r.RetrievalToken, &r.TokenExpiry)
	if err != nil {
		return nil, "", err
	}
	return &r, userID, nil
}

// GetRecipientByIDAndToken validates that a token belongs to a specific recipient ID
func (s *sqliteStore) GetRecipientByIDAndToken(ctx context.Context, recipientIDStr string, token string) (*DMSRecipient, string, error) {
	// Parse recipient ID
	recipientID, err := strconv.ParseInt(recipientIDStr, 10, 64)
	if err != nil {
		return nil, "", fmt.Errorf("invalid recipient ID")
	}

	var r DMSRecipient
	var userID string
	err = s.db.QueryRowContext(ctx,
		`SELECT id, user_id, label, address, payload_path, payload_message, created_at, retrieval_token, token_expiry FROM dms_recipients WHERE id = ? AND retrieval_token = ?`,
		recipientID, token,
	).Scan(&r.ID, &userID, &r.Label, &r.Address, &r.PayloadPath, &r.PayloadMessage, &r.CreatedAt, &r.RetrievalToken, &r.TokenExpiry)
	if err != nil {
		return nil, "", err
	}
	return &r, userID, nil
}

// UpdateUserSettings updates all security settings for the user.
func (s *sqliteStore) UpdateUserSettings(ctx context.Context, userID string, user *User) error {
	activeInt := 0
	if user.DMSActive {
		activeInt = 1
	}
	autoLockInt := 0
	if user.AutoLockEnabled {
		autoLockInt = 1
	}
	secureDelInt := 0
	if user.SecureDeleteEnabled {
		secureDelInt = 1
	}
	canaryInt := 0
	if user.CanaryTrapEnabled {
		canaryInt = 1
	}

	_, err := s.db.ExecContext(ctx,
		`UPDATE users SET dms_active = ?, dms_duration = ?, dms_payload_message = ?, auto_lock_enabled = ?, secure_delete_enabled = ?, canary_trap_enabled = ? WHERE id = ?`,
		activeInt, user.DMSDuration, user.DMSPayloadMessage, autoLockInt, secureDelInt, canaryInt, userID,
	)
	return err
}

// GetUserMoneroAddress retrieves the cached payment address.
func (s *sqliteStore) GetUserMoneroAddress(ctx context.Context, userID string) (string, error) {
	var addr string
	err := s.db.QueryRowContext(ctx, `SELECT monero_subaddr FROM users WHERE id = ?`, userID).Scan(&addr)
	return addr, err
}

// SetUserMoneroAddress updates the user's payment address.
func (s *sqliteStore) SetUserMoneroAddress(ctx context.Context, userID, address string, index uint64) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE users SET monero_subaddr = ?, monero_subaddr_index = ? WHERE id = ?`,
		address, index, userID,
	)
	return err
}

// GetUserBilling returns billing info (quota, used, monero index).
func (s *sqliteStore) GetUserBilling(ctx context.Context, userID string) (int64, int64, uint64, error) {
	var quota, used int64
	var idx uint64
	err := s.db.QueryRowContext(ctx,
		`SELECT storage_quota, used_storage, monero_subaddr_index FROM users WHERE id = ?`,
		userID,
	).Scan(&quota, &used, &idx)
	if err != nil {
		return 0, 0, 0, err
	}
	return quota, used, idx, nil
}

// UpdateUserQuota updates the quota and used storage.
func (s *sqliteStore) UpdateUserQuota(ctx context.Context, userID string, newQuota int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE users SET storage_quota = ? WHERE id = ?`, newQuota, userID)
	return err
}

// IncrementUsedStorage adds to the used storage counter.
// Uses MAX to prevent storage from going negative.
func (s *sqliteStore) IncrementUsedStorage(ctx context.Context, userID string, delta int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE users SET used_storage = MAX(0, used_storage + ?) WHERE id = ?`, delta, userID)
	return err
}

func (s *sqliteStore) ResetUserStorage(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE users SET used_storage = 0 WHERE id = ?`, userID)
	return err
}

// GetAllUsersWithMoneroAddress returns all users with Monero subaddresses.
func (s *sqliteStore) GetAllUsersWithMoneroAddress(ctx context.Context) ([]UserMoneroInfo, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, monero_subaddr_index, storage_quota FROM users WHERE monero_subaddr_index > 0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []UserMoneroInfo
	for rows.Next() {
		var u UserMoneroInfo
		if err := rows.Scan(&u.UserID, &u.MoneroIndex, &u.CurrentQuota); err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

// DeleteUserAccount permanently removes a user and all their data (via CASCADE).
func (s *sqliteStore) DeleteUserAccount(ctx context.Context, userID string) error {
	// First get the auth_hash to burn it
	var authHash string
	err := s.db.QueryRowContext(ctx, "SELECT auth_hash FROM users WHERE id = ?", userID).Scan(&authHash)
	if err == nil && authHash != "" {
		_ = s.BurnKey(ctx, authHash)
	}

	_, err = s.db.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, userID)
	return err
}

// BurnKey adds an auth_hash to the blacklist.
func (s *sqliteStore) BurnKey(ctx context.Context, authHash string) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO burned_keys(auth_hash, burned_at) VALUES (?, ?)`, authHash, time.Now().UTC())
	return err
}

// IsKeyBurned checks if an auth_hash is on the blacklist.
func (s *sqliteStore) IsKeyBurned(ctx context.Context, authHash string) (bool, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM burned_keys WHERE auth_hash = ?`, authHash).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

// UpdateDMSHeartbeat extends the countdown for a specific user's active schedules.
func (s *sqliteStore) UpdateDMSHeartbeat(ctx context.Context, userID string) error {
	var duration int
	var active int
	err := s.db.QueryRowContext(ctx, `SELECT dms_duration, dms_active FROM users WHERE id = ?`, userID).Scan(&duration, &active)
	if err != nil {
		return err
	}

	if active == 0 {
		return nil // DMS is disabled for this user
	}

	newDeadline := time.Now().UTC().Add(time.Duration(duration) * time.Second)
	// Update all active schedules for this user.
	_, err = s.db.ExecContext(ctx,
		`UPDATE dms_schedules SET trigger_at = ? WHERE user_id = ? AND active = 1`,
		newDeadline, userID,
	)
	return err
}

// GetExpiredSchedules returns all active schedules where trigger_at is in the past.
func (s *sqliteStore) GetExpiredSchedules(ctx context.Context) ([]DMSSchedule, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, user_id, recipient_id, payload_path, trigger_at, active, created_at 
		 FROM dms_schedules 
		 WHERE active = 1 AND trigger_at < ?`,
		time.Now().UTC(),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []DMSSchedule
	for rows.Next() {
		var sched DMSSchedule
		var userID sql.NullString
		var activeInt int

		if err := rows.Scan(&sched.ID, &userID, &sched.RecipientID, &sched.PayloadPath, &sched.TriggerAt, &activeInt, &sched.CreatedAt); err != nil {
			return nil, err
		}
		if userID.Valid {
			sched.UserID = userID.String // We need to add this field to DMSSchedule struct
		}
		sched.Active = activeInt != 0
		out = append(out, sched)
	}
	return out, rows.Err()
}

// DisableDMSForUser deactivates all DMS schedules for a specific user.
func (s *sqliteStore) DisableDMSForUser(ctx context.Context, userID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Update all schedules to inactive
	_, err = tx.ExecContext(ctx, `UPDATE dms_schedules SET active = 0 WHERE user_id = ?`, userID)
	if err != nil {
		return err
	}
	// Also update the user's DMS setting
	_, err = tx.ExecContext(ctx, `UPDATE users SET dms_active = 0 WHERE id = ?`, userID)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// ClaimDMS atomically claims the Dead Man's Switch for a user.
// Returns true if the switch was successfully claimed (first to transition from active to inactive).
func (s *sqliteStore) ClaimDMS(ctx context.Context, userID string) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	// 1. Atomically claim by setting user.dms_active from 1 -> 0
	res, err := tx.ExecContext(ctx, `UPDATE users SET dms_active = 0 WHERE id = ? AND dms_active = 1`, userID)
	if err != nil {
		return false, err
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if rows == 0 {
		return false, nil // Already claimed or disabled
	}

	// 2. Also deactivate all schedules for this user to ensure poller stops finding them
	_, err = tx.ExecContext(ctx, `UPDATE dms_schedules SET active = 0 WHERE user_id = ?`, userID)
	if err != nil {
		return false, err
	}

	return true, tx.Commit()
}

// GetDMSDeadline returns the next trigger time for a user's active DMS schedules.
func (s *sqliteStore) GetDMSDeadline(ctx context.Context, userID string) (*time.Time, error) {
	var result interface{}
	err := s.db.QueryRowContext(ctx,
		`SELECT MIN(trigger_at) FROM dms_schedules WHERE user_id = ? AND active = 1`,
		userID,
	).Scan(&result)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	if result == nil {
		return nil, nil
	}
	// Handle different return types from SQLite
	switch v := result.(type) {
	case time.Time:
		return &v, nil
	case []byte:
		return parseTimeFromString(string(v))
	case string:
		return parseTimeFromString(v)
	default:
		return nil, nil
	}
}

// parseTimeFromString tries multiple time formats to parse a time string
func parseTimeFromString(s string) (*time.Time, error) {
	// Try multiple layouts
	layouts := []string{
		"2006-01-02 15:04:05.999999999 -07:00",
		"2006-01-02 15:04:05.999999999Z07:00",
		"2006-01-02 15:04:05 -07:00",
		"2006-01-02 15:04:05Z07:00",
		time.RFC3339,
		time.RFC3339Nano,
	}
	for _, layout := range layouts {
		t, err := time.Parse(layout, s)
		if err == nil {
			return &t, nil
		}
	}
	return nil, fmt.Errorf("unable to parse time: %s", s)
}

// VaultFile represents a file record in the database.
type VaultFile struct {
	ID           int64     `json:"id"`
	UserID       string    `json:"user_id"`
	OriginalName string    `json:"original_name"`
	DiskName     string    `json:"disk_name"`
	Size         int64     `json:"size"`
	IsTrap       bool      `json:"is_trap"`
	CreatedAt    time.Time `json:"created_at"`
}

func (s *sqliteStore) RegisterFile(ctx context.Context, f VaultFile) error {
	isTrapInt := 0
	if f.IsTrap {
		isTrapInt = 1
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO vault_files(user_id, original_name, disk_name, size, is_trap, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		f.UserID, f.OriginalName, f.DiskName, f.Size, isTrapInt, time.Now().UTC(),
	)
	return err
}

func (s *sqliteStore) ListFiles(ctx context.Context, userID string) ([]VaultFile, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, original_name, disk_name, size, is_trap, created_at FROM vault_files WHERE user_id = ? ORDER BY created_at DESC`,
		userID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []VaultFile
	for rows.Next() {
		var f VaultFile
		var trapInt int
		if err := rows.Scan(&f.ID, &f.OriginalName, &f.DiskName, &f.Size, &trapInt, &f.CreatedAt); err != nil {
			return nil, err
		}
		f.IsTrap = trapInt != 0
		out = append(out, f)
	}
	return out, nil
}

func (s *sqliteStore) ListRecipientFiles(ctx context.Context, recipientID int64) ([]VaultFile, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT f.id, f.original_name, f.disk_name, f.size, f.is_trap, f.created_at 
		 FROM vault_files f
		 JOIN dms_recipient_files rf ON f.id = rf.file_id
		 WHERE rf.recipient_id = ?
		 ORDER BY f.created_at DESC`,
		recipientID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []VaultFile
	for rows.Next() {
		var f VaultFile
		var trapInt int
		if err := rows.Scan(&f.ID, &f.OriginalName, &f.DiskName, &f.Size, &trapInt, &f.CreatedAt); err != nil {
			return nil, err
		}
		f.IsTrap = trapInt != 0
		out = append(out, f)
	}
	return out, nil
}

func (s *sqliteStore) GetFile(ctx context.Context, userID, originalName string) (*VaultFile, error) {
	var f VaultFile
	var trapInt int
	err := s.db.QueryRowContext(ctx,
		`SELECT id, original_name, disk_name, size, is_trap, created_at FROM vault_files WHERE user_id = ? AND original_name = ?`,
		userID, originalName,
	).Scan(&f.ID, &f.OriginalName, &f.DiskName, &f.Size, &trapInt, &f.CreatedAt)
	if err != nil {
		return nil, err
	}
	f.UserID = userID
	f.IsTrap = trapInt != 0
	return &f, nil
}

func (s *sqliteStore) DeleteFileRecord(ctx context.Context, userID, originalName string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM vault_files WHERE user_id = ? AND original_name = ?`, userID, originalName)
	return err
}

func (s *sqliteStore) PurgeUserFiles(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM vault_files WHERE user_id = ?`, userID)
	return err
}

// DeleteRecipient removes a recipient and its associations.
func (s *sqliteStore) DeleteRecipient(ctx context.Context, userID string, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM dms_recipients WHERE id = ? AND user_id = ?`, id, userID)
	return err
}

func (s *sqliteStore) SetDMSToken(ctx context.Context, userID, token string, expiry time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE users SET dms_token = ?, dms_token_expiry = ? WHERE id = ?`,
		token, expiry, userID,
	)
	return err
}

// IsPaymentProcessed checks if a payment has already been processed.
func (s *sqliteStore) IsPaymentProcessed(ctx context.Context, txHash string) (bool, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM processed_payments WHERE tx_hash = ?`, txHash).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

// RecordProcessedPayment records a processed payment to prevent duplicates.
func (s *sqliteStore) RecordProcessedPayment(ctx context.Context, txHash, userID string, amount int64) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO processed_payments(tx_hash, user_id, amount, processed_at) VALUES (?, ?, ?, ?)`,
		txHash, userID, amount, time.Now().UTC(),
	)
	return err
}
