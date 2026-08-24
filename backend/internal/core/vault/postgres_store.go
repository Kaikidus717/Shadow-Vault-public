package vault

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"
	"time"

	_ "github.com/lib/pq"
)

type postgresStore struct {
	db *sql.DB
}

// OpenPostgresStore connects to a PostgreSQL database.
func OpenPostgresStore(dsn string) (Store, error) {
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, err
	}

	if err := db.Ping(); err != nil {
		return nil, fmt.Errorf("failed to connect to postgres: %w", err)
	}

	s := &postgresStore{db: db}
	if err := s.initSchema(context.Background()); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *postgresStore) Close() error {
	return s.db.Close()
}

func (s *postgresStore) initSchema(ctx context.Context) error {
	schema := `
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  auth_hash TEXT NOT NULL UNIQUE,
  salt TEXT NOT NULL,
  monero_subaddr_index INTEGER DEFAULT 0,
  monero_subaddr TEXT DEFAULT '',
  storage_quota BIGINT DEFAULT 104857600,
  used_storage BIGINT DEFAULT 0,
  dms_active INTEGER DEFAULT 0,
  dms_duration INTEGER DEFAULT 86400,
  auto_lock_enabled INTEGER DEFAULT 1,
  secure_delete_enabled INTEGER DEFAULT 1,
  canary_trap_enabled INTEGER DEFAULT 1,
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
  id SERIAL PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  original_name TEXT NOT NULL,
  disk_name TEXT NOT NULL,
  size BIGINT NOT NULL,
  is_trap INTEGER DEFAULT 0,
  created_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS dms_recipients (
  id SERIAL PRIMARY KEY,
  user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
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
  id SERIAL PRIMARY KEY,
  user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
  recipient_id INTEGER NOT NULL REFERENCES dms_recipients(id) ON DELETE CASCADE,
  payload_path TEXT NOT NULL,
  trigger_at TIMESTAMP NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  created_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS canary_events (
  id SERIAL PRIMARY KEY,
  user_id TEXT,
  path TEXT NOT NULL,
  op TEXT NOT NULL,
  occurred_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS burned_keys (
  auth_hash TEXT PRIMARY KEY,
  burned_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS processed_payments (
  tx_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  amount BIGINT NOT NULL,
  processed_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_canary_user_time ON canary_events(user_id, occurred_at DESC);
`
	_, err := s.db.ExecContext(ctx, schema)
	return err
}

// Helper to convert ? to $n for Postgres
func (s *postgresStore) exec(ctx context.Context, query string, args ...interface{}) (sql.Result, error) {
	return s.db.ExecContext(ctx, s.rebind(query), args...)
}

func (s *postgresStore) query(ctx context.Context, query string, args ...interface{}) (*sql.Rows, error) {
	return s.db.QueryContext(ctx, s.rebind(query), args...)
}

func (s *postgresStore) queryRow(ctx context.Context, query string, args ...interface{}) *sql.Row {
	return s.db.QueryRowContext(ctx, s.rebind(query), args...)
}

func (s *postgresStore) rebind(query string) string {
	parts := strings.Split(query, "?")
	if len(parts) == 1 {
		return query
	}
	var b strings.Builder
	for i := 0; i < len(parts)-1; i++ {
		b.WriteString(parts[i])
		b.WriteString(fmt.Sprintf("$%d", i+1))
	}
	b.WriteString(parts[len(parts)-1])
	return b.String()
}

// LogCanaryEvent
func (s *postgresStore) LogCanaryEvent(ctx context.Context, userID, path, op string) error {
	_, err := s.exec(ctx, `INSERT INTO canary_events(user_id, path, op, occurred_at) VALUES (?, ?, ?, ?)`, userID, path, op, time.Now().UTC())
	return err
}

func (s *postgresStore) ListCanaryEvents(ctx context.Context, userID string, limit int) ([]CanaryEvent, error) {
	rows, err := s.query(ctx, `SELECT id, path, op, occurred_at FROM canary_events WHERE user_id = ? ORDER BY occurred_at DESC LIMIT ?`, userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CanaryEvent
	for rows.Next() {
		var e CanaryEvent
		if err := rows.Scan(&e.ID, &e.Path, &e.Op, &e.OccurredAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *postgresStore) CountCanaryEvents(ctx context.Context, userID string) (int, error) {
	var count int
	err := s.queryRow(ctx, "SELECT COUNT(*) FROM canary_events WHERE user_id = ?", userID).Scan(&count)
	return count, err
}

// CountUnconfirmedCanaryEvents returns the number of unconfirmed canary events (breaches).
func (s *postgresStore) CountUnconfirmedCanaryEvents(ctx context.Context, userID string) (int, error) {
	var count int
	err := s.queryRow(ctx, "SELECT COUNT(*) FROM canary_events WHERE user_id = ? AND (confirmed IS NULL OR confirmed = false)", userID).Scan(&count)
	return count, err
}

// ConfirmCanaryEvent marks a canary event as confirmed (acknowledged by owner).
func (s *postgresStore) ConfirmCanaryEvent(ctx context.Context, userID string, eventID int64) error {
	_, err := s.exec(ctx, "UPDATE canary_events SET confirmed = true WHERE id = ? AND user_id = ?", eventID, userID)
	return err
}

func (s *postgresStore) CreateUser(ctx context.Context, id, authHash, salt string) error {
	_, err := s.exec(ctx, `INSERT INTO users(id, auth_hash, salt, created_at) VALUES (?, ?, ?, ?)`, id, authHash, salt, time.Now().UTC())
	return err
}

func (s *postgresStore) GetUserByAuthHash(ctx context.Context, authHash string) (*User, error) {
	var u User
	var dmsActiveInt, autoLockInt, secureDelInt, canaryInt int
	err := s.queryRow(ctx, `SELECT id, auth_hash, salt, created_at, dms_active, dms_duration, auto_lock_enabled, secure_delete_enabled, canary_trap_enabled FROM users WHERE auth_hash = ?`, authHash).Scan(&u.ID, &u.AuthHash, &u.Salt, &u.CreatedAt, &dmsActiveInt, &u.DMSDuration, &autoLockInt, &secureDelInt, &canaryInt)
	if err != nil {
		return nil, err
	}
	u.DMSActive = dmsActiveInt != 0
	u.AutoLockEnabled = autoLockInt != 0
	u.SecureDeleteEnabled = secureDelInt != 0
	u.CanaryTrapEnabled = canaryInt != 0
	return &u, nil
}

func (s *postgresStore) GetUserByID(ctx context.Context, id string) (*User, error) {
	var u User
	var dmsActiveInt, autoLockInt, secureDelInt, canaryInt int
	err := s.queryRow(ctx, `SELECT id, created_at, dms_active, dms_duration, auto_lock_enabled, secure_delete_enabled, canary_trap_enabled FROM users WHERE id = ?`, id).Scan(&u.ID, &u.CreatedAt, &dmsActiveInt, &u.DMSDuration, &autoLockInt, &secureDelInt, &canaryInt)
	if err != nil {
		return nil, err
	}
	u.DMSActive = dmsActiveInt != 0
	u.AutoLockEnabled = autoLockInt != 0
	u.SecureDeleteEnabled = secureDelInt != 0
	u.CanaryTrapEnabled = canaryInt != 0
	return &u, nil
}

func (s *postgresStore) GetRecipientByToken(ctx context.Context, token string) (*DMSRecipient, string, error) {
	var r DMSRecipient
	var userID string
	err := s.queryRow(ctx, `SELECT id, user_id, label, address, payload_path, payload_message, created_at, retrieval_token, token_expiry FROM dms_recipients WHERE retrieval_token = ?`, token).Scan(&r.ID, &userID, &r.Label, &r.Address, &r.PayloadPath, &r.PayloadMessage, &r.CreatedAt, &r.RetrievalToken, &r.TokenExpiry)
	if err != nil {
		return nil, "", err
	}
	return &r, userID, nil
}

// GetRecipientByIDAndToken validates that a token belongs to a specific recipient ID
func (s *postgresStore) GetRecipientByIDAndToken(ctx context.Context, recipientIDStr string, token string) (*DMSRecipient, string, error) {
	// Parse recipient ID
	recipientID, err := strconv.ParseInt(recipientIDStr, 10, 64)
	if err != nil {
		return nil, "", fmt.Errorf("invalid recipient ID")
	}

	var r DMSRecipient
	var userID string
	err = s.queryRow(ctx, `SELECT id, user_id, label, address, payload_path, payload_message, created_at, retrieval_token, token_expiry FROM dms_recipients WHERE id = ? AND retrieval_token = ?`, recipientID, token).Scan(&r.ID, &userID, &r.Label, &r.Address, &r.PayloadPath, &r.PayloadMessage, &r.CreatedAt, &r.RetrievalToken, &r.TokenExpiry)
	if err != nil {
		return nil, "", err
	}
	return &r, userID, nil
}

func (s *postgresStore) DeleteUserAccount(ctx context.Context, userID string) error {
	_, err := s.exec(ctx, `DELETE FROM users WHERE id = ?`, userID)
	return err
}

func (s *postgresStore) CreateSession(ctx context.Context, session Session) error {
	_, err := s.exec(ctx, `INSERT INTO sessions(id, user_id, hardware_key, dms_recipient_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)`, session.ID, session.UserID, iif(session.RequiresHardwareKey, 1, 0), session.DMSRecipientID, session.CreatedAt, session.ExpiresAt)
	return err
}

func (s *postgresStore) GetSession(ctx context.Context, id string) (*Session, error) {
	var sess Session
	var hwKeyInt int
	err := s.queryRow(ctx, `SELECT id, user_id, hardware_key, dms_recipient_id, created_at, expires_at FROM sessions WHERE id = ? AND expires_at > ?`, id, time.Now().UTC()).Scan(&sess.ID, &sess.UserID, &hwKeyInt, &sess.DMSRecipientID, &sess.CreatedAt, &sess.ExpiresAt)
	if err != nil {
		return nil, err
	}
	sess.RequiresHardwareKey = hwKeyInt != 0
	return &sess, nil
}

func (s *postgresStore) DeleteSession(ctx context.Context, id string) error {
	_, err := s.exec(ctx, `DELETE FROM sessions WHERE id = ?`, id)
	return err
}

// InvalidateAllSessions removes all sessions from the database.
// This is called on server startup to ensure all sessions are invalid
// after a restart (since encryption keys are only in memory).
func (s *postgresStore) InvalidateAllSessions(ctx context.Context) error {
	_, err := s.exec(ctx, `DELETE FROM sessions`)
	return err
}

// RotateSession creates a new session with a new ID while preserving the user's session data.
// This is called periodically to limit the exposure window if a session is compromised.
func (s *postgresStore) RotateSession(ctx context.Context, oldSessionID, newSessionID string, newExpiresAt time.Time) error {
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
		s.rebind(`SELECT user_id, hardware_key, dms_recipient_id, created_at FROM sessions WHERE id = ?`),
		oldSessionID).Scan(&userID, &hwKeyInt, &dmsRecipientID, &createdAt)
	if err != nil {
		return fmt.Errorf("old session not found: %w", err)
	}

	// Insert new session with new ID but same data (including DMS recipient ID for emergency sessions)
	_, err = tx.ExecContext(ctx,
		s.rebind(`INSERT INTO sessions(id, user_id, hardware_key, dms_recipient_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)`),
		newSessionID, userID, hwKeyInt, dmsRecipientID, createdAt, newExpiresAt)
	if err != nil {
		return fmt.Errorf("failed to create new session: %w", err)
	}

	// Delete old session
	_, err = tx.ExecContext(ctx, s.rebind(`DELETE FROM sessions WHERE id = ?`), oldSessionID)
	if err != nil {
		return fmt.Errorf("failed to delete old session: %w", err)
	}

	return tx.Commit()
}

func (s *postgresStore) BurnKey(ctx context.Context, authHash string) error {
	_, err := s.exec(ctx, `INSERT INTO burned_keys(auth_hash, burned_at) VALUES (?, ?) ON CONFLICT DO NOTHING`, authHash, time.Now().UTC())
	return err
}

func (s *postgresStore) IsKeyBurned(ctx context.Context, authHash string) (bool, error) {
	var count int
	err := s.queryRow(ctx, `SELECT COUNT(*) FROM burned_keys WHERE auth_hash = ?`, authHash).Scan(&count)
	return count > 0, err
}

func (s *postgresStore) UpdateUserSettings(ctx context.Context, userID string, user *User) error {
	_, err := s.exec(ctx, `UPDATE users SET dms_active = ?, dms_duration = ?, auto_lock_enabled = ?, secure_delete_enabled = ?, canary_trap_enabled = ? WHERE id = ?`, iif(user.DMSActive, 1, 0), user.DMSDuration, iif(user.AutoLockEnabled, 1, 0), iif(user.SecureDeleteEnabled, 1, 0), iif(user.CanaryTrapEnabled, 1, 0), userID)
	return err
}

func (s *postgresStore) GetUserMoneroAddress(ctx context.Context, userID string) (string, error) {
	var addr string
	err := s.queryRow(ctx, `SELECT monero_subaddr FROM users WHERE id = ?`, userID).Scan(&addr)
	return addr, err
}

func (s *postgresStore) SetUserMoneroAddress(ctx context.Context, userID, address string, index uint64) error {
	_, err := s.exec(ctx, `UPDATE users SET monero_subaddr = ?, monero_subaddr_index = ? WHERE id = ?`, address, index, userID)
	return err
}

func (s *postgresStore) GetUserBilling(ctx context.Context, userID string) (int64, int64, uint64, error) {
	var quota, used int64
	var idx uint64
	err := s.queryRow(ctx, `SELECT storage_quota, used_storage, monero_subaddr_index FROM users WHERE id = ?`, userID).Scan(&quota, &used, &idx)
	return quota, used, idx, err
}

func (s *postgresStore) UpdateUserQuota(ctx context.Context, userID string, newQuota int64) error {
	_, err := s.exec(ctx, `UPDATE users SET storage_quota = ? WHERE id = ?`, newQuota, userID)
	return err
}

func (s *postgresStore) IncrementUsedStorage(ctx context.Context, userID string, delta int64) error {
	_, err := s.exec(ctx, `UPDATE users SET used_storage = GREATEST(0, used_storage + ?) WHERE id = ?`, delta, userID)
	return err
}

func (s *postgresStore) ResetUserStorage(ctx context.Context, userID string) error {
	_, err := s.exec(ctx, `UPDATE users SET used_storage = 0 WHERE id = ?`, userID)
	return err
}

// GetAllUsersWithMoneroAddress returns all users with Monero subaddresses.
func (s *postgresStore) GetAllUsersWithMoneroAddress(ctx context.Context) ([]UserMoneroInfo, error) {
	rows, err := s.query(ctx, `SELECT id, monero_subaddr_index, storage_quota FROM users WHERE monero_subaddr_index > 0`)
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

func (s *postgresStore) CreateRecipient(ctx context.Context, userID string, r DMSRecipient) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	var id int64
	err = tx.QueryRowContext(ctx, s.rebind(`INSERT INTO dms_recipients(user_id, label, address, payload_path, payload_message, created_at) VALUES (?, ?, ?, ?, ?, ?) RETURNING id`), userID, r.Label, r.Address, r.PayloadPath, r.PayloadMessage, time.Now().UTC()).Scan(&id)
	if err != nil {
		return 0, err
	}

	for _, fid := range r.FileIDs {
		_, err := tx.ExecContext(ctx, s.rebind(`INSERT INTO dms_recipient_files (recipient_id, file_id) VALUES (?, ?)`), id, fid)
		if err != nil {
			return 0, err
		}
	}

	triggerAt := r.TriggerAt
	if triggerAt.IsZero() {
		triggerAt = time.Now().UTC().Add(30 * 24 * time.Hour)
	}
	payloadPath := r.PayloadPath
	if payloadPath == "" {
		payloadPath = "default_payload"
	}

	_, err = tx.ExecContext(ctx, s.rebind(`INSERT INTO dms_schedules(user_id, recipient_id, payload_path, trigger_at, active, created_at) VALUES (?, ?, ?, ?, 1, ?)`), userID, id, payloadPath, triggerAt, time.Now().UTC())
	if err != nil {
		return 0, err
	}

	return id, tx.Commit()
}

func (s *postgresStore) ListRecipients(ctx context.Context, userID string) ([]DMSRecipient, error) {
	rows, err := s.query(ctx, `SELECT id, label, address, payload_path, payload_message, created_at FROM dms_recipients WHERE user_id = ? ORDER BY created_at ASC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DMSRecipient
	for rows.Next() {
		var r DMSRecipient
		if err := rows.Scan(&r.ID, &r.Label, &r.Address, &r.PayloadPath, &r.PayloadMessage, &r.CreatedAt); err != nil {
			return nil, err
		}
		frows, _ := s.query(ctx, `SELECT file_id FROM dms_recipient_files WHERE recipient_id = ?`, r.ID)
		if frows != nil {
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

func (s *postgresStore) DeleteRecipient(ctx context.Context, userID string, id int64) error {
	_, err := s.exec(ctx, `DELETE FROM dms_recipients WHERE id = ? AND user_id = ?`, id, userID)
	return err
}

func (s *postgresStore) UpdateDMSHeartbeat(ctx context.Context, userID string) error {
	var duration int
	var active int
	err := s.queryRow(ctx, `SELECT dms_duration, dms_active FROM users WHERE id = ?`, userID).Scan(&duration, &active)
	if err != nil {
		return err
	}
	if active == 0 {
		return nil
	}
	newDeadline := time.Now().UTC().Add(time.Duration(duration) * time.Second)
	_, err = s.exec(ctx, `UPDATE dms_schedules SET trigger_at = ? WHERE user_id = ? AND active = 1`, newDeadline, userID)
	return err
}

func (s *postgresStore) GetExpiredSchedules(ctx context.Context) ([]DMSSchedule, error) {
	rows, err := s.query(ctx, `SELECT id, user_id, recipient_id, payload_path, trigger_at, active, created_at FROM dms_schedules WHERE active = 1 AND trigger_at < ?`, time.Now().UTC())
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
			sched.UserID = userID.String
		}
		sched.Active = activeInt != 0
		out = append(out, sched)
	}
	return out, rows.Err()
}

func (s *postgresStore) DisableDMSForUser(ctx context.Context, userID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Update all schedules to inactive
	_, err = tx.ExecContext(ctx, s.rebind(`UPDATE dms_schedules SET active = 0 WHERE user_id = ?`), userID)
	if err != nil {
		return err
	}
	// Also update the user's DMS setting
	_, err = tx.ExecContext(ctx, s.rebind(`UPDATE users SET dms_active = 0 WHERE id = ?`), userID)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// ClaimDMS atomically claims the Dead Man's Switch for a user.
// Returns true if the switch was successfully claimed (first to transition from active to inactive).
func (s *postgresStore) ClaimDMS(ctx context.Context, userID string) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	// 1. Atomically claim by setting user.dms_active from 1 -> 0
	res, err := tx.ExecContext(ctx, s.rebind(`UPDATE users SET dms_active = 0 WHERE id = ? AND dms_active = 1`), userID)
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
	_, err = tx.ExecContext(ctx, s.rebind(`UPDATE dms_schedules SET active = 0 WHERE user_id = ?`), userID)
	if err != nil {
		return false, err
	}

	return true, tx.Commit()
}

func (s *postgresStore) GetDMSDeadline(ctx context.Context, userID string) (*time.Time, error) {
	var result interface{}
	err := s.queryRow(ctx,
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
	// Handle different return types
	switch v := result.(type) {
	case time.Time:
		return &v, nil
	default:
		return nil, nil
	}
}

func (s *postgresStore) SetRecipientToken(ctx context.Context, recipientID int64, token string, expiry time.Time) error {
	_, err := s.exec(ctx, `UPDATE dms_recipients SET retrieval_token = ?, token_expiry = ? WHERE id = ?`, token, expiry, recipientID)
	return err
}

func (s *postgresStore) ListRecipientFiles(ctx context.Context, recipientID int64) ([]VaultFile, error) {
	rows, err := s.query(ctx, `SELECT f.id, f.original_name, f.disk_name, f.size, f.is_trap, f.created_at FROM vault_files f JOIN dms_recipient_files rf ON f.id = rf.file_id WHERE rf.recipient_id = ? ORDER BY f.created_at DESC`, recipientID)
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

func (s *postgresStore) RegisterFile(ctx context.Context, f VaultFile) error {
	_, err := s.exec(ctx, `INSERT INTO vault_files(user_id, original_name, disk_name, size, is_trap, created_at) VALUES (?, ?, ?, ?, ?, ?)`, f.UserID, f.OriginalName, f.DiskName, f.Size, iif(f.IsTrap, 1, 0), time.Now().UTC())
	return err
}

func (s *postgresStore) ListFiles(ctx context.Context, userID string) ([]VaultFile, error) {
	rows, err := s.query(ctx, `SELECT id, original_name, disk_name, size, is_trap, created_at FROM vault_files WHERE user_id = ? ORDER BY created_at DESC`, userID)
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

func (s *postgresStore) GetFile(ctx context.Context, userID, originalName string) (*VaultFile, error) {
	var f VaultFile
	var trapInt int
	err := s.queryRow(ctx, `SELECT id, original_name, disk_name, size, is_trap, created_at FROM vault_files WHERE user_id = ? AND original_name = ?`, userID, originalName).Scan(&f.ID, &f.OriginalName, &f.DiskName, &f.Size, &trapInt, &f.CreatedAt)
	if err != nil {
		return nil, err
	}
	f.UserID = userID
	f.IsTrap = trapInt != 0
	return &f, nil
}

func (s *postgresStore) DeleteFileRecord(ctx context.Context, userID, originalName string) error {
	_, err := s.exec(ctx, `DELETE FROM vault_files WHERE user_id = ? AND original_name = ?`, userID, originalName)
	return err
}

func (s *postgresStore) PurgeUserFiles(ctx context.Context, userID string) error {
	_, err := s.exec(ctx, `DELETE FROM vault_files WHERE user_id = ?`, userID)
	return err
}

// IsPaymentProcessed checks if a payment has already been processed.
func (s *postgresStore) IsPaymentProcessed(ctx context.Context, txHash string) (bool, error) {
	var count int
	err := s.queryRow(ctx, `SELECT COUNT(*) FROM processed_payments WHERE tx_hash = ?`, txHash).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

// RecordProcessedPayment records a processed payment to prevent duplicates.
func (s *postgresStore) RecordProcessedPayment(ctx context.Context, txHash, userID string, amount int64) error {
	_, err := s.exec(ctx,
		`INSERT INTO processed_payments(tx_hash, user_id, amount, processed_at) VALUES (?, ?, ?, ?) ON CONFLICT (tx_hash) DO NOTHING`,
		txHash, userID, amount, time.Now().UTC(),
	)
	return err
}

func iif(cond bool, a, b int) int {
	if cond {
		return a
	}
	return b
}
