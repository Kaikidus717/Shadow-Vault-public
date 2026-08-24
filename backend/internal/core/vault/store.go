package vault

import (
	"context"
	"time"
)

type Session struct {
	ID                  string    `json:"id"`
	UserID              string    `json:"user_id"`
	RequiresHardwareKey bool      `json:"hardware_key"`
	DMSRecipientID      int64     `json:"dms_recipient_id"` // Non-zero if this is an emergency retrieval session
	CreatedAt           time.Time `json:"created_at"`
	ExpiresAt           time.Time `json:"expires_at"`
}

// User represents a system user and their security configuration.
type User struct {
	ID                  string    `json:"id"`
	CreatedAt           time.Time `json:"created_at"`
	AuthHash            string    `json:"-"`
	Salt                string    `json:"-"`
	DMSActive           bool      `json:"dms_active"`
	DMSDuration         int       `json:"dms_duration"`
	DMSPayloadMessage   string    `json:"dms_payload_message"`
	AutoLockEnabled     bool      `json:"auto_lock_enabled"`
	SecureDeleteEnabled bool      `json:"secure_delete_enabled"`
	CanaryTrapEnabled   bool      `json:"canary_trap_enabled"`
}

// DMSRecipient stores recipient-specific DMS settings and tokens.
type DMSRecipient struct {
	ID             int64     `json:"id"`
	Label          string    `json:"label"`
	Address        string    `json:"address"`
	FileIDs        []int64   `json:"file_ids"`
	CreatedAt      time.Time `json:"created_at"`
	RetrievalToken string    `json:"-"`
	TokenExpiry    time.Time `json:"-"`
	TriggerAt      time.Time `json:"trigger_at"`
	PayloadPath    string    `json:"payload_path"`
	PayloadMessage string    `json:"payload_message"`
}

// CanaryEvent represents an intrusion detection event logged by the canary trap system.
type CanaryEvent struct {
	ID         int64     `json:"id"`
	Path       string    `json:"path"`
	Op         string    `json:"op"`
	OccurredAt time.Time `json:"occurred_at"`
	Confirmed  bool      `json:"confirmed"`
}

// DMSSchedule represents a scheduled Dead Man's Switch trigger.
type DMSSchedule struct {
	ID          int64     `json:"id"`
	UserID      string    `json:"user_id"`
	RecipientID int64     `json:"recipient_id"`
	PayloadPath string    `json:"payload_path"`
	TriggerAt   time.Time `json:"trigger_at"`
	Active      bool      `json:"active"`
	CreatedAt   time.Time `json:"created_at"`
}

// UserMoneroInfo holds billing/payment metadata for a user's Monero subaddress.
type UserMoneroInfo struct {
	UserID       string `json:"user_id"`
	MoneroIndex  uint64 `json:"monero_index"`
	CurrentQuota int64  `json:"current_quota"`
}

// Store defines the interface for all vault metadata persistence.
type Store interface {
	Close() error

	// Auth & Sessions
	CreateUser(ctx context.Context, id, authHash, salt string) error
	GetUserByAuthHash(ctx context.Context, authHash string) (*User, error)
	GetUserByID(ctx context.Context, id string) (*User, error)
	DeleteUserAccount(ctx context.Context, userID string) error
	CreateSession(ctx context.Context, session Session) error
	GetSession(ctx context.Context, id string) (*Session, error)
	DeleteSession(ctx context.Context, id string) error
	InvalidateAllSessions(ctx context.Context) error
	RotateSession(ctx context.Context, oldSessionID, newSessionID string, newExpiresAt time.Time) error
	BurnKey(ctx context.Context, authHash string) error
	IsKeyBurned(ctx context.Context, authHash string) (bool, error)

	// User Settings & Billing
	UpdateUserSettings(ctx context.Context, userID string, user *User) error
	GetUserMoneroAddress(ctx context.Context, userID string) (string, error)
	SetUserMoneroAddress(ctx context.Context, userID, address string, index uint64) error
	GetUserBilling(ctx context.Context, userID string) (int64, int64, uint64, error)
	UpdateUserQuota(ctx context.Context, userID string, newQuota int64) error
	IncrementUsedStorage(ctx context.Context, userID string, delta int64) error
	ResetUserStorage(ctx context.Context, userID string) error
	GetAllUsersWithMoneroAddress(ctx context.Context) ([]UserMoneroInfo, error)

	// DMS
	CreateRecipient(ctx context.Context, userID string, r DMSRecipient) (int64, error)
	ListRecipients(ctx context.Context, userID string) ([]DMSRecipient, error)
	DeleteRecipient(ctx context.Context, userID string, id int64) error
	UpdateDMSHeartbeat(ctx context.Context, userID string) error
	GetExpiredSchedules(ctx context.Context) ([]DMSSchedule, error)
	ClaimDMS(ctx context.Context, userID string) (bool, error)
	DisableDMSForUser(ctx context.Context, userID string) error
	GetDMSDeadline(ctx context.Context, userID string) (*time.Time, error)
	SetRecipientToken(ctx context.Context, recipientID int64, token string, expiry time.Time) error
	GetRecipientByToken(ctx context.Context, token string) (*DMSRecipient, string, error)                          // Returns recipient and userID
	GetRecipientByIDAndToken(ctx context.Context, recipientID string, token string) (*DMSRecipient, string, error) // Returns recipient and userID - validates token belongs to specific recipient

	// Canary & Vault Files
	LogCanaryEvent(ctx context.Context, userID, path, op string) error
	ListCanaryEvents(ctx context.Context, userID string, limit int) ([]CanaryEvent, error)
	CountCanaryEvents(ctx context.Context, userID string) (int, error)
	CountUnconfirmedCanaryEvents(ctx context.Context, userID string) (int, error)
	ConfirmCanaryEvent(ctx context.Context, userID string, eventID int64) error
	RegisterFile(ctx context.Context, f VaultFile) error
	ListFiles(ctx context.Context, userID string) ([]VaultFile, error)
	ListRecipientFiles(ctx context.Context, recipientID int64) ([]VaultFile, error)
	GetFile(ctx context.Context, userID, originalName string) (*VaultFile, error)
	DeleteFileRecord(ctx context.Context, userID, originalName string) error
	PurgeUserFiles(ctx context.Context, userID string) error
	
	// Payment Processing
	IsPaymentProcessed(ctx context.Context, txHash string) (bool, error)
	RecordProcessedPayment(ctx context.Context, txHash, userID string, amount int64) error
}
