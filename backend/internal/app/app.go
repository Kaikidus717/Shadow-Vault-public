package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"html/template"
	"shadow-vault/backend/internal/core/dms"
	"shadow-vault/backend/internal/core/monero"
	"shadow-vault/backend/internal/core/security"
	"shadow-vault/backend/internal/core/vault"
	"shadow-vault/backend/internal/handlers"
	"shadow-vault/backend/internal/interfaces"

	"github.com/fsnotify/fsnotify"
	"github.com/redis/go-redis/v9"
)

const (
	// DefaultSweepMinAmount is the default minimum amount in piconero (0.001 XMR) for auto-sweeping to cold storage.
	DefaultSweepMinAmount uint64 = 1000000000
)

// Config holds application configuration.
type Config struct {
	GlobalSalt       string
	DatabaseType     string
	MoneroEndpoint   string
	DataDir          string
	SharedDir        string
	Port             string
	MainXMRAddress   string
	MainXMRAddresses []string
	SweepEnabled     bool
	SweepMinAmount   uint64
	PostgresDSN      string
	DevMode          bool
	SenderEmail      string
	SenderName       string
	PublicURL        string
	BrevoAPIKey      string
	TelegramBotToken string
	ProtonUser       string
	ProtonPass       string
	RedisAddr        string
}

// App is the main application container with dependency injection.
type App struct {
	Config        *Config
	Store         vault.Store
	Authenticator *vault.MnemonicAuthenticator
	DMSManager    *dms.Manager
	MoneroClient  *monero.Client
	SessionKeys   *handlers.SessionKeyStore
	DevMode       bool
	AuthLimiter   *security.AuthRateLimiter
	IPLimiter     *security.IPRateLimiter
	Watcher       *fsnotify.Watcher

	// Handlers
	AuthHandler      *handlers.AuthHandler
	VaultHandler     *handlers.VaultHandler
	DMSHandler       *handlers.DMSHandler
	CanaryHandler    *handlers.CanaryHandler
	UserHandler      *handlers.UserHandler
	BillingHandler   *handlers.BillingHandler
	StatusHandler    *handlers.StatusHandler
	FrontendAHandler *handlers.FrontendAHandler

	// Internal state
	sweepIndex int
	sweepMu    sync.Mutex
	httpServer *http.Server

	// Canary optimization
	canaryCache   sync.Map // map[string]bool (userID -> enabled)
	canaryLastLog sync.Map // map[string]time.Time (filePath -> lastLogTime)

	// Cache layer
	RedisClient *redis.Client
}

// NewConfig creates a configuration from environment variables.
func NewConfig() *Config {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	// Try to load .env file if it exists in the root or parent directory
	loadEnv(".env")
	loadEnv("../.env")

	moneroEndpoint := os.Getenv("SHADOW_VAULT_MONERO_RPC_ENDPOINT")
	if moneroEndpoint == "" {
		// Default for Docker - connects to monero-wallet container on port 18089
		moneroEndpoint = "http://monero-wallet:18089/json_rpc"
	}

	// DevMode enables /a and /b routes. When disabled (default), these routes are hidden
	// and the root URL directly serves the frontend. Set SHADOW_VAULT_DEV_MODE=1 to enable.
	devMode := os.Getenv("SHADOW_VAULT_DEV_MODE") == "1"

	sharedDir := os.Getenv("SHADOW_VAULT_SHARED_DIR")
	if sharedDir == "" {
		// Default to ./shared (project root in Docker or standalone)
		sharedDir = "./shared"
	}

	redisAddr := os.Getenv("SHADOW_VAULT_REDIS_ADDR")

	return &Config{
		GlobalSalt:       os.Getenv("SHADOW_VAULT_GLOBAL_SALT"),
		MoneroEndpoint:   moneroEndpoint,
		DataDir:          "./data",
		SharedDir:        sharedDir,
		Port:             port,
		SweepMinAmount:   DefaultSweepMinAmount,
		DatabaseType:     os.Getenv("SHADOW_VAULT_DATABASE_TYPE"),
		PostgresDSN:      os.Getenv("SHADOW_VAULT_POSTGRES_DSN"),
		DevMode:          devMode,
		SenderEmail:      os.Getenv("SHADOW_VAULT_SENDER_EMAIL"),
		SenderName:       os.Getenv("SHADOW_VAULT_SENDER_NAME"),
		BrevoAPIKey:      os.Getenv("SHADOW_VAULT_BREVO_API_KEY"),
		TelegramBotToken: os.Getenv("SHADOW_VAULT_TELEGRAM_BOT_TOKEN"),
		ProtonUser:       os.Getenv("SHADOW_VAULT_PROTON_USER"),
		ProtonPass:       os.Getenv("SHADOW_VAULT_PROTON_PASS"),
		PublicURL:        os.Getenv("SHADOW_VAULT_PUBLIC_URL"),
		RedisAddr:        redisAddr,
	}
}

func getEnvInt(key string, fallback int) int {
	val := os.Getenv(key)
	if val == "" {
		return fallback
	}
	i, err := strconv.Atoi(val)
	if err != nil {
		return fallback
	}
	return i
}

// loadEnv is a simple .env loader to avoid extra dependencies
func loadEnv(path string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) == 2 {
			key := strings.TrimSpace(parts[0])
			val := strings.TrimSpace(parts[1])
			val = strings.Trim(val, `"'`)
			if os.Getenv(key) == "" {
				os.Setenv(key, val)
			}
		}
	}
}

// LoadConfigFile loads configuration from config.json.
func (c *Config) LoadConfigFile() error {
	configFile, err := os.Open("config.json")
	if err != nil {
		return err
	}
	defer configFile.Close()

	var cfg struct {
		MainXMRAddress   string   `json:"main_xmr_address"`
		MainXMRAddresses []string `json:"main_xmr_addresses"`
		SweepEnabled     bool     `json:"sweep_enabled"`
		SweepMinAmount   uint64   `json:"sweep_min_amount"`
	}
	if err := json.NewDecoder(configFile).Decode(&cfg); err != nil {
		return err
	}

	c.MainXMRAddress = cfg.MainXMRAddress
	c.MainXMRAddresses = cfg.MainXMRAddresses
	c.SweepEnabled = cfg.SweepEnabled
	if cfg.SweepMinAmount > 0 {
		c.SweepMinAmount = cfg.SweepMinAmount
	}

	return nil
}

// New creates a new application instance.
func New(cfg *Config) (*App, error) {
	app := &App{
		Config:      cfg,
		SessionKeys: handlers.NewSessionKeyStore(),
		DevMode:     cfg.DevMode,
	}

	// Validate required config
	if cfg.GlobalSalt == "" {
		return nil, fmt.Errorf("FATAL: SHADOW_VAULT_GLOBAL_SALT environment variable is not set. Generate a secure random value with: openssl rand -base64 32")
	}

	// Load config file (optional)
	_ = cfg.LoadConfigFile()

	// Ensure data directory exists
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("failed to create data dir: %w", err)
	}

	// Initialize database encryption key
	if cfg.DatabaseType != "postgres" {
		if err := security.InitDBKeyFromEnv(); err != nil {
			return nil, fmt.Errorf("failed to initialize DB key: %w", err)
		}
	}

	// Open database
	var store vault.Store
	if cfg.DatabaseType == "postgres" {
		if cfg.PostgresDSN == "" {
			return nil, fmt.Errorf("FATAL: SHADOW_VAULT_POSTGRES_DSN required when DatabaseType is postgres")
		}
		var err error
		store, err = vault.OpenPostgresStore(cfg.PostgresDSN)
		if err != nil {
			return nil, fmt.Errorf("failed to open postgres store: %w", err)
		}
		log.Printf("Using PostgreSQL backend")
	} else {
		dbPath := filepath.Join(cfg.DataDir, "shadow-vault.db")
		if err := security.UseDBKey(func(key []byte) error {
			var err error
			if len(key) > 0 {
				store, err = vault.OpenStoreWithKey(dbPath, key)
			} else {
				store, err = vault.OpenStore(dbPath)
			}
			return err
		}); err != nil {
			return nil, fmt.Errorf("failed to open vault store: %w", err)
		}
		log.Printf("Using SQLite backend")
	}
	// Initialize Redis Cache for High-Speed Sessions
	if cfg.RedisAddr != "" {
		app.RedisClient = redis.NewClient(&redis.Options{
			Addr: cfg.RedisAddr,
		})
		// Check connection (non-blocking ping)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if err := app.RedisClient.Ping(ctx).Err(); err != nil {
				log.Printf("Warning: Redis cache not reachable (falling back to DB): %v", err)
			} else {
				log.Printf("Speed optimization: 100MB Redis session cache active at %s", cfg.RedisAddr)
			}
		}()

		// WRAP STORE WITH CACHE LAYER
		app.Store = vault.NewCachedStore(store, app.RedisClient)
	} else {
		app.Store = store
	}

	// SECURITY: Invalidate all sessions on startup
	// Since encryption keys are only stored in memory (not persisted),
	// all sessions from a previous server instance are now invalid.
	// This prevents users from using old sessions after server restart.
	if err := store.InvalidateAllSessions(context.Background()); err != nil {
		log.Printf("Warning: Failed to invalidate old sessions: %v", err)
	} else {
		log.Printf("Security: All previous sessions invalidated on startup")
	}

	// Initialize authenticator
	auth, err := vault.NewMnemonicAuthenticator(store, 15*time.Minute, cfg.GlobalSalt)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize authenticator: %w", err)
	}
	app.Authenticator = auth

	// Initialize auth rate limiter (stricter: 3 attempts instead of 5)
	app.AuthLimiter = security.NewAuthRateLimiter(3, 10, 3, 15*time.Minute)

	// Initialize IP rate limiter
	app.IPLimiter = security.NewIPRateLimiter(10, 20)

	// Initialize Monero client (unauthenticated)
	app.MoneroClient = monero.NewClient(cfg.MoneroEndpoint)

	// Initialize DMS with per-user session key wiping (fixes multi-user DoS vulnerability)
	// Per-user session key wipe - only affects the user who triggered DMS
	wipeUserSession := func(userID string) {
		app.SessionKeys.Delete(userID)
		log.Printf("DMS: Session keys wiped for user %s (per-user isolation)", userID)
	}
	// Nuclear option - wipes ALL session keys (only for extreme cases)
	wipeAllSessions := func() {
		app.SessionKeys.WipeAll()
		log.Printf("DMS: ALL session keys wiped (nuclear option)")
	}

	// Choose Notifier based on config (Consolidated Notifier Interface)
	var notifiers []interfaces.DMSNotifier

	if cfg.ProtonUser != "" && cfg.ProtonPass != "" {
		notifiers = append(notifiers, &dms.ProtonNotifier{User: cfg.ProtonUser, Pass: cfg.ProtonPass})
		log.Printf("DMS: Added Proton SMTP Notifier")
	}

	if cfg.BrevoAPIKey != "" {
		notifiers = append(notifiers, &dms.BrevoNotifier{APIKey: cfg.BrevoAPIKey})
		log.Printf("DMS: Added Brevo API Notifier")
	}

	if cfg.TelegramBotToken != "" {
		notifiers = append(notifiers, &dms.TelegramNotifier{BotToken: cfg.TelegramBotToken})
		log.Printf("DMS: Added Telegram Bot Notifier")
	}

	var notifier interfaces.DMSNotifier
	if len(notifiers) > 0 {
		if len(notifiers) == 1 {
			notifier = notifiers[0]
		} else {
			notifier = &dms.MultiNotifier{Notifiers: notifiers}
			log.Printf("DMS: Using Multi-Channel Notifier (Total: %d)", len(notifiers))
		}
	} else {
		notifier = &dms.LogNotifier{}
		log.Printf("DMS: Using Log Notifier (simulation mode)")
	}

	// Set Defaults for Sender info if missing
	senderEmail := cfg.SenderEmail
	if senderEmail == "" {
		log.Printf("WARNING: SHADOW_VAULT_SENDER_EMAIL not set. DMS notifications may fail.")
	}
	senderName := cfg.SenderName
	if senderName == "" {
		senderName = "Shadow Vault Security"
	}

	dmsPayload := &dms.Payload{
		SharedDir:       cfg.SharedDir,
		WipeUserSession: wipeUserSession,
		WipeAllSessions: wipeAllSessions,
		Notifier:        notifier,
		SenderEmail:     senderEmail,
		SenderName:      senderName,
	}

	triggerFunc := app.createDMSTrigger(dmsPayload)
	app.DMSManager = dms.NewManager(store, triggerFunc)

	// Start CSRF token cleanup goroutine
	security.StartCSRFCleanup(5 * time.Minute)

	// Initialize canary watcher
	if err := app.initCanaryWatcher(); err != nil {
		return nil, fmt.Errorf("failed to init canary watcher: %w", err)
	}

	// Start background cleanup for canary cache to prevent memory leaks
	app.StartCanaryCacheCleanup()

	// Initialize handlers
	app.initHandlers()

	return app, nil
}

// createDMSTrigger creates the DMS trigger function.
func (a *App) createDMSTrigger(dmsPayload *dms.Payload) func(sched vault.DMSSchedule) {
	return func(sched vault.DMSSchedule) {
		// Use UserID to deduplicate across recipients for the same user and claim the trigger atomically

		if sched.UserID == "" {
			log.Printf("ERROR: DMS Triggered with EMPTY UserID. Aborting to prevent global wipe.")
			return
		}

		log.Printf("### DMS TRIGGERED for User %s: EXECUTING BREACH PROTOCOL ###", sched.UserID)
		ctx := context.Background()

		// 1. ATOMIC CLAIM: Try to claim the DMS trigger for this user.
		// This prevents duplicate emails if multiple schedules expire or if the poller re-fires.
		wasActive, err := a.Store.ClaimDMS(ctx, sched.UserID)
		if err != nil {
			log.Printf("DMS: Error claiming trigger for user %s: %v", sched.UserID, err)
			return
		}
		if !wasActive {
			log.Printf("DMS: User %s already disarmed or claimed. Skipping redundant trigger.", sched.UserID)
			return
		}

		recipients, _ := a.Store.ListRecipients(ctx, sched.UserID)
		var targetRecipients []string
		var targetFiles []string

		// Fetch files once to build path map
		files, _ := a.Store.ListFiles(ctx, sched.UserID)
		fileMap := make(map[int64]string)
		for _, f := range files {
			fileMap[f.ID] = filepath.Join(dmsPayload.SharedDir, sched.UserID, f.DiskName)
		}

		for _, r := range recipients {
			targetRecipients = append(targetRecipients, r.Address)
			for _, fid := range r.FileIDs {
				if fullPath, exists := fileMap[fid]; exists {
					targetFiles = append(targetFiles, fullPath)
				}
			}
		}

		if len(recipients) > 0 {
			// Construct base URL for retrieval links
			baseURL := a.Config.PublicURL
			if baseURL == "" {
				baseURL = "[SHADOW_VAULT_URL]" // Placeholder if not configured
			}

			for _, r := range recipients {
				if !dms.IsValidRecipient(r.Address) {
					log.Printf("DMS: Skipping invalid recipient address: %s", r.Address)
					continue
				}

				// Use recipient-specific message if available
				recipientMsg := r.PayloadMessage
				if recipientMsg == "" {
					recipientMsg = "The original owner of this vault has failed to verify their status. You have been designated as an emergency recipient."
				}

				// Generate a unique token for THIS recipient
				tokenBytes := make([]byte, 16)
				_, _ = rand.Read(tokenBytes)
				token := hex.EncodeToString(tokenBytes)
				expiry := time.Now().Add(48 * time.Hour) // Token valid for 48 hours

				// Save token to DB linked to recipient
				if err := a.Store.SetRecipientToken(ctx, r.ID, token, expiry); err != nil {
					log.Printf("ERROR: Failed to save recipient-specific DMS token: %v", err)
					continue
				}

				// Construct unique retrieval link across both frontends
				retrievalLink := fmt.Sprintf("%s/dms/retrieve/%d?token=%s", baseURL, r.ID, token)

				// Send notification to THIS recipient
				dmsPayload.SendPayloads([]string{r.Address}, retrievalLink, recipientMsg, len(r.FileIDs))
			}

			// Clear user sessions but DO NOT wipe files yet (allow beneficiary retrieval)
			if dmsPayload.WipeUserSession != nil {
				dmsPayload.WipeUserSession(sched.UserID)
			}

			// CRITICAL: Disable DMS to prevent repeated triggers
			if err := a.Store.DisableDMSForUser(ctx, sched.UserID); err != nil {
				log.Printf("ERROR: Failed to disable DMS for user %s: %v", sched.UserID, err)
			} else {
				log.Printf("DMS: Disabled for user %s after trigger", sched.UserID)
			}
		} else {
			// NO RECIPIENTS: Execute full breach protocol (destructive wipe)
			targetPath := filepath.Join(dmsPayload.SharedDir, sched.UserID)
			log.Printf("DMS: No recipients configured for user %s. Executing total destructive wipe.", sched.UserID)
			dmsPayload.Execute(targetPath, sched.UserID)
			// NOTE: DMS is already disabled by ClaimDMS at the start.
		}
	}
}

// initCanaryWatcher initializes the canary trap file watcher.
func (a *App) initCanaryWatcher() error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("failed to create file watcher: %w", err)
	}
	a.Watcher = watcher

	go func() {
		sharedAbs, _ := filepath.Abs(a.Config.SharedDir)
		for {
			select {
			case event, ok := <-watcher.Events:
				if !ok {
					return
				}
				monitoredOps := fsnotify.Write | fsnotify.Create | fsnotify.Rename | fsnotify.Remove
				if event.Op&monitoredOps != 0 {
					// Check if a new directory was created
					if event.Op&fsnotify.Create != 0 {
						info, err := os.Stat(event.Name)
						if err == nil && info.IsDir() {
							log.Printf("DMS: New directory detected, adding to watcher: %s", event.Name)
							a.watchRecursive(event.Name)
						}
					}

					relPath, err := filepath.Rel(sharedAbs, event.Name)
					if err != nil {
						continue
					}

					parts := strings.Split(relPath, string(os.PathSeparator))
					if len(parts) >= 2 {
						userID := parts[0]

						// 1. Debounce rapid events on the same file
						lastTime, _ := a.canaryLastLog.Load(event.Name)
						if lastTime != nil && time.Since(lastTime.(time.Time)) < 1*time.Second {
							continue
						}
						a.canaryLastLog.Store(event.Name, time.Now())

						// 2. Check cache first to avoid DB hits on every file write
						enabled := false
						if cached, ok := a.canaryCache.Load(userID); ok {
							enabled = cached.(bool)
						} else {
							ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
							user, err := a.Store.GetUserByID(ctx, userID)
							cancel()
							if err == nil {
								enabled = user.CanaryTrapEnabled
								a.canaryCache.Store(userID, enabled)
							}
						}

						if enabled {
							log.Printf("!!! CANARY BREACH DETECTED for User %s: %s (%s) !!!", userID, event.Name, event.Op)
							ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
							_ = a.Store.LogCanaryEvent(ctx, userID, event.Name, event.Op.String())
							cancel()
						}
					}
				}
			case err, ok := <-watcher.Errors:
				if !ok {
					return
				}
				log.Printf("Watcher error: %v", err)
			}
		}
	}()

	_ = os.MkdirAll(a.Config.SharedDir, 0o700)
	a.watchRecursive(a.Config.SharedDir)

	return nil
}

// watchRecursive adds a directory and all subdirectories to the watcher.
func (a *App) watchRecursive(path string) {
	count := 0
	_ = filepath.Walk(path, func(walkPath string, info os.FileInfo, err error) error {
		if count > 1000 {
			return filepath.SkipDir // Safety limit to prevent file descriptor exhaustion
		}
		if err == nil && info.IsDir() {
			_ = a.Watcher.Add(walkPath)
			count++
		}
		return nil
	})
}

// UpdateCanaryCache updates the in-memory cache for the canary watcher.
func (a *App) UpdateCanaryCache(userID string, enabled bool) {
	a.canaryCache.Store(userID, enabled)
}

// DeleteCanaryCache removes a user's cache entries.
// Call this when a user is deleted to prevent memory leaks.
func (a *App) DeleteCanaryCache(userID string) {
	a.canaryCache.Delete(userID)
}

// StartCanaryCacheCleanup starts a background goroutine to clean up stale canaryLastLog entries.
// This prevents memory leaks from unbounded map growth.
func (a *App) StartCanaryCacheCleanup() {
	go func() {
		ticker := time.NewTicker(1 * time.Hour)
		defer ticker.Stop()
		for range ticker.C {
			// Clean up entries older than 24 hours
			cutoff := time.Now().Add(-24 * time.Hour)
			deletedCount := 0
			a.canaryLastLog.Range(func(key, value interface{}) bool {
				if t, ok := value.(time.Time); ok && t.Before(cutoff) {
					a.canaryLastLog.Delete(key)
					deletedCount++
				}
				return true
			})
			if deletedCount > 0 {
				log.Printf("Canary cache cleanup: removed %d stale entries", deletedCount)
			}
		}
	}()
}

// ProcessBilling handles billing and sweeping logic.
func (a *App) ProcessBilling(ctx context.Context, userID string) (int64, uint64, error) {
	quota, _, moneroIdx, err := a.Store.GetUserBilling(ctx, userID)
	if err != nil {
		return 0, 0, err
	}

	// Check confirmed transfers (Min 3 confirmations for security)
	txs, _ := a.MoneroClient.GetTransfers(ctx, 0, []uint64{moneroIdx}, 3)
	var totalRecv uint64
	for _, amt := range txs {
		totalRecv += uint64(amt)
	}

	// Update Quota (1 piconero = 1 byte, so 1 XMR = 1 TB)
	// Base quota is 100MB. All payments are strictly ADDITIVE to this baseline.
	newQuota := int64(104857600) + int64(totalRecv)

	if newQuota > quota {
		if err := a.Store.UpdateUserQuota(ctx, userID, newQuota); err != nil {
			log.Printf("ERROR: Failed to update quota for user %s: %v", userID, err)
		} else {
			quota = newQuota
		}
	}

	// Auto-Sweep to Cold Storage (Only if enabled and enough confirmed funds are unlocked)
	if a.Config.SweepEnabled {
		// Optimization: Check what's actually spendable before calling sweep_all
		_, unlocked, err := a.MoneroClient.GetBalance(ctx, 0, []uint64{moneroIdx})
		if err == nil && unlocked >= a.Config.SweepMinAmount {
			var sweepAddr string

			if len(a.Config.MainXMRAddresses) > 0 {
				a.sweepMu.Lock()
				sweepAddr = a.Config.MainXMRAddresses[a.sweepIndex%len(a.Config.MainXMRAddresses)]
				a.sweepIndex++
				a.sweepMu.Unlock()
			} else if a.Config.MainXMRAddress != "" {
				sweepAddr = a.Config.MainXMRAddress
			}

			if sweepAddr != "" {
				if _, err := a.MoneroClient.SweepTo(ctx, 0, []uint64{moneroIdx}, sweepAddr); err != nil {
					log.Printf("ERROR: Failed to sweep Monero for user %s: %v", userID, err)
				} else {
					log.Printf("Robin Sweep: Successfully forwarded confirmed funds for user %s to %s", userID, sweepAddr)
				}
			}
		}
	}

	return quota, totalRecv, nil
}

// StartPaymentChecker starts a background goroutine that periodically checks for Monero payments.
func (a *App) StartPaymentChecker(interval time.Duration) {
	if a.MoneroClient == nil || !a.MoneroClient.IsConfigured() {
		return // Silent skip - Monero not configured
	}

	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		// Run on startup after a short delay to not block startup
		time.Sleep(5 * time.Second)
		a.checkAllPayments()

		for range ticker.C {
			a.checkAllPayments()
		}
	}()
}

// checkAllPayments checks payments for all users with Monero addresses.
func (a *App) checkAllPayments() {
	ctx := context.Background()

	users, err := a.Store.GetAllUsersWithMoneroAddress(ctx)
	if err != nil {
		// Silent failure - just skip this check cycle
		return
	}

	for _, user := range users {
		// Skip if no valid monero index
		if user.MoneroIndex == 0 {
			continue
		}

		// Use a dedicated timeout per user check to avoid one slow node blocking everything
		userCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		q, tr, err := a.ProcessBilling(userCtx, user.UserID)
		cancel()
		if err == nil {
			if q > user.CurrentQuota {
				log.Printf("Payment checker: updated quota for user %s: %d -> %d bytes (Total Recv: %d)", user.UserID, user.CurrentQuota, q, tr)
			}
		}

		// Rate limit our checks so we don't aggressively DDoS the public remote Monero daemon.
		// Public nodes will drop our connection if we spam thousands of requests a second!
		time.Sleep(250 * time.Millisecond)
	}
}

// initHandlers initializes all HTTP handlers.
func (a *App) initHandlers() {
	// Auth handler
	a.AuthHandler = handlers.NewAuthHandler(
		a.Store,
		a.Authenticator,
		a.AuthLimiter,
		a.SessionKeys,
		a.Config.SharedDir,
		func(path string) { a.watchRecursive(path) },
	)

	// Vault handler
	a.VaultHandler = handlers.NewVaultHandler(a.Store, a.Config.SharedDir)

	// DMS handler
	a.DMSHandler = handlers.NewDMSHandler(a.Store, a.DMSManager, a.IPLimiter)

	// Canary handler
	a.CanaryHandler = handlers.NewCanaryHandler(a.Store)

	// User handler
	a.UserHandler = handlers.NewUserHandler(a.Store, a.DMSManager, a.MoneroClient, a.UpdateCanaryCache)

	// Billing handler
	a.BillingHandler = handlers.NewBillingHandler(a.Store, a.MoneroClient, a.ProcessBilling)

	// Status handler
	a.StatusHandler = handlers.NewStatusHandler(a.Store, a.MoneroClient)

	// Frontend A handler (JS-free)
	a.FrontendAHandler = handlers.NewFrontendAHandler(
		a.Store,
		a.Authenticator,
		a.MoneroClient,
		a.SessionKeys,
		a.Config.SharedDir,
		a.ProcessBilling,
		a.UpdateCanaryCache,
	)
}

// SetupRoutes configures all HTTP routes.
func (a *App) SetupRoutes(mux *http.ServeMux) {
	// Store adapter for middleware
	storeAdapter := &StoreAdapter{Store: a.Store}

	// Auth routes (Self-protected or skipping simple GETs)
	mux.HandleFunc("/api/auth/register", a.AuthHandler.Register)
	mux.HandleFunc("/api/auth/mnemonic", a.AuthHandler.GenerateMnemonic)
	mux.HandleFunc("/api/auth/login", a.AuthHandler.Login)
	mux.HandleFunc("/api/auth/logout", security.CSRFProtected(a.AuthHandler.Logout))
	mux.HandleFunc("/api/auth/destroy-account", security.CSRFProtected(handlers.RequireAuth(storeAdapter, a.SessionKeys, a.AuthHandler.DestroyAccount)))
	mux.HandleFunc("/api/auth/heartbeat", security.CSRFProtected(handlers.RequireAuth(storeAdapter, a.SessionKeys, a.AuthHandler.Heartbeat)))

	// Status endpoint
	mux.HandleFunc("/api/status", a.StatusHandler.GetStatus)

	// DMS routes
	mux.HandleFunc("/api/dms/recipients", handlers.RequireAuth(storeAdapter, a.SessionKeys, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			a.DMSHandler.ListRecipients(w, r)
		case http.MethodPost:
			security.CSRFProtected(a.DMSHandler.CreateRecipient)(w, r)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	mux.HandleFunc("/api/dms/recipient", security.CSRFProtected(handlers.RequireAuth(storeAdapter, a.SessionKeys, a.DMSHandler.DeleteRecipient)))
	mux.HandleFunc("/api/dms/heartbeat", security.CSRFProtected(handlers.RequireAuth(storeAdapter, a.SessionKeys, a.DMSHandler.Heartbeat)))
	mux.HandleFunc("/api/dms/disarm", security.CSRFProtected(handlers.RequireAuth(storeAdapter, a.SessionKeys, a.DMSHandler.Disarm)))

	// Canary routes
	mux.HandleFunc("/api/trap/events", handlers.RequireAuth(storeAdapter, a.SessionKeys, a.CanaryHandler.ListEvents))
	mux.HandleFunc("/api/trap/breach-count", handlers.RequireAuth(storeAdapter, a.SessionKeys, a.CanaryHandler.GetBreachCount))
	mux.HandleFunc("/api/trap/confirm", security.CSRFProtected(handlers.RequireAuth(storeAdapter, a.SessionKeys, a.CanaryHandler.ConfirmEvent)))
	mux.HandleFunc("/api/trap/confirm-form", security.CSRFProtected(handlers.RequireAuth(storeAdapter, a.SessionKeys, a.CanaryHandler.ConfirmEventForm)))

	// Vault routes
	mux.HandleFunc("/api/vault/files", handlers.RequireAuth(storeAdapter, a.SessionKeys, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			a.VaultHandler.ListFiles(w, r)
		case http.MethodPost:
			security.CSRFProtected(a.VaultHandler.UploadFile)(w, r)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	mux.HandleFunc("/api/vault/file", handlers.RequireAuth(storeAdapter, a.SessionKeys, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			a.VaultHandler.DownloadFile(w, r)
		case http.MethodDelete:
			security.CSRFProtected(a.VaultHandler.DeleteFile)(w, r)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	mux.HandleFunc("/api/vault/trap", security.CSRFProtected(handlers.RequireAuth(storeAdapter, a.SessionKeys, a.VaultHandler.CreateTrap)))
	mux.HandleFunc("/api/vault/purge", security.CSRFProtected(handlers.RequireAuth(storeAdapter, a.SessionKeys, a.VaultHandler.PurgeFiles)))

	// User routes
	mux.HandleFunc("/api/user/settings", handlers.RequireAuth(storeAdapter, a.SessionKeys, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			a.UserHandler.GetSettings(w, r)
		case http.MethodPost:
			security.CSRFProtected(a.UserHandler.UpdateSettings)(w, r)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	mux.HandleFunc("/api/user/monero-address", handlers.RequireAuth(storeAdapter, a.SessionKeys, a.UserHandler.GetMoneroAddress))

	// Billing routes
	mux.HandleFunc("/api/billing/refresh", security.CSRFProtected(handlers.RequireAuth(storeAdapter, a.SessionKeys, a.BillingHandler.Refresh)))
	mux.HandleFunc("/api/billing/webhook", a.BillingHandler.PaymentWebhook)

	// Security endpoints (RFC 9116 compliance)
	securityHandler := handlers.NewSecurityHandler("1.0.0")
	mux.HandleFunc("/.well-known/", securityHandler.WellKnownHandler)
	mux.HandleFunc("/robots.txt", securityHandler.RobotsTXT)
	mux.HandleFunc("/health", securityHandler.HealthCheck)

	// CSP Violation Reporting endpoint
	mux.HandleFunc("/api/csp-report", security.CSPReportHandler)

	// DEV MODE ONLY: Simulate Monero payment for testing quota increases
	if a.DevMode {
		mux.HandleFunc("/api/dev/simulate-payment", handlers.RequireAuth(storeAdapter, a.SessionKeys, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			userID, ok := r.Context().Value("user_id").(string)
			if !ok {
				http.Error(w, `{"error": "unauthorized"}`, http.StatusUnauthorized)
				return
			}

			var req struct {
				AmountBytes int64   `json:"amount_bytes"` // Direct byte amount
				AmountGB    float64 `json:"amount_gb"`    // Convenience: specify in GB
				AmountXMR   float64 `json:"amount_xmr"`  // Simulate XMR payment (1 XMR = 1 TB)
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, `{"error": "invalid JSON body"}`, http.StatusBadRequest)
				return
			}

			// Calculate bytes to add
			var addBytes int64
			if req.AmountBytes > 0 {
				addBytes = req.AmountBytes
			} else if req.AmountGB > 0 {
				addBytes = int64(req.AmountGB * 1024 * 1024 * 1024)
			} else if req.AmountXMR > 0 {
				addBytes = int64(req.AmountXMR * 1e12) // 1 XMR = 1 TB
			} else {
				// Default: add 1 GB
				addBytes = 1024 * 1024 * 1024
			}

			ctx := r.Context()
			quota, used, _, _ := a.Store.GetUserBilling(ctx, userID)
			newQuota := quota + addBytes
			if err := a.Store.UpdateUserQuota(ctx, userID, newQuota); err != nil {
				http.Error(w, `{"error": "failed to update quota"}`, http.StatusInternalServerError)
				return
			}

			log.Printf("[DEV] Simulated payment for user %s: +%d bytes (%.2f GB). Quota: %d -> %d", userID, addBytes, float64(addBytes)/1e9, quota, newQuota)

			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]interface{}{
				"status":    "simulated",
				"added":     addBytes,
				"added_gb":  float64(addBytes) / 1e9,
				"old_quota": quota,
				"new_quota": newQuota,
				"used":      used,
				"remaining": newQuota - used,
			})
		}))
		log.Printf("[DEV] Payment simulation endpoint active: POST /api/dev/simulate-payment")
	}

	// DEV MODE ONLY: Explicit prefixes
	if a.DevMode {
		// Redirect /a and /b (no trailing slash) to their respective handlers
		mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/a/", http.StatusFound)
		})
		mux.HandleFunc("/b", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/b/", http.StatusFound)
		})

		// Frontend A (JS-free) registered at /a/
		a.FrontendAHandler.Prefix = "/a"
		a.FrontendAHandler.SetupRoutes(mux)

		// Add catch-all handler for /a/ prefix to delegate to Frontend A's ServeHTTP
		mux.HandleFunc("/a/", a.FrontendAHandler.ServeHTTP)

		// Frontend B (SPA) static files registered at /b/
		// Ensure index.html is TEMPLATED even when accessed via /b/ directly
		frontendBFS := http.FileServer(http.Dir("./web/static/b"))
		mux.HandleFunc("/b/", func(w http.ResponseWriter, r *http.Request) {
			// If requesting the root of /b/ or index.html, use the templated SPA server
			if r.URL.Path == "/b/" || r.URL.Path == "/b/index.html" {
				a.ServeIndex(w, r)
				return
			}
			// Otherwise serve static assets normally
			http.StripPrefix("/b/", frontendBFS).ServeHTTP(w, r)
		})
	}

	// Static files
	staticFS := http.FileServer(http.Dir("./web/static"))
	mux.Handle("/static/", http.StripPrefix("/static/", staticFS))

	// UI Mode Selection Endpoint (Cookie Based)
	mux.HandleFunc("/api/set-ui-mode", func(w http.ResponseWriter, r *http.Request) {
		mode := r.URL.Query().Get("mode")
		if mode != "spa" && mode != "html" {
			mode = "spa"
		}

		http.SetCookie(w, &http.Cookie{
			Name:     "UI_MODE",
			Value:    mode,
			Path:     "/",
			HttpOnly: true,
			MaxAge:   86400 * 30, // 30 days
			SameSite: http.SameSiteLaxMode,
		})
		http.Redirect(w, r, "/login", http.StatusFound)
	})

	// Unified Routing (Production & Dev root)
	// Setup routes on internal mux for high-privacy HTML mode
	// NOTE: We do NOT clobber the prefix here anymore, we let ServeHTTP use it.
	a.FrontendAHandler.SetupInternalRoutes()

	// Root-level catch-all handler for both Dev and Production
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		// SECURITY: Emergency recovery links MUST always use the HTML frontend (Frontend A)
		// and bypass all selection/bridge logic to ensure access in any browser environment.
		isRecovery := strings.HasPrefix(p, "/a/dms/retrieve/") || strings.HasPrefix(p, "/dms/retrieve/")
		if isRecovery {
			a.FrontendAHandler.ServeHTTP(w, r)
			return
		}

		// SECURITY: Block legacy prefixes in production
		if !a.DevMode {
			if p == "/a" || strings.HasPrefix(p, "/a/") || p == "/b" || strings.HasPrefix(p, "/b/") {
				http.NotFound(w, r)
				return
			}
		}

		// Identify mode from cookie
		mode := ""
		if modeCookie, err := r.Cookie("UI_MODE"); err == nil {
			mode = modeCookie.Value
		}

		// Path-based mode detection (bridge page)
		if mode == "" {
			// If we're at the root, show JS detection bridge
			if r.URL.Path == "/" {
				a.serveBridgePage(w, r, a.DevMode)
				return
			}

			// For any other path without a cookie, we MUST probe for JS first
			a.serveBridgePage(w, r, a.DevMode)
			return
		}

		// ROUTE based on established preference
		if mode == "html" {
			a.FrontendAHandler.ServeHTTP(w, r)
		} else {
			// Serve SPA (JS mode)
			// Catch-all to allow client-side routing within SPA
			a.ServeIndex(w, r)
		}
	})
}

// StoreAdapter adapts vault.Store to the middleware interface.
type StoreAdapter struct {
	Store vault.Store
}

// GetSession adapts the store's GetSession to return SessionInterface.
func (s *StoreAdapter) GetSession(ctx context.Context, id string) (handlers.SessionInterface, error) {
	sess, err := s.Store.GetSession(ctx, id)
	if err != nil {
		return nil, err
	}
	return &handlers.SessionAdapter{
		ID:             sess.ID,
		UserID:         sess.UserID,
		CreatedAt:      sess.CreatedAt,
		ExpiresAt:      sess.ExpiresAt,
		DMSRecipientID: sess.DMSRecipientID,
	}, nil
}

// RotateSession rotates a session by creating a new session and deleting the old one.
func (s *StoreAdapter) RotateSession(ctx context.Context, oldSessionID, newSessionID string, newExpiresAt time.Time) error {
	return s.Store.RotateSession(ctx, oldSessionID, newSessionID, newExpiresAt)
}

// Start starts the application.
func (a *App) Start() error {
	// Start DMS manager
	a.DMSManager.Start()

	// Start background payment checker (every 5 minutes)
	a.StartPaymentChecker(5 * time.Minute)

	// Create mux and setup routes
	mux := http.NewServeMux()
	a.SetupRoutes(mux)

	// Nonce manager for CSP
	nonceManager := security.NewNonceManager()

	// Final handler with dynamic CSP selection
	finalHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// DEFAULT: Use CSPCommander (allows scripts with nonces) for SPA and API.
		// ONLY use CSPNoLeak for the explicitly JS-free Frontend A.
		profile := security.CSPCommander

		if strings.HasPrefix(r.URL.Path, "/a/") || r.URL.Path == "/a" {
			profile = security.CSPNoLeak
		}

		security.SecurityHeadersMiddleware(profile, nonceManager)(mux).ServeHTTP(w, r)
	})

	handler := security.LimitMiddleware(a.IPLimiter, finalHandler)

	// Initialize security logger
	if err := security.InitSecurityLogger(a.Config.DataDir + "/logs"); err != nil {
		log.Printf("Warning: Failed to initialize security logger: %v", err)
	}

	// Initialize global IP blocker (auto-block after 10 violations for 1 hour)
	security.InitGlobalIPBlocker(true, 10, 1*time.Hour)

	// Wrap with IP blocking middleware
	handler = security.BlockMiddleware(security.GlobalIPBlocker, handler)

	// Create connection limiter (max 10000 concurrent connections)
	connLimiter := security.NewConnectionLimiter(10000)
	perIPLimiter := security.NewPerIPConnectionLimiter(50) // Max 50 connections per IP

	// Wrap with connection limiting
	handler = security.ConnectionLimitMiddleware(connLimiter, handler)
	handler = security.PerIPConnectionLimitMiddleware(perIPLimiter, handler)

	// Create HTTP server with Slowloris protection
	// Tor connections are notoriously slow. Using generous timeouts for uploads/downloads.
	// We rely on the quota system/MaxBytesReader to handle size limits, not timeouts.
	a.httpServer = &http.Server{
		Addr:              "0.0.0.0:" + a.Config.Port,
		Handler:           handler,
		ReadTimeout:       14 * 24 * time.Hour,
		ReadHeaderTimeout: 15 * time.Second, // Slowloris protection (headers only)
		WriteTimeout:      14 * 24 * time.Hour,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20, // 1MB max header size
	}

	log.Printf("Starting Shadow Vault backend on http://0.0.0.0:%s (Dynamic CSP, Dual-Frontend).", a.Config.Port)
	return a.httpServer.ListenAndServe()
}

// Shutdown gracefully shuts down the application.
func (a *App) Shutdown(ctx context.Context) error {
	log.Println("Shutting down Shadow Vault...")

	// Stop DMS manager
	a.DMSManager.Stop()

	// Close canary watcher
	if a.Watcher != nil {
		a.Watcher.Close()
	}

	// Close store
	if a.Store != nil {
		a.Store.Close()
	}

	// Shutdown HTTP server
	if a.httpServer != nil {
		if err := a.httpServer.Shutdown(ctx); err != nil {
			return err
		}
	}

	log.Println("Shadow Vault shutdown complete.")
	return nil
}

// WaitForShutdown waits for termination signals and gracefully shuts down.
func (a *App) WaitForShutdown() {
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := a.Shutdown(ctx); err != nil {
		log.Printf("Error during shutdown: %v", err)
	}
}

// serveSvelteSPA serves the Svelte single-page application.
func (a *App) ServeIndex(w http.ResponseWriter, r *http.Request) {
	security.SetCSRFCookie(w)
	indexPath := "./web/static/b/index.html"

	// SECURITY: Use html/template to properly parse and inject values into the SPA entry point.
	// This is much safer than brittle strings.Replace calls.
	tmpl, err := template.ParseFiles(indexPath)
	if err != nil {
		// Fallback to basic file serving if template parsing fails (development fallback)
		http.ServeFile(w, r, indexPath)
		return
	}

	nonce := security.GetNonceFromResponse(w)
	if nonce == "" {
		nonce = security.GenerateNonce()
	}
	log.Printf("DEBUG: Serving SPA Index (Nonce: %s, Mode: %s)", nonce, os.Getenv("SHADOW_VAULT_TOR_MODE"))

	data := struct {
		Nonce            string
		TorMode          bool
		NoscriptRedirect template.HTML
	}{
		Nonce:            nonce,
		TorMode:          os.Getenv("SHADOW_VAULT_TOR_MODE") == "true",
		NoscriptRedirect: template.HTML(`<noscript><meta http-equiv="refresh" content="0;url=/api/set-ui-mode?mode=html"></noscript>`),
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")

	if err := tmpl.Execute(w, data); err != nil {
		log.Printf("Template Error: %v", err)
	}
}

// serveBridgePage handles JS detection and frontend selection.
func (a *App) serveBridgePage(w http.ResponseWriter, _ *http.Request, isDev bool) {
	nonce := security.GenerateNonce()

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	csp := "default-src 'self'; script-src 'self' 'nonce-" + nonce + "'; style-src 'self' 'unsafe-inline'; font-src 'self';"
	w.Header().Set("Content-Security-Policy", csp)

	title := "PREPARING..."
	if isDev {
		title = "DEVELOPER CONSOLE"
	}

	headerText := "JavaScript is enabled"
	subText := "Redirecting..."
	if isDev {
		headerText = "Developer mode is active"
		subText = "Please select the interface you would like to test:"
	}

	devLinks := ""
	if isDev {
		devLinks = `
            <div class="dev-links" style="margin-top: 2rem; display: flex; gap: 1rem; justify-content: center; flex-wrap: wrap;">
                <a href="/api/set-ui-mode?mode=html" class="dev-link">NO-JS INTERFACE</a>
                <a href="/api/set-ui-mode?mode=spa" class="dev-link">FULL-APP INTERFACE</a>
            </div>`
	}

	html := fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SHADOW VAULT | %s</title>
    <link rel="stylesheet" href="/static/css/theme.css">
    <style>
        body {
            display: flex;
            align-items: center;
            justify-content: center;
            height: 100vh;
            margin: 0;
            background: #020202;
            color: #39FF14;
            font-family: 'JetBrains Mono', monospace;
            text-align: center;
        }
        .bridge-container {
            max-width: 500px;
            padding: 2rem;
            border: 1px solid rgba(57, 255, 20, 0.2);
            background: rgba(0, 0, 0, 0.8);
            box-shadow: 0 0 20px rgba(57, 255, 20, 0.1);
        }
        .spinner {
            width: 40px;
            height: 40px;
            border: 2px solid rgba(57, 255, 20, 0.1);
            border-top: 2px solid #39FF14;
            border-radius: 50%%;
            animation: spin 1s linear infinite;
            margin: 0 auto 2rem;
        }
        .text-glow {
            text-shadow: 0 0 10px rgba(57, 255, 20, 0.5);
        }
        @keyframes spin { to { transform: rotate(360deg); } }
        
        .dev-link {
            padding: 0.75rem 1.5rem;
            background: rgba(57, 255, 20, 0.1);
            border: 1px solid #39FF14;
            color: #39FF14;
            text-decoration: none;
            font-size: 0.875rem;
            transition: all 0.2s;
        }
        .dev-link:hover { background: rgba(57, 255, 20, 0.2); }
        
        .no-js-content { display: block; }
    </style>
    <noscript>
        <meta http-equiv="refresh" content="2;url=/api/set-ui-mode?mode=html">
        <style>
            .loading-text { display: none !important; }
        </style>
    </noscript>
</head>
<body class="sv-root">
    <div class="bridge-container">
        <div class="spinner"></div>
        
        <div class="loading-text">
            <h1 class="text-glow" style="font-size: 1.25rem; font-weight: bold;">%s</h1>
            <p style="font-size: 0.75rem; font-weight: 300; margin-top: 1rem; opacity: 0.7;">%s</p>
            %s
        </div>

        <noscript>
            <div class="no-js-content">
                <h1 class="text-glow" style="font-size: 1.25rem; font-weight: bold;">JavaScript is disabled</h1>
                <p style="font-size: 0.875rem; font-weight: 300; margin-top: 1rem; color: #ff3131;">
                   Redirecting...
                </p>
            </div>
        </noscript>
    </div>

    <script nonce="%s">
        // JS is enabled: set cookie and continue to destination
        // In dev mode, we skip auto-redirect to let the user pick manually
        if (%t) {
            console.log("DEV_MODE: JS detected. Waiting for manual selection.");
        } else {
            document.cookie = "UI_MODE=spa; path=/; max-age=2592000; SameSite=Lax";
            setTimeout(() => {
                window.location.href = window.location.pathname === "/" ? "/login" : window.location.href;
            }, 800);
        }
    </script>
</body>
</html>`, title, headerText, subText, devLinks, nonce, isDev)

	_, _ = w.Write([]byte(html))
}

// Run runs the application with graceful shutdown.
func (a *App) Run() error {
	// Start shutdown listener in background
	go a.WaitForShutdown()

	// Start the server (blocks)
	return a.Start()
}
