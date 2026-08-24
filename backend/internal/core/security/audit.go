package security

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// SecurityEventType defines the type of security event
type SecurityEventType string

const (
	EventLoginSuccess    SecurityEventType = "LOGIN_SUCCESS"
	EventLoginFailed     SecurityEventType = "LOGIN_FAILED"
	EventAccountLocked   SecurityEventType = "ACCOUNT_LOCKED"
	EventAccountUnlocked SecurityEventType = "ACCOUNT_UNLOCKED"
	EventSessionExpired  SecurityEventType = "SESSION_EXPIRED"
	EventSessionCreated  SecurityEventType = "SESSION_CREATED"
	EventAccountDeleted  SecurityEventType = "ACCOUNT_DELETED"
	EventCSPViolation    SecurityEventType = "CSP_VIOLATION"
	EventRateLimited     SecurityEventType = "RATE_LIMITED"
	EventIPBlocked       SecurityEventType = "IP_BLOCKED"
	EventIPUnblocked     SecurityEventType = "IP_UNBLOCKED"
	EventDMSTriggered    SecurityEventType = "DMS_TRIGGERED"
	EventCanaryTriggered SecurityEventType = "CANARY_TRIGGERED"
	EventFileUploaded    SecurityEventType = "FILE_UPLOADED"
	EventFileDeleted     SecurityEventType = "FILE_DELETED"
	EventFileDownloaded  SecurityEventType = "FILE_DOWNLOADED"
)

// SecurityEvent represents a security-relevant event
type SecurityEvent struct {
	Timestamp  time.Time              `json:"timestamp"`
	EventType  SecurityEventType      `json:"event_type"`
	UserID     string                 `json:"user_id,omitempty"`
	IP         string                 `json:"ip"`
	UserAgent  string                 `json:"user_agent,omitempty"`
	Path       string                 `json:"path,omitempty"`
	Method     string                 `json:"method,omitempty"`
	StatusCode int                    `json:"status_code,omitempty"`
	Details    map[string]interface{} `json:"details,omitempty"`
	SessionID  string                 `json:"session_id,omitempty"`
}

// SecurityLogger handles security event logging
type SecurityLogger struct {
	mu        sync.Mutex
	logFile   *os.File
	logPath   string
	events    []SecurityEvent
	maxEvents int
}

var (
	globalLogger *SecurityLogger
	loggerOnce   sync.Once
)

// InitSecurityLogger initializes the global security logger
func InitSecurityLogger(logDir string) error {
	var err error
	loggerOnce.Do(func() {
		globalLogger, err = NewSecurityLogger(logDir)
	})
	return err
}

// NewSecurityLogger creates a new security logger
func NewSecurityLogger(logDir string) (*SecurityLogger, error) {
	// Ensure log directory exists
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		return nil, fmt.Errorf("failed to create security log dir: %w", err)
	}

	// Open log file
	logPath := filepath.Join(logDir, "security.log")
	logFile, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("failed to open security log file: %w", err)
	}

	return &SecurityLogger{
		logFile:   logFile,
		logPath:   logPath,
		events:    make([]SecurityEvent, 0, 1000),
		maxEvents: 10000,
	}, nil
}

// LogEvent logs a security event
func (l *SecurityLogger) LogEvent(ctx context.Context, eventType SecurityEventType, userID, ip string, details map[string]interface{}) {
	event := SecurityEvent{
		Timestamp: time.Now().UTC(),
		EventType: eventType,
		UserID:    userID,
		IP:        ip,
		Details:   details,
	}

	// Add context info if available
	if ctx != nil {
		if sid, ok := ctx.Value("session_id").(string); ok {
			event.SessionID = sid
		}
	}

	l.writeEvent(event)
}

// LogEventWithRequest logs a security event with HTTP request details
func (l *SecurityLogger) LogEventWithRequest(ctx context.Context, eventType SecurityEventType, userID string, r *http.Request, details map[string]interface{}) {
	ip := GetRealIP(r)

	event := SecurityEvent{
		Timestamp: time.Now().UTC(),
		EventType: eventType,
		UserID:    userID,
		IP:        ip,
		UserAgent: r.UserAgent(),
		Path:      r.URL.Path,
		Method:    r.Method,
		Details:   details,
	}

	// Add session ID from context
	if sid, ok := ctx.Value("session_id").(string); ok {
		event.SessionID = sid
	}

	l.writeEvent(event)
}

// writeEvent writes the event to file and memory
func (l *SecurityLogger) writeEvent(event SecurityEvent) {
	l.mu.Lock()
	defer l.mu.Unlock()

	// Write to file
	data, err := json.Marshal(event)
	if err != nil {
		log.Printf("SECURITY LOG ERROR: Failed to marshal event: %v", err)
		return
	}

	if l.logFile != nil {
		l.logFile.Write(data)
		l.logFile.Write([]byte("\n"))
	}

	// Keep in memory (circular buffer)
	l.events = append(l.events, event)
	if len(l.events) > l.maxEvents {
		l.events = l.events[len(l.events)-l.maxEvents:]
	}

	// Also log to stdout for visibility
	if event.EventType == EventCSPViolation {
		log.Printf("SECURITY [%s] IP=%s Path=%s - Document: %v | Directive: %v | Blocked: %v",
			event.EventType, event.IP, event.Path,
			event.Details["document_uri"],
			event.Details["violated_directive"],
			event.Details["blocked_uri"])
	} else {
		log.Printf("SECURITY [%s] IP=%s User=%s Path=%s",
			event.EventType, event.IP, event.UserID, event.Path)
	}
}

// GetRecentEvents returns recent security events
func (l *SecurityLogger) GetRecentEvents(limit int) []SecurityEvent {
	l.mu.Lock()
	defer l.mu.Unlock()

	if limit <= 0 || limit > len(l.events) {
		limit = len(l.events)
	}

	// Return most recent events
	start := len(l.events) - limit
	if start < 0 {
		start = 0
	}

	result := make([]SecurityEvent, limit)
	copy(result, l.events[start:])
	return result
}

// GetEventsByIP returns events for a specific IP
func (l *SecurityLogger) GetEventsByIP(ip string) []SecurityEvent {
	l.mu.Lock()
	defer l.mu.Unlock()

	var result []SecurityEvent
	for _, event := range l.events {
		if event.IP == ip {
			result = append(result, event)
		}
	}
	return result
}

// GetEventsByUser returns events for a specific user
func (l *SecurityLogger) GetEventsByUser(userID string) []SecurityEvent {
	l.mu.Lock()
	defer l.mu.Unlock()

	var result []SecurityEvent
	for _, event := range l.events {
		if event.UserID == userID {
			result = append(result, event)
		}
	}
	return result
}

// Close closes the log file
func (l *SecurityLogger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.logFile != nil {
		return l.logFile.Close()
	}
	return nil
}

// Global helper functions

// LogSecurityEvent logs an event using the global logger
func LogSecurityEvent(ctx context.Context, eventType SecurityEventType, userID, ip string, details map[string]interface{}) {
	if globalLogger != nil {
		globalLogger.LogEvent(ctx, eventType, userID, ip, details)
	}
}

// LogSecurityEventWithRequest logs an event with request details using the global logger
func LogSecurityEventWithRequest(ctx context.Context, eventType SecurityEventType, userID string, r *http.Request, details map[string]interface{}) {
	if globalLogger != nil {
		globalLogger.LogEventWithRequest(ctx, eventType, userID, r, details)
	}
}

// GetSecurityLogger returns the global security logger
func GetSecurityLogger() *SecurityLogger {
	return globalLogger
}

// CSPViolationReport represents a CSP violation report from the browser
type CSPViolationReport struct {
	DocumentURI        string `json:"document-uri"`
	Referrer           string `json:"referrer"`
	ViolatedDirective  string `json:"violated-directive"`
	EffectiveDirective string `json:"effective-directive"`
	OriginalPolicy     string `json:"original-policy"`
	BlockedURI         string `json:"blocked-uri"`
	StatusCode         int    `json:"status-code"`
	SourceFile         string `json:"source-file"`
	LineNumber         int    `json:"line-number"`
	ColumnNumber       int    `json:"column-number"`
}

// CSPReportHandler handles CSP violation reports
func CSPReportHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	var report struct {
		Report CSPViolationReport `json:"csp-report"`
	}

	if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	// Log the CSP violation
	if globalLogger != nil {
		globalLogger.LogEventWithRequest(r.Context(), EventCSPViolation, "", r, map[string]interface{}{
			"document_uri":       report.Report.DocumentURI,
			"violated_directive": report.Report.ViolatedDirective,
			"blocked_uri":        report.Report.BlockedURI,
			"source_file":        report.Report.SourceFile,
			"line_number":        report.Report.LineNumber,
			"column_number":      report.Report.ColumnNumber,
		})
	}

	// Return 204 No Content (standard for CSP reports)
	w.WriteHeader(http.StatusNoContent)
}
