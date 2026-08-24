package dms

import (
	"fmt"
	"log"
	"regexp"
	"shadow-vault/backend/internal/core/security"
	"shadow-vault/backend/internal/interfaces"
	"strings"
)

// Payload defines the destructive actions to take when DMS triggers.
// All actions are per-user isolated to prevent multi-user DoS.
type Payload struct {
	SharedDir string
	// WipeUserSession is called to wipe a specific user's session keys
	// This is per-user isolation instead of global wipe
	WipeUserSession func(userID string)
	// WipeAllSessions is the nuclear option - only used if explicitly enabled
	// WARNING: This affects ALL users - use with extreme caution
	WipeAllSessions func()

	// Notifier handles sending notifications (Email, Telegram, etc.)
	Notifier interfaces.DMSNotifier

	SenderEmail string
	SenderName  string
}

// Execute runs the breach protocol on the specified directory.
// This performs per-user isolation - only the affected user's data is destroyed.
func (p *Payload) Execute(targetDir string, userID string) {
	log.Println("### BREACH PROTOCOL START ###")

	// 1. Wipe files in target directory
	if err := p.secureDeleteDir(targetDir); err != nil {
		log.Printf("DMS Error: Failed to securely delete dir %s: %v", targetDir, err)
	} else {
		log.Printf("DMS: Directory %s wiped.", targetDir)
	}

	// 2. Wipe only the affected user's session keys (per-user isolation)
	// This prevents multi-user DoS where one user's DMS affects all users
	if p.WipeUserSession != nil && userID != "" {
		p.WipeUserSession(userID)
		log.Printf("DMS: Session keys wiped for user %s.", userID)
	}

	log.Println("### BREACH PROTOCOL COMPLETE ###")
}

// ExecuteNuclear runs the full breach protocol including global key wipe
// This should only be used when explicitly configured for maximum security.
// WARNING: This affects ALL users on the system.
func (p *Payload) ExecuteNuclear(targetDir string, userID string) {
	log.Println("### BREACH PROTOCOL START (NUCLEAR) ###")

	// 1. Wipe files in target directory
	if err := p.secureDeleteDir(targetDir); err != nil {
		log.Printf("DMS Error: Failed to securely delete dir %s: %v", targetDir, err)
	} else {
		log.Printf("DMS: Directory %s wiped.", targetDir)
	}

	// 2. Wipe ALL session keys (nuclear option - affects all users)
	if p.WipeAllSessions != nil {
		p.WipeAllSessions()
		log.Println("DMS: ALL session keys wiped from memory (NUCLEAR).")
	}

	log.Println("### BREACH PROTOCOL COMPLETE (NUCLEAR) ###")
}

// secureDeleteDir walks the directory and securely deletes every file.
func (p *Payload) secureDeleteDir(root string) error {
	return security.SecureDeleteDir(root)
}

// SendPayloads sends the DMS notification to recipients.
func (p *Payload) SendPayloads(recipients []string, retrievalLink string, customMessage string, fileCount int) error {
	log.Println("DMS: Initiating Payload Delivery...")

	if p.Notifier == nil {
		log.Println("DMS: [WARNING] No notifier configured. Skipping delivery.")
		return nil
	}

	var lastError error
	for _, recipient := range recipients {
		if !IsValidRecipient(recipient) {
			log.Printf("DMS: Skipping invalid recipient address: %s", recipient)
			continue
		}

		subject := "Emergency Access - Dead Man's Switch Triggered"
		body := "FAILSAFE ACTIVATED: The user has failed to check in within the required timeframe.\n\n"

		if customMessage != "" {
			body += fmt.Sprintf("USER MESSAGE:\n\"%s\"\n\n", customMessage)
		}

		body += fmt.Sprintf("SECURE ACCESS LINK:\n%s\n\n", retrievalLink)
		body += fmt.Sprintf("This link allows you to access %d protected files. ", fileCount)
		body += "You will need the emergency access password provided to you by the owner.\n\n"
		body += "NOTE: For security, this link is temporary and will expire soon.\n"

		if err := p.Notifier.SendNotification(recipient, subject, body, p.SenderName, p.SenderEmail); err != nil {
			log.Printf("DMS ERROR: Failed to send notification to %s: %v", recipient, err)
			lastError = err
		} else {
			log.Printf("DMS: Notification successfully sent to %s", recipient)
		}
	}
	log.Println("DMS: Payload Delivery Complete.")
	return lastError
}

// IsValidRecipient checks if a string is a valid email address or Telegram chat ID.
func IsValidRecipient(address string) bool {
	// 1. Email validation
	emailRegex := regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)
	if emailRegex.MatchString(address) {
		return true
	}

	// 2. Telegram numeric ID (can start with -)
	if regexp.MustCompile(`^-?\d+$`).MatchString(address) {
		return true
	}

	// 3. Telegram Username
	if strings.HasPrefix(address, "@") && len(address) > 1 {
		return true
	}

	return false
}
