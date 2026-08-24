package dms

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/smtp"
	"os"
	"shadow-vault/backend/internal/interfaces"
	"time"

	"golang.org/x/net/proxy"
)

// BrevoNotifier implements DMSNotifier using Brevo's API.
type BrevoNotifier struct {
	APIKey string
}

func (n *BrevoNotifier) SendNotification(to, subject, body string, senderName, senderEmail string) error {
	apiURL := "https://api.brevo.com/v3/smtp/email"

	emailData := map[string]interface{}{
		"sender": map[string]string{
			"name":  senderName,
			"email": senderEmail,
		},
		"to": []map[string]string{
			{"email": to},
		},
		"subject":     subject,
		"textContent": body,
	}

	jsonData, err := json.Marshal(emailData)
	if err != nil {
		return fmt.Errorf("failed to marshal email JSON: %w", err)
	}

	req, err := http.NewRequest("POST", apiURL, bytes.NewBuffer(jsonData))
	if err != nil {
		return fmt.Errorf("failed to create API request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("api-key", n.APIKey)

	resp, err := getHTTPClient(false).Do(req)
	if err != nil {
		return fmt.Errorf("failed to send API request via HTTP client: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		var errorBody bytes.Buffer
		_, _ = errorBody.ReadFrom(resp.Body)
		log.Printf("DMS ERROR: Brevo API failure (Status %d): %s", resp.StatusCode, errorBody.String())
		return fmt.Errorf("Brevo API returned status %d", resp.StatusCode)
	}

	log.Printf("DMS: Email sent via Brevo API to %s", to)
	return nil
}

func getTorSocksAddress() string {
	if addr := os.Getenv("SHADOW_VAULT_TOR_SOCKS"); addr != "" {
		return addr
	}
	return ""
}

func getHTTPClient(useTor bool) *http.Client {
	if !useTor {
		return &http.Client{Timeout: 30 * time.Second}
	}

	torAddr := getTorSocksAddress()
	if torAddr == "" {
		return &http.Client{Timeout: 30 * time.Second}
	}

	dialer, err := proxy.SOCKS5("tcp", torAddr, nil, &net.Dialer{
		Timeout: 30 * time.Second,
	})
	if err != nil {
		log.Printf("DMS WARNING: Failed to connect to Tor SOCKS proxy at %s: %v. Using direct connection.", torAddr, err)
		return &http.Client{Timeout: 30 * time.Second}
	}

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.Dial(network, addr)
		},
	}

	return &http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
	}
}

// ProtonNotifier implements DMSNotifier using Proton Mail's SMTP submission.
type ProtonNotifier struct {
	User string
	Pass string
}

func (n *ProtonNotifier) SendNotification(to, subject, body string, senderName, senderEmail string) error {
	host := "smtp.protonmail.ch"
	port := "587"
	addr := net.JoinHostPort(host, port)

	// Create message
	var msg bytes.Buffer
	msg.WriteString(fmt.Sprintf("From: %s <%s>\r\n", senderName, senderEmail))
	msg.WriteString(fmt.Sprintf("To: %s\r\n", to))
	msg.WriteString(fmt.Sprintf("Subject: %s\r\n", subject))
	msg.WriteString("Content-Type: text/plain; charset=\"UTF-8\"\r\n")
	msg.WriteString("MIME-Version: 1.0\r\n")
	msg.WriteString("\r\n")
	msg.WriteString(body)

	// Dialer logic - use direct for email by default to avoid blacklists
	dialFunc := func(network, addr string) (net.Conn, error) {
		// NOTE: We do NOT use Tor for SMTP by default because major providers (Proton, Brevo)
		// often block Tor exit nodes to prevent spam.
		return net.DialTimeout(network, addr, 30*time.Second)
	}

	conn, err := dialFunc("tcp", addr)
	if err != nil {
		return fmt.Errorf("failed to connect to Proton SMTP: %w", err)
	}

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return fmt.Errorf("failed to create SMTP client: %w", err)
	}
	defer client.Quit()

	tlsConfig := &tls.Config{
		InsecureSkipVerify: false,
		MinVersion:         tls.VersionTLS12,
		ServerName:         host,
	}

	if err = client.StartTLS(tlsConfig); err != nil {
		return fmt.Errorf("failed to start TLS: %w", err)
	}

	auth := smtp.PlainAuth("", n.User, n.Pass, host)
	if err = client.Auth(auth); err != nil {
		return fmt.Errorf("Proton SMTP auth failed: %w", err)
	}

	if err = client.Mail(senderEmail); err != nil {
		return fmt.Errorf("SMTP mail failed: %w", err)
	}
	if err = client.Rcpt(to); err != nil {
		return fmt.Errorf("SMTP rcpt failed: %w", err)
	}

	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("SMTP data failed: %w", err)
	}
	_, err = w.Write(msg.Bytes())
	if err != nil {
		return fmt.Errorf("failed to write email body: %w", err)
	}
	_ = w.Close()

	log.Printf("DMS: Email sent via Proton SMTP to %s", to)
	return nil
}

// LogNotifier merely logs the notification event instead of sending it.
type LogNotifier struct{}

func (n *LogNotifier) SendNotification(to, subject, body string, senderName, senderEmail string) error {
	log.Printf("DMS: [SIMULATION] From: %s <%s>", senderName, senderEmail)
	log.Printf("DMS: [SIMULATION] To: %s", to)
	log.Printf("DMS: [SIMULATION] Subject: %s", subject)
	log.Printf("DMS: [SIMULATION] Message Snippet: %s...", body[:Min(len(body), 50)])
	return nil
}

// TelegramNotifier implements DMSNotifier using Telegram Bot API.
type TelegramNotifier struct {
	BotToken string
}

func (n *TelegramNotifier) SendNotification(to, subject, body string, _, _ string) error {
	apiURL := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", n.BotToken)

	// Format text as Markdown
	text := fmt.Sprintf("*%s*\n\n%s", subject, body)

	data := map[string]interface{}{
		"chat_id":    to,
		"text":       text,
		"parse_mode": "Markdown",
	}

	jsonData, err := json.Marshal(data)
	if err != nil {
		return err
	}

	resp, err := getHTTPClient(false).Post(apiURL, "application/json", bytes.NewBuffer(jsonData))
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return fmt.Errorf("Telegram API status %d", resp.StatusCode)
	}

	log.Printf("DMS: Notification sent via Telegram to %s", to)
	return nil
}

// MultiNotifier wraps multiple notifiers and sends to all.
type MultiNotifier struct {
	Notifiers []interfaces.DMSNotifier
}

func (n *MultiNotifier) SendNotification(to, subject, body string, senderName, senderEmail string) error {
	var lastErr error
	for _, notifier := range n.Notifiers {
		if err := notifier.SendNotification(to, subject, body, senderName, senderEmail); err != nil {
			log.Printf("DMS ERROR: One of the notifiers failed: %v", err)
			lastErr = err
		}
	}
	return lastErr
}

func Min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

var _ interfaces.DMSNotifier = (*BrevoNotifier)(nil)
var _ interfaces.DMSNotifier = (*ProtonNotifier)(nil)
var _ interfaces.DMSNotifier = (*LogNotifier)(nil)
var _ interfaces.DMSNotifier = (*TelegramNotifier)(nil)
var _ interfaces.DMSNotifier = (*MultiNotifier)(nil)
