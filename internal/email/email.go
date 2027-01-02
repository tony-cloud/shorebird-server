// Package email delivers account mail over authenticated TLS connections.
package email

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"
	"unicode"
)

var (
	ErrNotConfigured  = errors.New("SMTP is not configured")
	ErrDelivery       = errors.New("SMTP delivery failed")
	ErrInvalidMessage = errors.New("invalid mail address or subject")
)

// NormalizeAddress accepts one plain mailbox, without display names or headers.
func NormalizeAddress(raw string) (string, bool) {
	if strings.IndexFunc(raw, unicode.IsControl) >= 0 {
		return "", false
	}
	addr := strings.TrimSpace(raw)
	parsed, err := mail.ParseAddress(addr)
	if err != nil || parsed.Address != addr || len(addr) > 254 || strings.IndexFunc(addr, unicode.IsSpace) >= 0 {
		return "", false
	}
	return strings.ToLower(addr), true
}

func (m *Mailer) Send(to, subject, body string) error {
	return m.SendContext(context.Background(), to, subject, body)
}

// SendContext never returns the SMTP server's text. It can echo credentials,
// message contents, or other sensitive details even in protocol errors.
func (m *Mailer) SendContext(ctx context.Context, to, subject, body string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cfg, err := m.load(ctx)
	if err != nil || !cfg.valid() {
		return ErrNotConfigured
	}
	_, ok := NormalizeAddress(to)
	if !ok || strings.IndexFunc(subject, unicode.IsControl) >= 0 {
		return ErrInvalidMessage
	}
	// Legacy accounts can differ only in mailbox case. Deliver to the recorded address.
	to = strings.TrimSpace(to)
	msg := strings.Join([]string{
		"From: " + cfg.From,
		"To: " + to,
		"Subject: " + subject,
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=UTF-8",
		"",
		body,
	}, "\r\n")

	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(cfg.Host, cfg.Port))
	if err != nil {
		return ErrDelivery
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return ErrDelivery
	}

	security := &tls.Config{ServerName: cfg.Host, RootCAs: m.cfg.RootCAs, MinVersion: tls.VersionTLS12}
	var transport net.Conn = conn
	if cfg.TLSMode == "tls" {
		transport = tls.Client(conn, security)
	}
	client, err := smtp.NewClient(transport, cfg.Host)
	if err != nil {
		return ErrDelivery
	}
	defer client.Close()
	if cfg.TLSMode == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok || client.StartTLS(security) != nil {
			return ErrDelivery
		}
	}
	if cfg.Username != "" {
		if err := client.Auth(smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.Host)); err != nil {
			return ErrDelivery
		}
	}
	if client.Mail(cfg.From) != nil || client.Rcpt(to) != nil {
		return ErrDelivery
	}
	writer, err := client.Data()
	if err != nil {
		return ErrDelivery
	}
	if _, err := writer.Write([]byte(msg)); err != nil || writer.Close() != nil {
		return ErrDelivery
	}
	// The server accepted the message at DATA completion. QUIT cannot undo it.
	_ = client.Quit()
	return nil
}
