package email_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/shorebird-server/internal/email"
	"github.com/shorebird-server/internal/email/mailtest"
)

type settingsStore struct {
	value string
	err   error
}

func (s *settingsStore) GetSetting(_ context.Context, key string) (string, error) {
	if s.err != nil {
		return "", s.err
	}
	if key != email.SettingKey || s.value == "" {
		return "", sql.ErrNoRows
	}
	return s.value, nil
}

func (s *settingsStore) SetSetting(_ context.Context, key, value string) error {
	if key != email.SettingKey {
		return errors.New("wrong key")
	}
	s.value = value
	return nil
}

func TestSMTPManagedSettings(t *testing.T) {
	ctx := t.Context()
	s := mailtest.New(t)
	cfg := s.Config
	cfg.Username = "smtp-user"
	cfg.Password = "smtp-password"
	store := new(settingsStore)
	key := bytes.Repeat([]byte{1}, 32)
	environment := email.Config{Host: "fallback.example.test", RootCAs: cfg.RootCAs}
	envOnly := email.NewManagedMailer(environment, store, nil)
	if v := envOnly.Settings(ctx); !v.Configured || v.Editable || v.Port != 587 || v.TLSMode != "starttls" {
		t.Fatal("environment-only SMTP should be read-only and use STARTTLS")
	}
	if envOnly.Save(ctx, cfg) != email.ErrNotEditable {
		t.Fatal("saved without a key")
	}
	m := email.NewManagedMailer(environment, store, key)
	if err := m.Save(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	sealed, err := base64.StdEncoding.DecodeString(store.value)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{cfg.Host, cfg.Username, cfg.Password, cfg.From} {
		if bytes.Contains(sealed, []byte(s)) {
			t.Fatal("SMTP field stored in plaintext")
		}
	}
	if envOnly.Configured(ctx) || email.NewManagedMailer(environment, store, make([]byte, 32)).Configured(ctx) {
		t.Fatal("used environment despite an unreadable override")
	}
	m = email.NewManagedMailer(environment, store, key)
	view := m.Settings(ctx)
	data, _ := json.Marshal(view)
	if !view.Configured || !view.Editable || !view.PasswordSet || view.Host != cfg.Host || bytes.Contains(data, []byte(cfg.Password)) || bytes.Contains(data, []byte(`"password":`)) {
		t.Fatal("redacted settings did not survive reload")
	}
	cfg.Password = ""
	cfg.From = "changed@example.test"
	if err := m.Save(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if err := m.Send("recipient@example.test", "Hello", "body"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(<-s.Messages, cfg.From) {
		t.Fatal("sender did not change")
	}
	for _, mutate := range []func(*email.Config){
		func(c *email.Config) { c.Host = "elsewhere.test" }, func(c *email.Config) { c.Username = "other" },
		func(c *email.Config) { c.Port = "123" }, func(c *email.Config) { c.TLSMode = "tls" },
	} {
		change := cfg
		mutate(&change)
		if m.Save(ctx, change) != email.ErrPasswordRequired {
			t.Fatal("allowed credential reuse for changed destination")
		}
	}
	sealed[len(sealed)-1] ^= 1
	store.value = base64.StdEncoding.EncodeToString(sealed)
	if m.Configured(ctx) || m.Settings(ctx).Host != "" || m.Save(ctx, cfg) != email.ErrPasswordRequired {
		t.Fatal("corrupt override allowed fallback or credential reuse")
	}
	store.err = errors.New("read failed")
	if m.Configured(ctx) {
		t.Fatal("settings error allowed fallback")
	}
}

func TestSMTPTransport(t *testing.T) {
	for _, mode := range []string{"tls", "starttls"} {
		t.Run(mode, func(t *testing.T) {
			s := mailtest.NewWithMode(t, mode)
			cfg := s.Config
			cfg.Username = "smtp-user"
			cfg.Password = "smtp-password"
			if err := email.NewMailer(cfg).Send(" To@example.test ", "Test", "private test body"); err != nil {
				t.Fatal(err)
			}
			if msg := <-s.Messages; !strings.Contains(msg, "private test body") || !strings.Contains(msg, "To: To@example.test") {
				t.Fatal("missing message")
			}
			cfg.Password = "test-secret"
			if err := email.NewMailer(cfg).Send("to@example.test", "Test", "body"); err != email.ErrDelivery {
				t.Fatal("server error was not sanitized")
			}
			cfg.RootCAs = x509.NewCertPool()
			cfg.Password = "smtp-password"
			if err := email.NewMailer(cfg).Send("to@example.test", "Test", "body"); err != email.ErrDelivery {
				t.Fatal("untrusted certificate accepted")
			}
			if len(s.Messages) != 0 {
				t.Fatal("unexpected message")
			}
		})
	}
	s := mailtest.NewWithMode(t, "plain")
	cfg := s.Config
	cfg.TLSMode = "starttls"
	if err := email.NewMailer(cfg).Send("to@example.test", "Test", "body"); err != email.ErrDelivery || len(s.Messages) != 0 {
		t.Fatal("SMTP downgraded to plaintext")
	}
	if email.NewMailer(email.Config{Host: "server.test", Port: "465"}).Settings(t.Context()).TLSMode != "tls" {
		t.Fatal("465 must default to implicit TLS")
	}
}

func TestSMTPDeadline(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	m := email.NewMailer(email.Config{Host: host, Port: port})
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := m.SendContext(ctx, "to@example.test", "Test", "body"); err != email.ErrDelivery || time.Since(start) > 2*time.Second {
		t.Fatal("stalled SMTP greeting did not honor context deadline")
	}
}

func TestSMTPValidationAndDisabledMail(t *testing.T) {
	var logs bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(old)
	for _, m := range []*email.Mailer{nil, email.NewMailer(email.Config{})} {
		if m.Configured(t.Context()) || m.Send("to@example.test", "Verification", "private test body") != email.ErrNotConfigured {
			t.Fatal("unconfigured mail succeeded")
		}
	}
	if logs.Len() != 0 {
		t.Fatal("disabled mail emitted logs")
	}
	for _, address := range []string{"a@example.test\n", "foo\r\nBcc: bad@example.test", "Name <a@example.test>", "wrong", "a@foo,b@bar"} {
		if _, ok := email.NormalizeAddress(address); ok {
			t.Fatal("accepted invalid address")
		}
	}
	m := email.NewMailer(email.Config{Host: "smtp.example.test"})
	if m.Send("to@example.test", "Header\r\nBcc: bad@example.test", "body") != email.ErrInvalidMessage {
		t.Fatal("accepted header injection")
	}
	for _, cfg := range []email.Config{
		{Host: "test", Port: "0"}, {Host: "test", Port: "65536"}, {Host: "test:587"}, {Host: "test", Username: "a"}, {Host: "test", Password: "p"}, {Host: "test", TLSMode: "none"}, {Host: "test", From: "a@b\r\nBcc: b@c"},
	} {
		if email.NewMailer(cfg).Configured(t.Context()) {
			t.Fatal("accepted invalid SMTP configuration")
		}
	}
}
