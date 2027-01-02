package email

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"strings"
	"unicode"
)

const SettingKey = "smtp_config"

var (
	ErrNotEditable      = errors.New("SMTP settings require a master key")
	ErrInvalidConfig    = errors.New("invalid SMTP settings")
	ErrPasswordRequired = errors.New("enter the SMTP password for this server and username")
	ErrSettings         = errors.New("SMTP settings unavailable")
)

type SettingsStore interface {
	GetSetting(ctx context.Context, key string) (string, error)
	SetSetting(ctx context.Context, key, value string) error
}

type Config struct {
	Host     string
	Port     string
	Username string
	Password string
	From     string
	TLSMode  string
	RootCAs  *x509.CertPool `json:"-"`
}

// Settings is the public view. Passwords are never returned to the console.
type Settings struct {
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Username    string `json:"username"`
	From        string `json:"from"`
	TLSMode     string `json:"tls_mode"`
	PasswordSet bool   `json:"password_set"`
	Configured  bool   `json:"configured"`
	Editable    bool   `json:"editable"`
}

type Mailer struct {
	cfg   Config
	store SettingsStore
	box   cipher.AEAD
}

func NewMailer(cfg Config) *Mailer {
	return NewManagedMailer(cfg, nil, nil)
}

func NewManagedMailer(cfg Config, store SettingsStore, key []byte) *Mailer {
	if cfg.Port == "" {
		cfg.Port = "587"
	}
	if cfg.From == "" {
		cfg.From = "shorebird@localhost"
	}
	if cfg.TLSMode == "" {
		cfg.TLSMode = "starttls"
		if cfg.Port == "465" {
			cfg.TLSMode = "tls"
		}
	}
	m := &Mailer{cfg: cfg, store: store}
	if len(key) == 32 {
		block, _ := aes.NewCipher(key)
		m.box, _ = cipher.NewGCMWithRandomNonce(block)
	}
	return m
}

func (cfg Config) valid() bool {
	port, err := strconv.Atoi(cfg.Port)
	if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != cfg.Port ||
		(cfg.TLSMode != "tls" && cfg.TLSMode != "starttls") || !validHost(cfg.Host) {
		return false
	}
	if (cfg.Username == "") != (cfg.Password == "") || strings.IndexFunc(cfg.Username, unicode.IsControl) >= 0 ||
		strings.ContainsRune(cfg.Password, 0) || strings.TrimSpace(cfg.Username) != cfg.Username {
		return false
	}
	_, ok := NormalizeAddress(cfg.From)
	return ok && strings.TrimSpace(cfg.From) == cfg.From
}

func validHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// Only an absent row permits the environment fallback. A missing key, failed
// read or unreadable override must not reroute account mail to another server.
func (m *Mailer) load(ctx context.Context) (Config, error) {
	if m == nil {
		return Config{}, ErrNotConfigured
	}
	if m.store == nil {
		return m.cfg, nil
	}
	value, err := m.store.GetSetting(ctx, SettingKey)
	if errors.Is(err, sql.ErrNoRows) {
		return m.cfg, nil
	}
	if err != nil || m.box == nil {
		return Config{}, ErrSettings
	}
	sealed, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return Config{}, ErrSettings
	}
	data, err := m.box.Open(nil, nil, sealed, []byte(SettingKey))
	var cfg Config
	if err != nil || json.Unmarshal(data, &cfg) != nil || !cfg.valid() {
		return Config{}, ErrSettings
	}
	return cfg, nil
}

func (m *Mailer) editable() bool {
	return m != nil && m.store != nil && m.box != nil
}

func (m *Mailer) Configured(ctx context.Context) bool {
	cfg, err := m.load(ctx)
	return err == nil && cfg.valid()
}

func (m *Mailer) Settings(ctx context.Context) Settings {
	cfg, err := m.load(ctx)
	if err != nil {
		return Settings{Port: 587, TLSMode: "starttls", Editable: m.editable()}
	}
	port, _ := strconv.Atoi(cfg.Port)
	return Settings{Host: cfg.Host, Port: port, Username: cfg.Username, From: cfg.From,
		TLSMode: cfg.TLSMode, PasswordSet: cfg.Password != "", Configured: cfg.valid(), Editable: m.editable()}
}

func (m *Mailer) Save(ctx context.Context, cfg Config) error {
	if !m.editable() {
		return ErrNotEditable
	}
	if cfg.Username != "" && cfg.Password == "" {
		old, err := m.load(ctx)
		if err != nil || old.Password == "" || old.Host != cfg.Host || old.Port != cfg.Port ||
			old.Username != cfg.Username || old.TLSMode != cfg.TLSMode {
			return ErrPasswordRequired
		}
		cfg.Password = old.Password
	}
	if !cfg.valid() {
		return ErrInvalidConfig
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return ErrInvalidConfig
	}
	sealed := m.box.Seal(nil, nil, data, []byte(SettingKey))
	if err := m.store.SetSetting(ctx, SettingKey, base64.StdEncoding.EncodeToString(sealed)); err != nil {
		return ErrSettings
	}
	return nil
}
