package auth

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

// MaxTokenLength bounds untrusted JWT input before parsing. Server-issued tokens
// contain only identity and standard claims and are normally under 1 KiB; 8 KiB
// leaves ample room while bounding decoding, signature, and JSON parsing work.
const MaxTokenLength = 8 * 1024

// Service handles JWT token creation and validation.
type Service struct {
	jwtSecret     []byte
	sessionSecret []byte
	tokenDuration time.Duration
}

// Claims represents the JWT claims.
type Claims struct {
	jwt.RegisteredClaims
	UserID         int    `json:"user_id"`
	Email          string `json:"email"`
	Aud            string `json:"aud"`
	SessionID      string `json:"sid,omitempty"`
	Origin         string `json:"-"`
	PresentedAsKey bool   `json:"-"`
}

// IsConsole relies on server-side session state, never a client-provided origin.
func (c *Claims) IsConsole() bool {
	return c != nil && c.SessionID != "" && c.Origin == "console" && !c.PresentedAsKey
}

// NewService creates a new auth service.
func NewService(jwtSecret string, tokenDuration time.Duration) *Service {
	// Pre-session servers cannot check revocation. A rollback must fail closed.
	sessionSecret, err := hkdf.Key(sha256.New, []byte(jwtSecret), nil, "shorebird-server/session-jwt/v1", sha256.Size)
	if err != nil {
		panic(err) // The output size is fixed at one SHA-256 block.
	}
	return &Service{
		sessionSecret: sessionSecret,
		jwtSecret:     []byte(jwtSecret),
		tokenDuration: tokenDuration,
	}
}

// TokenDuration returns the lifetime advertised to OAuth clients.
func (s *Service) TokenDuration() time.Duration { return s.tokenDuration }

// GenerateToken creates a new JWT for the given user.
func (s *Service) GenerateToken(userID int, email string) (string, error) {
	return s.signToken(userID, email, "", s.jwtSecret)
}

// GenerateSessionToken binds an access token to a revocable login.
func (s *Service) GenerateSessionToken(userID int, email, sid string) (string, error) {
	if sid == "" {
		return "", jwt.ErrTokenMalformed
	}
	return s.signToken(userID, email, sid, s.sessionSecret)
}

func (s *Service) signToken(userID int, email, sid string, key []byte) (string, error) {
	if s == nil || len(key) == 0 {
		return "", jwt.ErrSignatureInvalid
	}
	now := time.Now()
	claims := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "shorebird-auth",
			Subject:   email,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(s.tokenDuration)),
			ID:        generateID(),
		},
		UserID:    userID,
		SessionID: sid,
		Email:     email,
		Aud:       "shorebird",
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	token.Header["kid"] = "shorebird-self-hosted"
	return token.SignedString(key)
}

// ValidateToken parses and validates a JWT token string.
func (s *Service) ValidateToken(tokenStr string) (*Claims, error) {
	if s == nil || len(s.jwtSecret) == 0 {
		return nil, jwt.ErrSignatureInvalid
	}
	if len(tokenStr) > MaxTokenLength || strings.ContainsAny(tokenStr, "\r\n") {
		return nil, jwt.ErrTokenMalformed
	}

	token, err := jwt.ParseWithClaims(tokenStr, &Claims{}, func(t *jwt.Token) (interface{}, error) {
		if t.Claims.(*Claims).SessionID != "" {
			return s.sessionSecret, nil
		}
		return s.jwtSecret, nil
	}, jwt.WithValidMethods([]string{"HS256"}), jwt.WithStrictDecoding(), jwt.WithIssuer("shorebird-auth"), jwt.WithExpirationRequired(), jwt.WithIssuedAt())
	if err != nil {
		return nil, err
	}

	claims, ok := token.Claims.(*Claims)
	if !ok || !token.Valid {
		return nil, jwt.ErrSignatureInvalid
	}
	if claims.Aud != "shorebird" {
		return nil, jwt.ErrTokenInvalidClaims
	}

	return claims, nil
}

// ParseBearer returns either signed claims or a digest for opaque key lookup.
// Older clients also sent signed JWTs with the API key prefix.
func (s *Service) ParseBearer(header string) (*Claims, string, error) {
	if len(header) > MaxTokenLength+len("Bearer sb_api_") || strings.ContainsAny(header, "\r\n") {
		return nil, "", jwt.ErrTokenMalformed
	}
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return nil, "", jwt.ErrTokenMalformed
	}
	token, wrapped := strings.CutPrefix(parts[1], "sb_api_")
	if wrapped && len(token) == 64 {
		if _, err := hex.DecodeString(token); err == nil {
			return nil, TokenHash(parts[1]), nil
		}
	}
	if strings.Count(token, ".") != 2 {
		return nil, "", jwt.ErrTokenMalformed
	}
	claims, err := s.ValidateToken(token)
	if err != nil {
		return nil, "", err
	}
	claims.PresentedAsKey = wrapped
	return claims, "", nil
}

// TokenHash hashes the entire credential, including any prefix.
func TokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// GenerateRefreshToken creates a random refresh token.
func GenerateRefreshToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// HashPassword creates a bcrypt hash of the password.
func HashPassword(password string) (string, error) {
	bytes, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	return string(bytes), err
}

// CheckPassword compares a password against its hash.
func CheckPassword(hash, password string) error {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
}

func generateID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}
