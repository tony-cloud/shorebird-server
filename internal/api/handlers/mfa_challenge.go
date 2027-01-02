package handlers

import (
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"math/big"
	"net/http"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/shorebird-server/internal/db"
)

const (
	signIn            = "sign-in"
	enrollEmail       = "enroll-email"
	enrollPasskey     = "enroll-passkey"
	changeEmail       = "change-email"
	ssoState          = "sso"
	challengeLifetime = 5 * time.Minute
	maxChallenges     = 4096
)

// The browser receives only an opaque handle. A server restart cancels unfinished ceremonies.
type pendingChallenge struct {
	mu                     sync.Mutex
	intent, sessionID      string
	userID                 int
	email, passwordBinding string
	newEmail               string
	version                int64
	expires                time.Time
	attempts               int
	target                 loginTarget
	otpHash                string
	webauthn               *webauthn.SessionData
}

type challengeStore struct {
	mu       sync.Mutex
	pending  map[string]*pendingChallenge
	lastSent map[mailBucket]time.Time
}

// A code for a proposed address must not block sign-in at the verified address.
type mailBucket struct {
	userID   int
	changing bool
}

func (s *challengeStore) add(w http.ResponseWriter, c *pendingChallenge) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.pending == nil {
		s.pending = make(map[string]*pendingChallenge)
	}
	for id, existing := range s.pending {
		if !now.Before(existing.expires) {
			delete(s.pending, id)
		}
	}
	if len(s.pending) >= maxChallenges {
		respondError(w, http.StatusTooManyRequests, "Too many pending requests. Try again in a few minutes.", nil)
		return ""
	}
	id := generateURLToken()
	c.expires = now.Add(challengeLifetime)
	s.pending[id] = c
	return id
}

// TryLock serializes attempts on one challenge without blocking unrelated users during mail delivery.
func (s *challengeStore) acquire(id, intent, session string, attempt bool) *pendingChallenge {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.pending[id]
	if c == nil || c.intent != intent || c.sessionID != session || !c.mu.TryLock() {
		return nil
	}
	if !time.Now().Before(c.expires) || c.attempts >= 5 {
		delete(s.pending, id)
		c.mu.Unlock()
		return nil
	}
	if attempt {
		c.attempts++
	}
	return c
}

func (s *challengeStore) release(id string, c *pendingChallenge, consume bool) {
	s.mu.Lock()
	if consume || c.attempts >= 5 {
		delete(s.pending, id)
	}
	c.mu.Unlock()
	s.mu.Unlock()
}

func (s *challengeStore) allowMail(key mailBucket) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.lastSent == nil {
		s.lastSent = make(map[mailBucket]time.Time)
	}
	for uid, sent := range s.lastSent {
		if now.Sub(sent) >= time.Minute {
			delete(s.lastSent, uid)
		}
	}
	if _, ok := s.lastSent[key]; ok || len(s.lastSent) >= maxChallenges {
		return false
	}
	s.lastSent[key] = now
	return true
}

func newChallenge(user *db.UserRow, version int64, intent, session string) *pendingChallenge {
	return &pendingChallenge{userID: user.ID, email: user.Email, passwordBinding: hashToken(user.PasswordHash),
		version: version, intent: intent, sessionID: session}
}

func (c *pendingChallenge) matches(user *db.UserRow, state *factors) bool {
	return user.ID == c.userID && user.EmailVerified && user.Email == c.email &&
		c.passwordBinding == hashToken(user.PasswordHash) && state.Version == c.version
}

func (c *pendingChallenge) destination() string {
	if c.intent == changeEmail {
		return c.newEmail
	}
	return c.email
}

func (h *AuthHandler) startEmailChallenge(w http.ResponseWriter, r *http.Request, c *pendingChallenge) {
	id := h.challenges.add(w, c)
	if id == "" {
		return
	}
	c.mu.Lock()
	sent := h.sendOTP(w, r, id, c)
	h.challenges.release(id, c, !sent)
	if sent {
		respondJSON(w, http.StatusOK, map[string]string{"challenge": id, "email": c.destination()})
	}
}

func (h *AuthHandler) sendOTP(w http.ResponseWriter, r *http.Request, id string, c *pendingChallenge) bool {
	if !h.Mailer.Configured(r.Context()) {
		respondError(w, http.StatusServiceUnavailable, "Email delivery is unavailable. Contact the administrator.", nil)
		return false
	}
	if !h.challenges.allowMail(mailBucket{userID: c.userID, changing: c.intent == changeEmail}) {
		respondError(w, http.StatusTooManyRequests, "Wait one minute before requesting another code.", nil)
		return false
	}
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		sessionFailure(w)
		return false
	}
	code := fmt.Sprintf("%06d", n)
	c.otpHash = ""
	if h.Mailer.SendContext(r.Context(), c.destination(), "Your Shorebird verification code",
		"Your verification code is "+code+". It expires when this request expires, within 5 minutes. Do not share this code.") != nil {
		respondError(w, http.StatusBadGateway, "Could not send the verification code. Try again later.", nil)
		return false
	}
	c.otpHash = hashToken(id + ":" + code)
	return true
}

func (c *pendingChallenge) checkOTP(id, code string) bool {
	return len(code) == 6 && c.otpHash != "" && subtle.ConstantTimeCompare([]byte(c.otpHash), []byte(hashToken(id+":"+code))) == 1
}
