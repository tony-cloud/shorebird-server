package auth

import (
	"context"
	"crypto/rsa"
	"io"
	"math"
	"net/http"
	"sync"
	"time"
	"unicode/utf8"

	jose "github.com/go-jose/go-jose/v4"
	josejson "github.com/go-jose/go-jose/v4/json"
)

const actionsJWKS = actionsIssuer + "/.well-known/jwks"

type actionsKeyCache struct {
	mu                               sync.Mutex
	keys                             map[string]*rsa.PublicKey
	expires, retryAfter, rotateAfter time.Time
	refreshing                       chan struct{}
}

func (v *GitHubActionsVerifier) signingKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	c := &v.cache
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		now := v.now()
		fresh := now.Before(c.expires)
		if key := c.keys[kid]; fresh && key != nil {
			return key, nil
		}
		if now.Before(c.retryAfter) {
			return nil, ErrGitHubKeysUnavailable
		}
		if fresh && now.Before(c.rotateAfter) {
			return nil, errInvalidSubject
		}
		if done := c.refreshing; done != nil {
			c.mu.Unlock()
			select {
			case <-done:
			case <-ctx.Done():
			}
			c.mu.Lock()
			if ctx.Err() != nil {
				return nil, ErrGitHubKeysUnavailable
			}
			continue
		}

		// Coalesce misses without blocking requests for a known, fresh key.
		c.refreshing = make(chan struct{})
		c.mu.Unlock()
		keys, err := v.fetchKeys(ctx)
		c.mu.Lock()
		close(c.refreshing)
		c.refreshing = nil
		if err != nil {
			if ctx.Err() == nil {
				c.retryAfter = v.now().Add(15 * time.Second)
			}
			return nil, ErrGitHubKeysUnavailable
		}
		c.keys, c.expires = keys, v.now().Add(5*time.Minute)
		// Permit one immediate rotation after a normal cache fill. Unknown
		// IDs cannot force a second network request during the cooldown.
		if fresh || keys[kid] == nil {
			c.rotateAfter = v.now().Add(30 * time.Second)
		}
		if key := keys[kid]; key != nil {
			return key, nil
		}
		return nil, errInvalidSubject
	}
}

func (v *GitHubActionsVerifier) fetchKeys(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, actionsJWKS, nil)
	if err != nil {
		return nil, err
	}
	res, err := v.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, ErrGitHubKeysUnavailable
	}
	const maxBytes = 1 << 20
	data, err := io.ReadAll(io.LimitReader(res.Body, maxBytes+1))
	if err != nil || len(data) > maxBytes || !utf8.Valid(data) {
		return nil, ErrGitHubKeysUnavailable
	}
	var set struct {
		Keys []josejson.RawMessage `json:"keys"`
	}
	if josejson.Unmarshal(data, &set) != nil || len(set.Keys) == 0 {
		return nil, ErrGitHubKeysUnavailable
	}
	keys := make(map[string]*rsa.PublicKey, len(set.Keys))
	for _, raw := range set.Keys {
		var fields map[string]any
		if josejson.Unmarshal(raw, &fields) != nil || fields["kty"] != "RSA" {
			return nil, ErrGitHubKeysUnavailable
		}
		// Only pass public keys to the JWK decoder.
		for _, name := range []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"} {
			if _, private := fields[name]; private {
				return nil, ErrGitHubKeysUnavailable
			}
		}
		if alg, ok := fields["alg"]; ok && alg != "RS256" {
			return nil, ErrGitHubKeysUnavailable
		}
		if use, ok := fields["use"]; ok && use != "sig" {
			return nil, ErrGitHubKeysUnavailable
		}
		if ops, ok := fields["key_ops"]; ok {
			allowed, ok := ops.([]any)
			if !ok || len(allowed) != 1 || allowed[0] != "verify" {
				return nil, ErrGitHubKeysUnavailable
			}
		}
		var jwk jose.JSONWebKey
		if jwk.UnmarshalJSON(raw) != nil || !validActionsText(jwk.KeyID, 256) || keys[jwk.KeyID] != nil {
			return nil, ErrGitHubKeysUnavailable
		}
		key, ok := jwk.Key.(*rsa.PublicKey)
		if !ok || !jwk.Valid() || key.N.BitLen() < 2048 || key.N.Bit(0) == 0 ||
			key.E < 3 || key.E%2 == 0 || key.E > math.MaxInt32 {
			return nil, ErrGitHubKeysUnavailable
		}
		keys[jwk.KeyID] = key
	}
	return keys, nil
}
