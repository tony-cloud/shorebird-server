package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
)

func TestServiceJWTSecurityInvariants(t *testing.T) {
	const secret = "super-secret-signing-key"
	svc := NewService(secret, time.Hour)
	now := time.Now()

	// Empty secret and nil service must fail closed.
	emptySvc := NewService("", time.Hour)
	if _, err := emptySvc.GenerateToken(1, "u@example.test"); err == nil {
		t.Fatal("empty secret generated token")
	}
	unsignedWithEmpty, err := jwt.NewWithClaims(jwt.SigningMethodHS256, Claims{
		RegisteredClaims: jwt.RegisteredClaims{Issuer: "shorebird-auth", ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour))},
		UserID:           1,
		Email:            "u@example.test",
		Aud:              "shorebird",
	}).SignedString([]byte(""))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := emptySvc.ValidateToken(unsignedWithEmpty); err == nil {
		t.Fatal("empty secret accepted token")
	}
	if _, err := (*Service)(nil).ValidateToken(unsignedWithEmpty); err == nil {
		t.Fatal("nil service accepted token")
	}

	// Algorithm confusion: alg=none, HS384, HS512, RS256.
	baseClaims := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "shorebird-auth",
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
		},
		UserID: 7,
		Email:  "u@example.test",
		Aud:    "shorebird",
	}
	noneTok, err := jwt.NewWithClaims(jwt.SigningMethodNone, baseClaims).SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatal(err)
	}
	hs384Tok, _ := jwt.NewWithClaims(jwt.SigningMethodHS384, baseClaims).SignedString([]byte(secret))
	hs512Tok, _ := jwt.NewWithClaims(jwt.SigningMethodHS512, baseClaims).SignedString([]byte(secret))
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rs256Tok, _ := jwt.NewWithClaims(jwt.SigningMethodRS256, baseClaims).SignedString(rsaKey)

	for name, tok := range map[string]string{
		"alg=none":  noneTok,
		"alg=HS384": hs384Tok,
		"alg=HS512": hs512Tok,
		"alg=RS256": rs256Tok,
	} {
		if claims, err := svc.ValidateToken(tok); err == nil || claims != nil {
			t.Errorf("%s accepted: claims=%+v", name, claims)
		}
	}

	// Claim validation: missing exp, expired exp, future nbf, future iat, wrong iss, wrong/missing aud.
	sign := func(c Claims) string {
		s, err := jwt.NewWithClaims(jwt.SigningMethodHS256, c).SignedString([]byte(secret))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	badClaimCases := map[string]Claims{
		"missing exp": {
			RegisteredClaims: jwt.RegisteredClaims{Issuer: "shorebird-auth", IssuedAt: jwt.NewNumericDate(now)},
			UserID:           1, Email: "u@example.test", Aud: "shorebird",
		},
		"expired": {
			RegisteredClaims: jwt.RegisteredClaims{Issuer: "shorebird-auth", ExpiresAt: jwt.NewNumericDate(now.Add(-time.Minute))},
			UserID:           1, Email: "u@example.test", Aud: "shorebird",
		},
		"future nbf": {
			RegisteredClaims: jwt.RegisteredClaims{Issuer: "shorebird-auth", NotBefore: jwt.NewNumericDate(now.Add(5 * time.Minute)), ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour))},
			UserID:           1, Email: "u@example.test", Aud: "shorebird",
		},
		"future iat": {
			RegisteredClaims: jwt.RegisteredClaims{Issuer: "shorebird-auth", IssuedAt: jwt.NewNumericDate(now.Add(5 * time.Minute)), ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour))},
			UserID:           1, Email: "u@example.test", Aud: "shorebird",
		},
		"wrong iss": {
			RegisteredClaims: jwt.RegisteredClaims{Issuer: "other-issuer", ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour))},
			UserID:           1, Email: "u@example.test", Aud: "shorebird",
		},
		"wrong aud": {
			RegisteredClaims: jwt.RegisteredClaims{Issuer: "shorebird-auth", ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour))},
			UserID:           1, Email: "u@example.test", Aud: "other-aud",
		},
		"missing aud": {
			RegisteredClaims: jwt.RegisteredClaims{Issuer: "shorebird-auth", ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour))},
			UserID:           1, Email: "u@example.test", Aud: "",
		},
	}
	for name, c := range badClaimCases {
		if claims, err := svc.ValidateToken(sign(c)); err == nil || claims != nil {
			t.Errorf("%s accepted: claims=%+v", name, claims)
		}
	}

	// ParseBearer must reject CR/LF, wrong scheme, and prevent forged IsConsole.
	sessionTok, err := svc.GenerateSessionToken(9, "u@example.test", "sid-123")
	if err != nil {
		t.Fatal(err)
	}
	for _, badHeader := range []string{
		"Bearer\n" + sessionTok,
		"Bearer\r" + sessionTok,
		"Basic " + sessionTok,
		"Bearer " + sessionTok + " extra",
		"Bearer sb_api_" + strings.Repeat("a", 63),
	} {
		if c, h, err := svc.ParseBearer(badHeader); err == nil || c != nil || h != "" {
			t.Errorf("ParseBearer accepted %q: claims=%+v hash=%q", badHeader, c, h)
		}
	}
	claims, keyHash, err := svc.ParseBearer("Bearer sb_api_" + sessionTok)
	if err != nil || keyHash != "" || !claims.PresentedAsKey || claims.IsConsole() {
		t.Fatalf("wrapped session JWT unexpected result: claims=%+v hash=%q err=%v", claims, keyHash, err)
	}
	claims.Origin = "console"
	if claims.IsConsole() {
		t.Fatal("PresentedAsKey token must never satisfy IsConsole()")
	}
}

func TestGitHubActionsOIDCSecurityInvariants(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwksBody, err := json.Marshal(jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{{Key: &rsaKey.PublicKey, KeyID: "kid-1", Algorithm: "RS256", Use: "sig"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	v, err := NewGitHubActionsVerifier("https://ci.example", keyTransport(func(*http.Request) (*http.Response, error) {
		return keyResponse(string(jwksBody)), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	v.now = func() time.Time { return now }

	validClaims := func() jwt.MapClaims {
		return jwt.MapClaims{
			"iss":                 actionsIssuer,
			"aud":                 "https://ci.example/auth",
			"iat":                 now.Unix(),
			"nbf":                 now.Add(-time.Minute).Unix(),
			"exp":                 now.Add(5 * time.Minute).Unix(),
			"sub":                 "repo:org/app:ref:refs/heads/main",
			"jti":                 "secret-jti-value",
			"repository":          "org/app",
			"repository_owner":    "org",
			"repository_owner_id": "42",
			"job_workflow_ref":    "org/app/.github/workflows/ci.yml@refs/heads/main",
			"ref":                 "refs/heads/main",
			"environment":         "prod",
		}
	}
	signRS256 := func(claims jwt.MapClaims, headerMut func(map[string]any)) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = "kid-1"
		if headerMut != nil {
			headerMut(tok.Header)
		}
		raw, err := tok.SignedString(rsaKey)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	// Baseline valid token must pass.
	subj, err := v.Verify(t.Context(), signRS256(validClaims(), nil))
	if err != nil || subj.OwnerID != 42 || subj.Repository != "org/app" {
		t.Fatalf("valid OIDC token rejected: subj=%+v err=%v", subj, err)
	}

	// Algorithm confusion: HS256 using public key bytes or secret, none, RS512.
	hsTok, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, validClaims()).SignedString([]byte("secret"))
	noneTok, _ := jwt.NewWithClaims(jwt.SigningMethodNone, validClaims()).SignedString(jwt.UnsafeAllowNoneSignatureType)
	rs512Tok := jwt.NewWithClaims(jwt.SigningMethodRS512, validClaims())
	rs512Tok.Header["kid"] = "kid-1"
	rs512Raw, _ := rs512Tok.SignedString(rsaKey)

	// Duplicate JSON key in header and payload (signed manually with RS256).
	dupHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","alg":"RS256","kid":"kid-1"}`))
	validParts := strings.Split(signRS256(validClaims(), nil), ".")
	dupHeaderTok := dupHeader + "." + validParts[1] + "." + validParts[2]

	cases := map[string]string{
		"alg=HS256":             hsTok,
		"alg=none":              noneTok,
		"alg=RS512":             rs512Raw,
		"duplicate header key":  dupHeaderTok,
		"crit header present":   signRS256(validClaims(), func(h map[string]any) { h["crit"] = []string{"exp"} }),
		"non-JWT typ header":    signRS256(validClaims(), func(h map[string]any) { h["typ"] = "at+jwt" }),
		"non-string typ header": signRS256(validClaims(), func(h map[string]any) { h["typ"] = 123 }),
		"leading zero owner_id": func() string {
			c := validClaims()
			c["repository_owner_id"] = "0042"
			return signRS256(c, nil)
		}(),
		"expired": func() string {
			c := validClaims()
			c["exp"] = now.Add(-time.Second).Unix()
			return signRS256(c, nil)
		}(),
		"future nbf": func() string {
			c := validClaims()
			c["nbf"] = now.Add(time.Second).Unix()
			return signRS256(c, nil)
		}(),
		"future iat": func() string {
			c := validClaims()
			c["iat"] = now.Add(time.Second).Unix()
			return signRS256(c, nil)
		}(),
		"lifetime over 15m": func() string {
			c := validClaims()
			c["exp"] = now.Add(16 * time.Minute).Unix()
			return signRS256(c, nil)
		}(),
		"exp equals iat": func() string {
			c := validClaims()
			c["exp"] = c["iat"]
			return signRS256(c, nil)
		}(),
		"wrong issuer": func() string {
			c := validClaims()
			c["iss"] = "https://evil.example"
			return signRS256(c, nil)
		}(),
		"wrong audience": func() string {
			c := validClaims()
			c["aud"] = "https://other.example/auth"
			return signRS256(c, nil)
		}(),
		"multi audience": func() string {
			c := validClaims()
			c["aud"] = []string{"https://ci.example/auth", "https://other.example/auth"}
			return signRS256(c, nil)
		}(),
		"control char in sub": func() string {
			c := validClaims()
			c["sub"] = "repo:org/app\x00evil"
			return signRS256(c, nil)
		}(),
		"fractional exp": func() string {
			c := validClaims()
			c["exp"] = float64(now.Add(5*time.Minute).Unix()) + 0.5
			return signRS256(c, nil)
		}(),
	}

	for name, raw := range cases {
		subj, err := v.Verify(t.Context(), raw)
		if err == nil || subj != nil {
			t.Errorf("%s accepted: subj=%+v", name, subj)
			continue
		}
		if strings.Contains(err.Error(), "secret-jti-value") || strings.Contains(err.Error(), "org/app") {
			t.Errorf("%s leaked claim in error: %v", name, err)
		}
	}

	// Upstream JWKS transport errors must be redacted to ErrGitHubKeysUnavailable.
	failing, err := NewGitHubActionsVerifier("https://ci.example", keyTransport(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("upstream-secret-url-and-credential")
	}))
	if err != nil {
		t.Fatal(err)
	}
	failing.now = func() time.Time { return now }
	if _, err := failing.Verify(t.Context(), signRS256(validClaims(), nil)); !errors.Is(err, ErrGitHubKeysUnavailable) || strings.Contains(err.Error(), "upstream-secret") {
		t.Fatalf("expected redacted ErrGitHubKeysUnavailable, got %v", err)
	}
}
