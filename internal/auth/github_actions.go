package auth

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	josejson "github.com/go-jose/go-jose/v4/json"
	"github.com/golang-jwt/jwt/v5"
)

const (
	GitHubActionsTokenPrefix = "sb_oidc_"
	actionsIssuer            = "https://token.actions.githubusercontent.com"
)

var (
	ErrGitHubKeysUnavailable = errors.New("GitHub signing keys unavailable")
	errInvalidSubject        = errors.New("invalid GitHub ID token")
	hostnameLabel            = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
)

type GitHubActionsVerifier struct {
	audience string
	now      func() time.Time
	client   *http.Client
	cache    actionsKeyCache
}

// NewGitHubActionsVerifier binds both token exchange and bearer use to the
// configured origin. The first verification fetches the signing keys.
func NewGitHubActionsVerifier(baseURL string, transport http.RoundTripper) (*GitHubActionsVerifier, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme != "https" || u.User != nil ||
		strings.ContainsAny(baseURL, "?#%") || (u.Path != "" && u.Path != "/") || u.Host == "" {
		return nil, errors.New("SERVER_BASE_URL must be an HTTPS origin")
	}
	host, ok := actionsHost(u)
	if !ok {
		return nil, errors.New("SERVER_BASE_URL must have a valid HTTPS host and port")
	}
	return &GitHubActionsVerifier{
		audience: "https://" + host + "/auth",
		now:      time.Now,
		client: &http.Client{
			Timeout:       5 * time.Second,
			Transport:     transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// Dart Uri lowercases hostnames and omits the default HTTPS port when
// serializing the auth service URI for GitHub's audience parameter.
func actionsHost(u *url.URL) (string, bool) {
	host := strings.ToLower(u.Hostname())
	if strings.HasPrefix(u.Host, "[") || strings.Contains(host, ":") {
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.Is6() || !strings.HasPrefix(u.Host, "[") {
			return "", false
		}
		host = "[" + host + "]"
	} else {
		if len(host) > 253 {
			return "", false
		}
		for label := range strings.SplitSeq(host, ".") {
			if !hostnameLabel.MatchString(label) {
				return "", false
			}
		}
	}
	if strings.HasSuffix(u.Host, ":") {
		return "", false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return "", false
		}
		if n != 443 {
			host += ":" + strconv.FormatUint(n, 10)
		}
	}
	return host, true
}

func (v *GitHubActionsVerifier) Audience() string {
	if v == nil {
		return ""
	}
	return v.audience
}

// GitHubActionsSubject contains only signed fields used by trust rules.
type GitHubActionsSubject struct {
	Repository, Owner, JobWorkflowRef, Environment, Ref string
	OwnerID                                             int64
	ReplayHash                                          string
	ExpiresAt                                           time.Time
}

type actionsClaims struct{ jwt.MapClaims }

func (c *actionsClaims) UnmarshalJSON(data []byte) error {
	// JOSE's JSON decoder rejects duplicate members. A map also distinguishes
	// an absent optional claim from an explicit null or the wrong type.
	if !utf8.Valid(data) {
		return errInvalidSubject
	}
	return josejson.Unmarshal(data, &c.MapClaims)
}

func validActionsText(s string, maxBytes int) bool {
	return s != "" && len(s) <= maxBytes && strings.TrimSpace(s) == s &&
		!strings.ContainsRune(s, utf8.RuneError) && strings.IndexFunc(s, unicode.IsControl) == -1
}

func (v *GitHubActionsVerifier) Verify(ctx context.Context, raw string) (*GitHubActionsSubject, error) {
	if v.Audience() == "" || len(raw) > MaxTokenLength || strings.ContainsAny(raw, "\r\n") {
		return nil, errInvalidSubject
	}
	first, _, _ := strings.Cut(raw, ".")
	header, err := base64.RawURLEncoding.Strict().DecodeString(first)
	if err != nil || !utf8.Valid(header) || josejson.Unmarshal(header, &struct{}{}) != nil {
		return nil, errInvalidSubject
	}
	var claims actionsClaims
	_, err = jwt.ParseWithClaims(raw, &claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if !validActionsText(kid, 256) || t.Header["crit"] != nil {
			return nil, errInvalidSubject
		}
		if typ, exists := t.Header["typ"]; exists {
			typStr, ok := typ.(string)
			if !ok || !strings.EqualFold(typStr, "JWT") {
				return nil, errInvalidSubject
			}
		}
		return v.signingKey(ctx, kid)
	}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithStrictDecoding(), jwt.WithTimeFunc(v.now),
		jwt.WithIssuer(actionsIssuer), jwt.WithAudience(v.audience), jwt.WithExpirationRequired(), jwt.WithIssuedAt())
	if errors.Is(err, ErrGitHubKeysUnavailable) {
		return nil, ErrGitHubKeysUnavailable
	}
	if err != nil {
		return nil, errInvalidSubject
	}
	return claims.subject()
}

func (c actionsClaims) subject() (*GitHubActionsSubject, error) {
	aud, err := c.GetAudience()
	if err != nil || len(aud) != 1 {
		return nil, errInvalidSubject
	}
	// GitHub issues integer Unix seconds. Require all three even though
	// JWT permits omitted iat and nbf. GitHub can backdate nbf.
	for _, name := range []string{"exp", "iat", "nbf"} {
		n, ok := c.MapClaims[name].(float64)
		if !ok || n <= 0 || n != float64(int64(n)) {
			return nil, errInvalidSubject
		}
	}
	exp, _ := c.GetExpirationTime()
	iat, _ := c.GetIssuedAt()
	if !exp.After(iat.Time) || exp.Sub(iat.Time) > 15*time.Minute {
		return nil, errInvalidSubject
	}
	field := func(name string) string {
		s, _ := c.MapClaims[name].(string)
		return s
	}
	for name, limit := range map[string]int{
		"sub": 2048, "jti": 256, "repository": 140, "repository_owner_id": 19,
		"job_workflow_ref": 2048, "ref": 1024, "repository_owner": 39, "environment": 1024,
	} {
		if _, exists := c.MapClaims[name]; !exists && (name == "repository_owner" || name == "environment") {
			continue
		}
		if !validActionsText(field(name), limit) {
			return nil, errInvalidSubject
		}
	}
	ownerIDRaw := field("repository_owner_id")
	id, err := strconv.ParseUint(ownerIDRaw, 10, 63)
	if err != nil || id == 0 || strconv.FormatUint(id, 10) != ownerIDRaw {
		return nil, errInvalidSubject
	}
	return &GitHubActionsSubject{
		Repository: field("repository"), Owner: field("repository_owner"), OwnerID: int64(id),
		JobWorkflowRef: field("job_workflow_ref"), Environment: field("environment"), Ref: field("ref"),
		ReplayHash: TokenHash(actionsIssuer + "\x00" + field("jti")), ExpiresAt: exp.Time,
	}, nil
}
