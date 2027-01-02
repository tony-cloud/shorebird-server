package handlers

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/shorebird-server/internal/db"
	"github.com/shorebird-server/internal/models"
	"github.com/shorebird-server/internal/updater"
)

func TestTrustedProxySessionAndLog(t *testing.T) {
	f := newAPIFixture(t)
	const loopback = "127.0.0.1:1234"
	const client = "203.0.113.9"
	trusted := netip.MustParseAddr("127.0.0.1")
	for _, tc := range []struct {
		name   string
		proxy  netip.Addr
		peer   string
		values []string
		want   string
	}{
		{"disabled", netip.Addr{}, loopback, []string{client}, ""},
		{"other peer", trusted, "192.0.2.1:9876", []string{client}, ""},
		{"IPv4", trusted, loopback, []string{client}, client},
		{"IPv6", netip.MustParseAddr("::1"), "[::1]:1234", []string{"2001:db8:0::a"}, "2001:db8::a"},
		{"mapped", trusted, "[::ffff:127.0.0.1]:1234", []string{"::ffff:" + client}, client},
		{"missing", trusted, loopback, nil, ""},
		{"malformed", trusted, loopback, []string{"unknown"}, ""},
		{"list", trusted, loopback, []string{client + ", 192.0.2.1"}, ""},
		{"multiple", trusted, loopback, []string{client, client}, ""},
		{"port", trusted, loopback, []string{client + ":80"}, ""},
		{"zone", trusted, loopback, []string{"fe80::1%en0"}, ""},
		{"unspecified", trusted, loopback, []string{"::"}, ""},
		{"mapped unspecified", trusted, loopback, []string{"::ffff:0.0.0.0"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			router := NewRouterWithOptions(f.auth, f.db, f.objects, nil, "", PatchDeliveryConfig{}, RouterOptions{TrustedProxyIP: tc.proxy})
			req := httptest.NewRequest("POST", "/auth/token?secret=hidden", strings.NewReader(`{"email":"owner@example.test","password":"test-password"}`))
			req.RemoteAddr = tc.peer
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Real-IP", "192.0.2.2")
			for _, value := range tc.values {
				req.Header.Add("X-Forwarded-For", value)
			}
			res := httptest.NewRecorder()
			router.ServeHTTP(res, req)
			if res.Code != http.StatusOK {
				t.Fatalf("login returned %d", res.Code)
			}
			token := identityDecode[models.AuthTokenResponse](t, res.Body.Bytes())
			rows := identityDecode[struct{ Sessions []sessionInfo }](t, identityRequest(t, f, "GET", identitySessions, token.Token, "", 200)).Sessions
			wantIP, wantLog := tc.want, tc.want
			if tc.want == "" {
				wantIP = netip.MustParseAddrPort(tc.peer).Addr().Unmap().String()
				wantLog = tc.peer
			}
			i := slices.IndexFunc(rows, func(s sessionInfo) bool { return s.Current })
			if i < 0 || rows[i].IP != wantIP {
				t.Fatalf("expected current session with IP %s, got %+v", wantIP, rows)
			}

			var logs bytes.Buffer
			handler := pathOnlyRequestLogger(log.New(&logs, "", 0))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.RemoteAddr != tc.peer || !slices.Equal(r.Header.Values("X-Forwarded-For"), tc.values) {
					t.Error("changed the peer or forwarding headers")
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			if tc.proxy.IsValid() {
				handler = recordClientIP(tc.proxy)(handler)
			}
			handler.ServeHTTP(httptest.NewRecorder(), req)
			if !strings.Contains(logs.String(), " from "+wantLog+" - ") || strings.Contains(logs.String(), "hidden") {
				t.Fatalf("unexpected log %q", logs.String())
			}
		})
	}
}

func TestTrustedProxyUpdateAuditAndLocalAccess(t *testing.T) {
	h := &ServerUpdateHandler{LocalSecret: "test", Auditor: updater.NewFileAuditor(filepath.Join(t.TempDir(), "audit.jsonl"))}
	wrap := recordClientIP(netip.MustParseAddr("127.0.0.1"))
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("Authorization", "Bearer test")
	req.Header.Set("X-Forwarded-For", "203.0.113.1")
	wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.record(r, &db.UserRow{ID: 1}, "admin", "ok", "admin", nil)
		h.record(r, nil, "local", "ok", "local_secret", nil)
	})).ServeHTTP(httptest.NewRecorder(), req)
	events, err := h.Auditor.Recent(2)
	if err != nil || len(events) != 2 || events[0].RemoteAddr != "127.0.0.1" || events[1].RemoteAddr != "203.0.113.1" {
		t.Fatalf("unexpected audit events %+v, %v", events, err)
	}

	local := wrap(h.local(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	req.Header.Set("X-Forwarded-For", "127.0.0.1")
	res := httptest.NewRecorder()
	local.ServeHTTP(res, req)
	if res.Code != http.StatusForbidden {
		t.Fatalf("forwarded local request returned %d", res.Code)
	}
	req.Header.Del("X-Forwarded-For")
	res = httptest.NewRecorder()
	local.ServeHTTP(res, req)
	if res.Code != http.StatusNoContent {
		t.Fatalf("direct local request returned %d", res.Code)
	}
}
