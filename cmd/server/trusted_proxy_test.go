package main

import (
	"testing"

	"github.com/shorebird-server/internal/config"
)

func TestTrustedProxyStartup(t *testing.T) {
	for _, ip := range []string{"localhost", "127.0.0.1:80", "127.0.0.0/8", "fe80::1%en0", "0.0.0.0", "::", "::ffff:0.0.0.0"} {
		t.Setenv("SERVER_TRUSTED_PROXY_IP", ip)
		cfg := config.Load()
		cfg.DB.Driver = "invalid"
		_, fail := runCore(t.Context(), &coreEnv{cfg: cfg})
		if fail == nil || fail.code != "TRUSTED_PROXY_IP_INVALID" || fail.transient {
			t.Errorf("proxy %q produced %+v", ip, fail)
		}
	}
}
