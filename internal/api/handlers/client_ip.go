package handlers

import (
	"context"
	"net/http"
	"net/netip"
)

type clientIPKey struct{}

// The proxy must overwrite X-Forwarded-For. Keep the TCP peer and headers
// intact for authorization and local-only routes.
func recordClientIP(proxy netip.Addr) func(http.Handler) http.Handler {
	proxy = proxy.Unmap()
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			peer, err := netip.ParseAddrPort(r.RemoteAddr)
			values := r.Header.Values("X-Forwarded-For")
			if err == nil && peer.Addr().Unmap() == proxy && len(values) == 1 {
				ip, err := netip.ParseAddr(values[0])
				if err == nil && ip.Zone() == "" && !ip.Unmap().IsUnspecified() {
					ctx := context.WithValue(r.Context(), clientIPKey{}, ip.Unmap().String())
					r = r.WithContext(ctx)
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func clientIPForRecords(r *http.Request, fallback string) string {
	if ip, ok := r.Context().Value(clientIPKey{}).(string); ok {
		return ip
	}
	return fallback
}
