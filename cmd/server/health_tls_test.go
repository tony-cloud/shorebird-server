package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSupervisedHTTPSHealth(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"updates.example.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			t.Errorf("probe path %s", r.URL.Path)
		}
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	server.StartTLS()
	defer server.Close()
	for _, tc := range []struct {
		host             string
		trusted, healthy bool
	}{{"updates.example.test", true, true}, {"other.example.test", true, false}, {"updates.example.test", false, false}} {
		client, err := healthClient("https", "https://"+tc.host)
		if err != nil {
			t.Fatal(err)
		}
		roots := x509.NewCertPool()
		if tc.trusted {
			roots.AddCert(cert)
		}
		client.Transport.(*http.Transport).TLSClientConfig.RootCAs = roots
		err = probeHealth(context.Background(), client, server.URL+"/health", nil)
		if (err == nil) != tc.healthy {
			t.Errorf("%+v, got %v", tc, err)
		}
	}
}
