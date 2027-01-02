// Package mailtest provides a loopback SMTP server with a private test certificate.
package mailtest

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"math/big"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shorebird-server/internal/email"
)

type Server struct {
	Config   email.Config
	Messages chan string
}

func New(t testing.TB) *Server {
	return NewWithMode(t, "starttls")
}

// NewWithMode supports "starttls", "tls", and "plain" (for downgrade tests).
func NewWithMode(t testing.TB, mode string) *Server {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	serverTLS := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	s := &Server{Messages: make(chan string, 32), Config: email.Config{
		Host: host, Port: port, From: "sender@example.test", TLSMode: mode, RootCAs: roots,
	}}
	var group sync.WaitGroup
	group.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			group.Go(func() { s.serve(conn, mode, serverTLS) })
		}
	})
	t.Cleanup(func() { ln.Close(); group.Wait() })
	return s
}

func (s *Server) serve(conn net.Conn, mode string, serverTLS *tls.Config) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	secure := mode == "tls"
	if secure {
		conn = tls.Server(conn, serverTLS)
	}
	reader := textproto.NewReader(bufio.NewReader(conn))
	reply := func(line string) { _, _ = fmt.Fprintf(conn, "%s\r\n", line) }
	reply("220 test SMTP")
	for {
		line, err := reader.ReadLine()
		if err != nil {
			return
		}
		switch {
		case strings.HasPrefix(line, "EHLO "):
			reply("250-localhost")
			if !secure && mode == "starttls" {
				reply("250-STARTTLS")
			}
			reply("250 AUTH PLAIN")
		case line == "STARTTLS" && mode == "starttls" && !secure:
			reply("220 Ready")
			conn = tls.Server(conn, serverTLS)
			reader = textproto.NewReader(bufio.NewReader(conn))
			secure = true
		case strings.HasPrefix(line, "AUTH PLAIN ") && secure:
			auth, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(line, "AUTH PLAIN "))
			if string(auth) == "\x00smtp-user\x00smtp-password" {
				reply("235 Authenticated")
			} else {
				reply("535 Invalid credentials " + string(auth))
			}
		case strings.HasPrefix(line, "MAIL FROM:"), strings.HasPrefix(line, "RCPT TO:"):
			reply("250 OK")
		case line == "DATA":
			reply("354 Send message")
			msg, err := reader.ReadDotBytes()
			if err != nil {
				return
			}
			s.Messages <- string(msg)
			reply("250 Accepted")
		case line == "QUIT":
			reply("221 Bye")
			return
		default:
			reply("500 Unsupported command")
		}
	}
}
