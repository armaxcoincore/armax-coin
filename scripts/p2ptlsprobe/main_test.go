package main

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/armaxcoincore/armax-coin/node"
)

// serveTLS accepts TLS connections on a loopback port and completes each handshake.
func serveTLS(t *testing.T, conf *tls.Config) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", conf)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}()
		}
	}()
	return ln.Addr().String()
}

// TestProbe_ReportsIdentityAndKeyExchange checks the probe against real node identities: the
// ECDSA P-256 Testnet identity, an ML-DSA-65 identity behind the Mainnet hybrid ML-KEM lock, and
// that a Mainnet probe refuses a server without an ML-KEM group.
func TestProbe_ReportsIdentityAndKeyExchange(t *testing.T) {
	ecdsaConf, ecdsaFP, err := node.InitNodeIdentity(t.TempDir())
	if err != nil {
		t.Fatalf("ECDSA identity: %v", err)
	}
	t.Setenv(node.MLDSAIdentityEnv, "1")
	mldsaConf, mldsaFP, err := node.InitNodeIdentity(t.TempDir())
	if err != nil {
		t.Fatalf("ML-DSA identity: %v", err)
	}
	mldsaConf.CurvePreferences = node.P2PCurvePreferences(true)

	cases := []struct {
		name      string
		server    *tls.Config
		mainnet   bool
		wantKey   string
		wantFP    [32]byte
		wantGroup string
	}{
		{name: "testnet ECDSA P-256", server: ecdsaConf, wantKey: "ECDSA P-256", wantFP: ecdsaFP, wantGroup: "X25519MLKEM768"},
		{name: "mainnet ML-DSA-65", server: mldsaConf, mainnet: true, wantKey: "ML-DSA-65", wantFP: mldsaFP, wantGroup: "X25519MLKEM768"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := probe(serveTLS(t, tc.server), tc.mainnet, 5*time.Second)
			if err != nil {
				t.Fatalf("probe: %v", err)
			}
			if res.KeyType != tc.wantKey {
				t.Errorf("key type = %q, want %q", res.KeyType, tc.wantKey)
			}
			if res.SPKISHA256 != hex.EncodeToString(tc.wantFP[:]) {
				t.Errorf("fingerprint = %s, want the node identity fingerprint %x", res.SPKISHA256, tc.wantFP)
			}
			if res.Group != tc.wantGroup {
				t.Errorf("group = %q, want %q", res.Group, tc.wantGroup)
			}
		})
	}

	t.Run("mainnet probe refuses a classical-only server", func(t *testing.T) {
		classical := ecdsaConf.Clone()
		classical.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
		if _, err := probe(serveTLS(t, classical), true, 5*time.Second); err == nil {
			t.Fatal("mainnet probe completed a handshake without hybrid ML-KEM")
		}
	})

	t.Run("closed port fails", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		if _, err := probe(addr, false, 2*time.Second); err == nil {
			t.Fatal("probe of a closed port succeeded")
		}
	})
}

// TestProbe_TimesOutOnStalledTLSHandshake verifies that a peer which accepts TCP
// connections but never answers the TLS ClientHello fails promptly within timeout.
func TestProbe_TimesOutOnStalledTLSHandshake(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		close(done)
		_ = ln.Close()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				<-done
			}(c)
		}
	}()

	start := time.Now()
	_, err = probe(ln.Addr().String(), false, 200*time.Millisecond)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected stalled TLS handshake to time out, got nil error")
	}
	var netErr net.Error
	if !errors.Is(err, context.DeadlineExceeded) && !(errors.As(err, &netErr) && netErr.Timeout()) {
		t.Fatalf("expected deadline/timeout error, got: %v", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("stalled TLS handshake took too long to time out: %v", elapsed)
	}
}
