//go:build testhooks

package node

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
)

// TestP2PTOFU_InboundPinnedPeerRejectsMismatchOrMissingCert verifies that an inbound session from
// an IP with pinned identities (operator seed pins or TOFU pins of verified peers) must present one
// of those identities, that unpinned and loopback addresses keep the previous behaviour, and that a
// corrupt peer store refuses even anonymous inbound sessions.
func TestP2PTOFU_InboundPinnedPeerRejectsMismatchOrMissingCert(t *testing.T) {
	dir := t.TempDir()
	bc, err := core.NewBlockchainWithStoragePath(1, filepath.Join(dir, "blockchain.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer bc.Close()
	ps := NewPeerServer(getFreePort(t), bc, filepath.Join(dir, "node"), "ARMX-TESTNET-1")
	defer UnregisterPeerServer(ps)

	fpTried := strings.Repeat("a1", 32)
	fpTriedOtherPort := strings.Repeat("b2", 32)
	fpSeed := strings.Repeat("c3", 32)
	fpLoopback := strings.Repeat("d4", 32)
	fpStranger := strings.Repeat("ee", 32)

	ps.Lock.Lock()
	if ps.triedPeers == nil {
		ps.triedPeers = make(map[string]*PeerInfo)
	}
	ps.triedPeers["198.51.100.7:19333"] = &PeerInfo{Address: "198.51.100.7:19333", CertFingerprint: fpTried}
	ps.triedPeers["198.51.100.7:19444"] = &PeerInfo{Address: "198.51.100.7:19444", CertFingerprint: fpTriedOtherPort}
	ps.triedPeers["[2001:db8::7]:19333"] = &PeerInfo{Address: "[2001:db8::7]:19333", CertFingerprint: fpTried}
	ps.triedPeers["127.0.0.1:19333"] = &PeerInfo{Address: "127.0.0.1:19333", CertFingerprint: fpLoopback}
	ps.triedPeers["198.51.100.8:19333"] = &PeerInfo{Address: "198.51.100.8:19333"} // verified without a pin
	ps.Lock.Unlock()

	ps.seedPinMu.Lock()
	ps.seedIPPins = map[string]map[string]struct{}{"203.0.113.9:19333": {fpSeed: {}}}
	ps.seedPinMu.Unlock()

	cases := []struct {
		name    string
		ip      string
		fp      string
		wantErr bool
	}{
		{"tried pin matches", "198.51.100.7", fpTried, false},
		{"tried pin matches case-insensitively", "198.51.100.7", strings.ToUpper(fpTried), false},
		{"pin from another port on the same IP matches", "198.51.100.7", fpTriedOtherPort, false},
		{"tried pin mismatch", "198.51.100.7", fpStranger, true},
		{"tried pin without certificate", "198.51.100.7", "", true},
		{"IPv6 tried pin mismatch", "2001:db8::7", fpStranger, true},
		{"IPv4-mapped IPv6 address uses the IPv4 pin", "::ffff:198.51.100.7", fpStranger, true},
		{"seed pin matches", "203.0.113.9", fpSeed, false},
		{"seed pin mismatch", "203.0.113.9", fpStranger, true},
		{"seed pin without certificate", "203.0.113.9", "", true},
		{"verified peer without pin accepts any identity", "198.51.100.8", fpStranger, false},
		{"unpinned IP with certificate", "192.0.2.44", fpStranger, false},
		{"unpinned IP without certificate (Testnet)", "192.0.2.44", "", false},
		{"loopback is exempt from IP pins", "127.0.0.1", fpStranger, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ps.verifyOrRecordInboundIdentity(tc.ip, tc.fp)
			if (err != nil) != tc.wantErr {
				t.Fatalf("verifyOrRecordInboundIdentity(%q, %q) error = %v, wantErr %v", tc.ip, tc.fp, err, tc.wantErr)
			}
		})
	}

	ps.Lock.Lock()
	ps.peerStoreCorrupted = true
	ps.Lock.Unlock()
	for _, fp := range []string{"", fpStranger} {
		if err := ps.verifyOrRecordInboundIdentity("192.0.2.44", fp); err == nil {
			t.Fatalf("corrupt peer store accepted inbound session with fingerprint %q", fp)
		}
	}
}

// TestP2PTOFU_MainnetRequiresInboundClientCert verifies that a Mainnet TOFU node refuses inbound
// sessions without a TLS client certificate, both at the handshake and in the session identity
// gate, that Testnet keeps accepting them, and that the PeerServer-less dial path presents the
// node identity on Mainnet.
func TestP2PTOFU_MainnetRequiresInboundClientCert(t *testing.T) {
	core.LockNetworkForTesting(t)
	core.EnableLocalMainnet()
	defer core.DisableLocalMainnet()
	if err := core.SetNetwork("mainnet"); err != nil {
		t.Fatalf("SetNetwork(mainnet): %v", err)
	}

	dir := t.TempDir()
	bc, err := core.NewBlockchainWithStoragePath(1, filepath.Join(dir, "mainnet", "blockchain.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer bc.Close()

	port := getFreePort(t)
	server := NewPeerServer(port, bc, filepath.Join(dir, "server"), "ARMX-MAINNET-1")
	server.RequireTLS = true
	server.P2PTOFU = true
	server.AllowPrivatePeers = true
	server.DisableSubnetLimit = true
	go server.StartServer()
	defer server.Stop()
	defer UnregisterPeerServer(server)
	waitForPeerServer(t, server)
	address := net.JoinHostPort("127.0.0.1", port)

	if got := server.inboundServerTLSConfig(true).ClientAuth; got != tls.RequireAnyClientCert {
		t.Fatalf("Mainnet TOFU inbound ClientAuth = %v, want RequireAnyClientCert", got)
	}
	if got := server.inboundServerTLSConfig(false).ClientAuth; got != tls.RequestClientCert {
		t.Fatalf("Mainnet without TOFU inbound ClientAuth = %v, want RequestClientCert", got)
	}
	if err := server.verifyOrRecordInboundIdentity("192.0.2.44", ""); err == nil {
		t.Fatal("Mainnet identity gate accepted a session without a client certificate")
	}
	if err := server.verifyOrRecordInboundIdentity("192.0.2.44", strings.Repeat("ab", 32)); err != nil {
		t.Fatalf("Mainnet identity gate rejected a session with a client certificate: %v", err)
	}

	getHeight := func(conn net.Conn) (*Message, error) {
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if err := json.NewEncoder(conn).Encode(Message{NetworkID: server.GetNetworkID(), Type: "GET_HEIGHT"}); err != nil {
			return nil, err
		}
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			return nil, err
		}
		var resp Message
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			return nil, err
		}
		return &resp, nil
	}

	anonTLS := clientTLSConf.Clone()
	anonTLS.CurvePreferences = P2PCurvePreferences(true)
	if anonConn, err := tls.Dial("tcp", address, anonTLS); err == nil {
		resp, readErr := getHeight(anonConn)
		_ = anonConn.Close()
		if readErr == nil {
			t.Fatalf("Mainnet node answered an inbound session without a client certificate: %+v", resp)
		}
	}

	clientCert, err := loadOrGenerateNodeTLSCertificate(filepath.Join(dir, "client"))
	if err != nil {
		t.Fatal(err)
	}
	certTLS := anonTLS.Clone()
	certTLS.Certificates = []tls.Certificate{clientCert}
	certConn, err := tls.Dial("tcp", address, certTLS)
	if err != nil {
		t.Fatalf("dial with client certificate: %v", err)
	}
	resp, err := getHeight(certConn)
	_ = certConn.Close()
	if err != nil || resp.Type != "HEIGHT_RESPONSE" {
		t.Fatalf("Mainnet node rejected a session with a client certificate: resp=%+v err=%v", resp, err)
	}

	if nodeClientIdentity() == nil {
		t.Fatal("test setup: no process-wide node identity after NewPeerServer")
	}
	fallbackConn, isTLS, err := DialEncryptedWithFallbackForNetwork("ARMX-MAINNET-1", address, 2*time.Second, false)
	if err != nil || !isTLS {
		t.Fatalf("PeerServer-less Mainnet dial failed: isTLS=%v err=%v", isTLS, err)
	}
	resp, err = getHeight(fallbackConn)
	_ = fallbackConn.Close()
	if err != nil || resp.Type != "HEIGHT_RESPONSE" {
		t.Fatalf("PeerServer-less Mainnet dial did not present the node identity: resp=%+v err=%v", resp, err)
	}

	testnetBC, err := core.NewBlockchainWithStoragePath(1, filepath.Join(dir, "testnet", "blockchain.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer testnetBC.Close()
	testnet := NewPeerServer(getFreePort(t), testnetBC, filepath.Join(dir, "testnet-node"), "ARMX-TESTNET-1")
	defer UnregisterPeerServer(testnet)
	if got := testnet.inboundServerTLSConfig(true).ClientAuth; got != tls.RequestClientCert {
		t.Fatalf("Testnet TOFU inbound ClientAuth = %v, want RequestClientCert", got)
	}
	if err := testnet.verifyOrRecordInboundIdentity("192.0.2.44", ""); err != nil {
		t.Fatalf("Testnet identity gate rejected an anonymous session from an unpinned IP: %v", err)
	}
}
