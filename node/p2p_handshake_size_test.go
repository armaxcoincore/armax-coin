//go:build testhooks

package node

import (
	"crypto/tls"
	"net"
	"sync/atomic"
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
)

// countingConn counts the bytes written to one end of an in-memory pipe.
type countingConn struct {
	net.Conn
	written atomic.Int64
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.written.Add(int64(n))
	return n, err
}

// measureHandshake runs one TLS handshake and returns the bytes each side wrote, so the sizes
// cover every handshake record (ClientHello/key share, certificates, CertificateVerify, Finished).
func measureHandshake(t *testing.T, server, client *tls.Config) (serverToClient, clientToServer int64, cs tls.ConnectionState, clientCerts int) {
	t.Helper()
	a, b := net.Pipe()
	ca, cb := &countingConn{Conn: a}, &countingConn{Conn: b}
	defer ca.Close()
	defer cb.Close()

	srv := tls.Server(ca, server)
	errc := make(chan error, 1)
	go func() { errc <- srv.Handshake() }()
	cli := tls.Client(cb, client)
	cliErr := cli.Handshake()
	if cliErr != nil {
		_ = ca.Close()
	}
	srvErr := <-errc
	if cliErr != nil || srvErr != nil {
		t.Fatalf("handshake failed: client=%v server=%v", cliErr, srvErr)
	}
	return ca.written.Load(), cb.written.Load(), cli.ConnectionState(), len(srv.ConnectionState().PeerCertificates)
}

// TestP2PTLS_HandshakeSizeMainnetVsTestnet records the P2P TLS handshake size with the Testnet
// identity (ECDSA P-256) and the Mainnet identity (ML-DSA-65 with hybrid ML-KEM only), with and
// without a client identity, and the mixed P-256 <-> ML-DSA-65 pairs. The sizes are logged for
// capacity planning (run with -v); the assertions only bound them, so a Go TLS update that
// changes a few bytes does not break the test.
func TestP2PTLS_HandshakeSizeMainnetVsTestnet(t *testing.T) {
	core.LockNetworkForTesting(t)
	core.SetNetworkForTesting(true)
	t.Cleanup(func() { core.SetNetworkForTesting(false) })
	t.Cleanup(func() { _ = core.SetNetwork("testnet") })

	testnetConf, _ := identityFor(t, "testnet")
	mainnetConf, _ := identityFor(t, "mainnet")

	withIdentity := func(mainnet bool, id *tls.Config) *tls.Config {
		c := clientConfFor(mainnet)
		c.Certificates = id.Certificates
		return c
	}

	// ML-DSA-65 sizes (FIPS 204): every Mainnet certificate carries one public key and one
	// self-signature, and the CertificateVerify message carries one more signature.
	const (
		mldsa65PublicKey = 1952
		mldsa65Signature = 3309
		maxDirection     = 24 << 10 // generous ceiling per direction; ~2x the measured Mainnet size
	)
	mldsaCertAndVerify := int64(mldsa65PublicKey + 2*mldsa65Signature)

	cases := []struct {
		name            string
		server, client  *tls.Config
		wantCurve       tls.CurveID
		serverIsMLDSA   bool
		clientSendsCert bool
		clientIsMLDSA   bool
	}{
		{name: "testnet P-256, anonymous client", server: testnetConf, client: clientConfFor(false), wantCurve: tls.X25519MLKEM768},
		{name: "testnet P-256, mutual", server: testnetConf, client: withIdentity(false, testnetConf), wantCurve: tls.X25519MLKEM768, clientSendsCert: true},
		{name: "mainnet ML-DSA-65, anonymous client", server: mainnetConf, client: clientConfFor(true), wantCurve: tls.X25519MLKEM768, serverIsMLDSA: true},
		{name: "mainnet ML-DSA-65, mutual", server: mainnetConf, client: withIdentity(true, mainnetConf), wantCurve: tls.X25519MLKEM768, serverIsMLDSA: true, clientSendsCert: true, clientIsMLDSA: true},
		{name: "ML-DSA-65 server <- P-256 client", server: mainnetConf, client: withIdentity(true, testnetConf), wantCurve: tls.X25519MLKEM768, serverIsMLDSA: true, clientSendsCert: true},
		{name: "P-256 server <- ML-DSA-65 client", server: testnetConf, client: withIdentity(false, mainnetConf), wantCurve: tls.X25519MLKEM768, clientSendsCert: true, clientIsMLDSA: true},
	}

	sizes := make(map[string][2]int64, len(cases))
	for _, tc := range cases {
		s2c, c2s, cs, clientCerts := measureHandshake(t, tc.server, tc.client)
		sizes[tc.name] = [2]int64{s2c, c2s}
		t.Logf("%-38s server->client %6d B  client->server %6d B  total %6d B  (%s)", tc.name, s2c, c2s, s2c+c2s, cs.CurveID)

		if cs.CurveID != tc.wantCurve {
			t.Errorf("%s: key exchange %v, want %v", tc.name, cs.CurveID, tc.wantCurve)
		}
		if tc.serverIsMLDSA && s2c < mldsaCertAndVerify {
			t.Errorf("%s: server sent %d B, less than one ML-DSA-65 certificate and CertificateVerify (%d B)", tc.name, s2c, mldsaCertAndVerify)
		}
		if tc.clientIsMLDSA && c2s < mldsaCertAndVerify {
			t.Errorf("%s: client sent %d B, less than one ML-DSA-65 certificate and CertificateVerify (%d B)", tc.name, c2s, mldsaCertAndVerify)
		}
		if got := clientCerts > 0; got != tc.clientSendsCert {
			t.Errorf("%s: server received a client certificate = %v, want %v", tc.name, got, tc.clientSendsCert)
		}
		if s2c > maxDirection || c2s > maxDirection {
			t.Errorf("%s: handshake direction exceeds %d B (server->client %d, client->server %d)", tc.name, maxDirection, s2c, c2s)
		}
	}

	testnet := sizes["testnet P-256, mutual"]
	mainnet := sizes["mainnet ML-DSA-65, mutual"]
	if mainnet[0]+mainnet[1] <= testnet[0]+testnet[1] {
		t.Errorf("Mainnet mutual handshake (%d B) is not larger than Testnet (%d B)", mainnet[0]+mainnet[1], testnet[0]+testnet[1])
	}
	t.Logf("Mainnet/Testnet mutual handshake size: %d B / %d B", mainnet[0]+mainnet[1], testnet[0]+testnet[1])
}
