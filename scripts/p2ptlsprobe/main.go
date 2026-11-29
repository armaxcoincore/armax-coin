// Command p2ptlsprobe opens one TLS 1.3 session to an Armaxcoin P2P port and prints the peer
// identity: key type, SPKI SHA-256 fingerprint (the value TOFU pins and node/seed_pins.go use),
// and the negotiated key exchange. scripts/check-seed.sh uses it when the local OpenSSL is older
// than 3.5 and cannot handle ML-DSA-65 certificates or hybrid ML-KEM groups.
//
// Usage:
//
//	go run ./scripts/p2ptlsprobe -addr testnet-seed1.armax-coin.cloud:19335 -network testnet
package main

import (
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/armaxcoincore/armax-coin/node"
)

// probeResult is the identity a P2P endpoint presented during the handshake.
type probeResult struct {
	KeyType    string
	SPKISHA256 string
	Group      string
}

// probe performs one TLS handshake with the same key exchanges a node dialing that network
// offers (hybrid ML-KEM only on Mainnet) and no application data. The certificate is not
// chain-verified: node identities are self-signed and authenticated by fingerprint.
func probe(addr string, mainnet bool, timeout time.Duration) (probeResult, error) {
	conf := &tls.Config{
		InsecureSkipVerify: true, // self-signed node identity; compare the fingerprint instead
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   node.P2PCurvePreferences(mainnet),
	}
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, conf)
	if err != nil {
		return probeResult{}, err
	}
	defer conn.Close()

	cs := conn.ConnectionState()
	if len(cs.PeerCertificates) == 0 {
		return probeResult{}, errors.New("peer presented no certificate")
	}
	leaf := cs.PeerCertificates[0]
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return probeResult{
		KeyType:    keyTypeName(leaf.PublicKey),
		SPKISHA256: hex.EncodeToString(sum[:]),
		Group:      cs.CurveID.String(),
	}, nil
}

func keyTypeName(pub any) string {
	switch k := pub.(type) {
	case *mldsa.PublicKey:
		return k.Parameters().String()
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	default:
		return fmt.Sprintf("%T", pub)
	}
}

func main() {
	addr := flag.String("addr", "", "P2P endpoint host:port")
	network := flag.String("network", "testnet", "network profile of the endpoint (mainnet restricts key exchange to hybrid ML-KEM)")
	timeout := flag.Duration("timeout", 5*time.Second, "dial and handshake timeout")
	flag.Parse()
	if *addr == "" {
		fmt.Fprintln(os.Stderr, "usage: p2ptlsprobe -addr host:port [-network testnet|mainnet]")
		os.Exit(2)
	}

	res, err := probe(*addr, *network == "mainnet", *timeout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "TLS handshake with %s failed: %v\n", *addr, err)
		os.Exit(1)
	}
	fmt.Printf("key_type=%s\n", res.KeyType)
	fmt.Printf("spki_sha256=%s\n", res.SPKISHA256)
	fmt.Printf("group=%s\n", res.Group)
}
