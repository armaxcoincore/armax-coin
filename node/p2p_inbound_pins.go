package node

import (
	"crypto/tls"
	"net"
	"strings"
)

// isMainnetPeerServer reports whether this PeerServer serves ARMX-MAINNET-1.
func (p *PeerServer) isMainnetPeerServer() bool {
	canon, _, err := parseNetworkID(p.GetNetworkID())
	return err == nil && canon == "ARMX-MAINNET-1"
}

// requiresInboundClientCert reports whether inbound sessions must present a TLS client certificate.
// On Mainnet with TOFU every node dials with its persistent identity, so an anonymous inbound
// session has no legitimate use; Testnet keeps accepting them for rolling compatibility.
func (p *PeerServer) requiresInboundClientCert(p2pTOFU bool) bool {
	return p2pTOFU && p.isMainnetPeerServer()
}

// inboundServerTLSConfig returns the TLS config for an accepted connection, upgraded to
// tls.RequireAnyClientCert when requiresInboundClientCert holds so the handshake itself fails
// for a peer without an identity.
func (p *PeerServer) inboundServerTLSConfig(p2pTOFU bool) *tls.Config {
	conf := p.tlsConfig
	if conf == nil {
		conf = GetNodeTLSConfig()
		if conf == nil && p.requiresInboundClientCert(p2pTOFU) {
			conf, _ = EnsureNodeTLSConfig(p.DataDir)
		}
	}
	if conf == nil || !p.requiresInboundClientCert(p2pTOFU) {
		return conf
	}
	conf = conf.Clone()
	conf.ClientAuth = tls.RequireAnyClientCert
	return conf
}

// nodeClientIdentity returns the process-wide node TLS identity for dial paths that run without
// a PeerServer, or nil when no identity has been initialized. It never creates one, so callers
// that have no data directory do not write identity files as a side effect.
func nodeClientIdentity() *tls.Certificate {
	conf := GetNodeTLSConfig()
	if conf == nil || len(conf.Certificates) == 0 {
		return nil
	}
	cert := conf.Certificates[0]
	return &cert
}

// parseIPWithoutZone parses an IP address string, stripping brackets and any IPv6 zone ID.
func parseIPWithoutZone(raw string) net.IP {
	host := strings.Trim(strings.TrimSpace(raw), "[]")
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	return net.ParseIP(host)
}

// pinnedInboundFingerprints returns every certificate fingerprint pinned for remoteIP on any
// port: operator seed pins and TOFU pins of seeds and of handshake-verified peers in the address
// book. Inbound connections come from an ephemeral source port, so pins are matched by IP only.
// Loopback is exempt because several local nodes share it and each has its own identity.
//
// Pins kept for peers that left the address book apply only to outbound connections. An inbound
// session gains no trust from its address, while the address may belong to another node by now, or
// to the same node with a new identity, which must be able to join.
func (p *PeerServer) pinnedInboundFingerprints(remoteIP string) map[string]struct{} {
	ip := parseIPWithoutZone(remoteIP)
	if ip == nil || ip.IsLoopback() {
		return nil
	}
	pins := make(map[string]struct{})
	add := func(endpoint, fp string) {
		fp = strings.ToLower(strings.TrimSpace(fp))
		if fp == "" || !endpointHostIsIP(endpoint, ip) {
			return
		}
		pins[fp] = struct{}{}
	}

	p.seedPinMu.RLock()
	for endpoint, fp := range p.seedHostPins {
		add(endpoint, fp)
	}
	for endpoint, fps := range p.seedIPPins {
		for fp := range fps {
			add(endpoint, fp)
		}
	}
	for endpoint, fp := range p.seedPins {
		add(endpoint, fp)
	}
	p.seedPinMu.RUnlock()

	p.Lock.RLock()
	for endpoint, pin := range p.tofuPins {
		// Seeds are pinned even while they have no verified entry in the address book.
		if endpointHostIsIP(endpoint, ip) && p.isSeedEndpoint(endpoint) {
			add(endpoint, pin.fp)
		}
	}
	for endpoint, info := range p.triedPeers {
		if info != nil {
			add(endpoint, info.CertFingerprint)
		}
	}
	p.Lock.RUnlock()

	return pins
}

// endpointHostIsIP reports whether endpoint (host, host:port, or [v6]:port) names ip literally.
// Hostname endpoints never match: their resolved addresses are indexed in seedIPPins.
func endpointHostIsIP(endpoint string, ip net.IP) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(endpoint))
	if err != nil {
		host = strings.TrimSpace(endpoint)
	}
	other := parseIPWithoutZone(host)
	return other != nil && other.Equal(ip)
}
