package node

import (
	"strings"
	"time"
)

const (
	// maxTOFUPins caps the identity pin table. It is well above MaxAddressBookSize, so there is always
	// a pin of a peer that left the address book to replace.
	maxTOFUPins = 4096

	// tofuPinRetention is how long the pin of an endpoint is kept after its peer left the address
	// book. It is much longer than an outage that evicts a peer, so being unreachable for a while does
	// not clear an identity. It is still limited, because addresses are reassigned and nodes are
	// reinstalled: with a pin that never ends, such an endpoint could never be used again.
	tofuPinRetention = 7 * 24 * time.Hour
)

// tofuPin is the identity pinned to an endpoint on first contact.
type tofuPin struct {
	fp       string    // lowercase SPKI fingerprint
	lastUsed time.Time // last time the endpoint proved the identity or its peer left the address book
}

// recordTOFUPinLocked pins fp to addr, or renews the pin. The caller holds p.Lock for writing and has
// already compared fp with an existing pin.
func (p *PeerServer) recordTOFUPinLocked(addr, fp string) {
	p.storeTOFUPinLocked(addr, fp, time.Now())
}

// storeTOFUPinLocked stores a pin that was last used at lastUsed. A full table gives up the pin of a
// peer outside the address book that was not used for the longest time. The caller holds p.Lock for
// writing.
func (p *PeerServer) storeTOFUPinLocked(addr, fp string, lastUsed time.Time) {
	key := normalizePeerEndpoint(addr)
	fp = strings.ToLower(strings.TrimSpace(fp))
	if key == "" || fp == "" {
		return
	}
	if p.tofuPins == nil {
		p.tofuPins = make(map[string]tofuPin)
	}
	if _, known := p.tofuPins[key]; !known && len(p.tofuPins) >= maxTOFUPins && !p.dropOldestTOFUPinLocked() {
		return // every pin is in use; a peer in the address book also keeps its fingerprint there
	}
	p.tofuPins[key] = tofuPin{fp: fp, lastUsed: lastUsed}
}

// restoreTOFUPinLocked undoes a change to the pin of endpoint after the peer store could not be saved.
// had reports whether pin existed before the change. The caller holds p.Lock for writing.
func (p *PeerServer) restoreTOFUPinLocked(endpoint string, pin tofuPin, had bool) {
	if had {
		p.tofuPins[endpoint] = pin
	} else {
		delete(p.tofuPins, endpoint)
	}
}

// lookupTOFUPinLocked returns the lowercase fingerprint pinned to addr, or "" if there is none. The
// pin table comes first, then the address book. The caller holds p.Lock.
func (p *PeerServer) lookupTOFUPinLocked(addr string) string {
	norm := normalizePeerEndpoint(addr)
	if pin, ok := p.tofuPins[norm]; ok && pin.fp != "" {
		return pin.fp
	}
	for _, table := range []map[string]*PeerInfo{p.triedPeers, p.newPeers} {
		for _, key := range []string{norm, addr} {
			if info := table[key]; info != nil {
				if fp := strings.ToLower(strings.TrimSpace(info.CertFingerprint)); fp != "" {
					return fp
				}
			}
		}
	}
	return ""
}

// pinnedBookEndpointsLocked returns the normalized endpoints of the peers in the address book whose
// identity is known. An address that was only announced by other peers does not count, otherwise
// gossip could keep a pin alive. The caller holds p.Lock.
func (p *PeerServer) pinnedBookEndpointsLocked() map[string]struct{} {
	endpoints := make(map[string]struct{}, len(p.triedPeers))
	for _, table := range []map[string]*PeerInfo{p.triedPeers, p.newPeers} {
		for addr, info := range table {
			if info != nil && info.CertFingerprint != "" {
				endpoints[normalizePeerEndpoint(addr)] = struct{}{}
			}
		}
	}
	return endpoints
}

// dropOldestTOFUPinLocked removes the pin with the oldest use among peers that are neither in the
// address book nor seeds, and reports whether there was one. The caller holds p.Lock for writing.
func (p *PeerServer) dropOldestTOFUPinLocked() bool {
	inBook := p.pinnedBookEndpointsLocked()
	oldest := ""
	var oldestUse time.Time
	for endpoint, pin := range p.tofuPins {
		if oldest != "" && !pin.lastUsed.Before(oldestUse) {
			continue
		}
		if _, used := inBook[endpoint]; used || p.isSeedEndpoint(endpoint) {
			continue
		}
		oldest, oldestUse = endpoint, pin.lastUsed
	}
	if oldest == "" {
		return false
	}
	delete(p.tofuPins, oldest)
	return true
}

// pruneTOFUPinsLocked removes the pins whose retention has ended. Pins of seeds and of peers in the
// address book stay. The caller holds p.Lock for writing.
func (p *PeerServer) pruneTOFUPinsLocked(now time.Time) {
	var inBook map[string]struct{}
	for endpoint, pin := range p.tofuPins {
		if now.Sub(pin.lastUsed) < tofuPinRetention {
			continue
		}
		if inBook == nil {
			inBook = p.pinnedBookEndpointsLocked()
		}
		if _, used := inBook[endpoint]; used || p.isSeedEndpoint(endpoint) {
			continue
		}
		delete(p.tofuPins, endpoint)
	}
}

// exportTOFUPinsLocked returns the pin table in the format of the peer store: fingerprints and the
// Unix time of their last use, by endpoint. The caller holds p.Lock.
func (p *PeerServer) exportTOFUPinsLocked() (pins map[string]string, lastUsed map[string]int64) {
	if len(p.tofuPins) == 0 {
		return nil, nil
	}
	pins = make(map[string]string, len(p.tofuPins))
	lastUsed = make(map[string]int64, len(p.tofuPins))
	for endpoint, pin := range p.tofuPins {
		pins[endpoint] = pin.fp
		lastUsed[endpoint] = pin.lastUsed.Unix()
	}
	return pins, lastUsed
}

// storedPinUse converts the stored time of a pin's last use. A missing time or one in the future
// counts as now, so the pin gets its full retention but never more.
func storedPinUse(unix int64, now time.Time) time.Time {
	if t := time.Unix(unix, 0); unix > 0 && t.Before(now) {
		return t
	}
	return now
}
