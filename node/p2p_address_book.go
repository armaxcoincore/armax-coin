package node

import (
	"encoding/json"
	"errors"
	"math/rand"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
)

const (
	// maxUnreachablePeers caps the cache of addresses that are not dialed for a while.
	maxUnreachablePeers = 4096

	// maxInboundProbesPerSource is how many self-announced endpoints of one source this node dials
	// per SelfAnnounceInterval. Several nodes can share one public address, but the address book
	// keeps no more than MaxPeersPerSubnet of them.
	maxInboundProbesPerSource = MaxPeersPerSubnet
	// maxInboundProbeSources caps the table behind that limit.
	maxInboundProbeSources = 4096

	// maxNewPeerProbesPerRound is how many untested addresses are probed beside one sync round.
	maxNewPeerProbesPerRound = 8
	// maxConcurrentNewPeerProbes leaves most outbound slots to verified peers.
	maxConcurrentNewPeerProbes = 2
	// maxUntestedSyncPeers is how many untested addresses SyncBestPeer asks itself in a round in
	// which no verified peer answered.
	maxUntestedSyncPeers = 32
)

// cgnatRange is the shared address space of carrier-grade NAT (RFC 6598). Like the private ranges
// it is not reachable from the public internet, but net.IP.IsPrivate does not include it.
var cgnatRange = net.IPNet{IP: net.IPv4(100, 64, 0, 0).To4(), Mask: net.CIDRMask(10, 32)}

// isUsablePeerIP reports whether a peer can be reached under ip. Unspecified, multicast and
// broadcast addresses never belong to a single peer. Loopback, private, link-local and
// carrier-grade NAT addresses are usable only with allowPrivate.
func isUsablePeerIP(ip net.IP, allowPrivate bool) bool {
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() || ip.Equal(net.IPv4bcast) {
		return false
	}
	return allowPrivate || (ip.IsGlobalUnicast() && !ip.IsPrivate() && !cgnatRange.Contains(ip))
}

// allowsPrivatePeers returns AllowPrivatePeers under its lock.
func (p *PeerServer) allowsPrivatePeers() bool {
	p.Lock.RLock()
	defer p.Lock.RUnlock()
	return p.AllowPrivatePeers
}

// networkAllowsPeerHost reports whether the network profile permits a peer on host. ip is the parsed
// host, or nil for a DNS name.
func (p *PeerServer) networkAllowsPeerHost(host string, ip net.IP) bool {
	if ip != nil && !isUsablePeerIP(ip, p.allowsPrivatePeers()) {
		return false
	}
	// Regtest profile strictly rejects non-loopback peers [L4-8]
	if canon, _, err := parseNetworkID(p.GetNetworkID()); err == nil && canon == "ARMX-REGTEST-1" {
		return host == "localhost" || (ip != nil && ip.IsLoopback())
	}
	return true
}

// gossipAddress returns the canonical form of a peer address exchanged with the peer at remoteHost,
// or false if the address must not be used.
//
// Only IP addresses are accepted, because a DNS name can change to any address after it was
// checked. An address inside a private network is accepted only from a peer in a private network,
// and a loopback address only from this machine. Otherwise any peer on the internet could make this
// node connect to hosts in the network of its operator.
func (p *PeerServer) gossipAddress(addr, remoteHost string) (string, bool) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return "", false
	}
	ip := net.ParseIP(host)
	port, err := strconv.ParseUint(portStr, 10, 16)
	if ip == nil || err != nil || port == 0 {
		return "", false
	}
	if !isUsablePeerIP(ip, false) {
		remote := net.ParseIP(remoteHost)
		switch {
		case !p.allowsPrivatePeers() || !isUsablePeerIP(ip, true) || remote == nil:
			return "", false
		case ip.IsLoopback() && !remote.IsLoopback():
			return "", false
		case isUsablePeerIP(remote, false):
			return "", false
		}
	}
	return net.JoinHostPort(ip.String(), strconv.FormatUint(port, 10)), true
}

// isStalePeerInfo reports whether a peer failed and was never verified, or has not answered for
// MaxPeerInactivityDuration.
func isStalePeerInfo(info *PeerInfo, now time.Time) bool {
	if info == nil {
		return true
	}
	return info.Failures > 0 && (info.LastSeen.IsZero() || now.Sub(info.LastSeen) >= MaxPeerInactivityDuration)
}

// admitAddressLocked reports whether addr may be stored in the address book, and makes room for it
// if necessary. The caller holds p.Lock and stores the entry right after a true result.
//
// Addresses that are already in the book and configured seeds always pass. Every other address
// counts towards MaxAddressBookSize and, unless DisableSubnetLimit is set, MaxPeersPerSubnet. At a
// limit, an entry of less value gives way: a stale one or, when the peer behind addr has completed a
// handshake (verified), one that never did. If there is none, addr is refused.
func (p *PeerServer) admitAddressLocked(addr string, verified bool) bool {
	if _, known := p.triedPeers[addr]; known {
		return true
	}
	if _, known := p.newPeers[addr]; known {
		return true
	}
	if p.isSeedEndpoint(addr) {
		return true
	}

	subnet := extractSubnet(addr)
	limitSubnet := !p.DisableSubnetLimit && subnet != "127.0.0.1"
	now := time.Now()
	const (
		keep = iota
		unverified
		stale
	)
	type victim struct {
		addr string
		rank int
	}
	var anywhere, inSubnet victim
	subnetCount := 0
	for _, table := range []map[string]*PeerInfo{p.triedPeers, p.newPeers} {
		for existing, info := range table {
			sameSubnet := limitSubnet && extractSubnet(existing) == subnet
			if sameSubnet {
				subnetCount++
			}
			rank := keep
			switch {
			case isStalePeerInfo(info, now):
				rank = stale
			case verified && info.LastSeen.IsZero():
				rank = unverified
			}
			if rank <= anywhere.rank && (!sameSubnet || rank <= inSubnet.rank) {
				continue
			}
			if p.isSeedEndpoint(existing) {
				continue
			}
			if rank > anywhere.rank {
				anywhere = victim{existing, rank}
			}
			if sameSubnet && rank > inSubnet.rank {
				inSubnet = victim{existing, rank}
			}
		}
	}

	drop := ""
	switch {
	case limitSubnet && subnetCount >= MaxPeersPerSubnet:
		drop = inSubnet.addr
	case len(p.triedPeers)+len(p.newPeers) >= MaxAddressBookSize:
		drop = anywhere.addr
	default:
		return true
	}
	if drop == "" {
		return false
	}
	p.forgetAddressLocked(drop)
	return true
}

// forgetAddressLocked removes addr from the address book and the routing table. The caller holds
// p.Lock and rebuilds the peer lists afterwards. Any pinned TOFU fingerprint is preserved in
// tofuPins so liveness eviction cannot clear a peer's identity pin.
func (p *PeerServer) forgetAddressLocked(addr string) {
	if info := p.triedPeers[addr]; info != nil && info.CertFingerprint != "" {
		p.recordTOFUPinLocked(addr, info.CertFingerprint)
	} else if info := p.newPeers[addr]; info != nil && info.CertFingerprint != "" {
		p.recordTOFUPinLocked(addr, info.CertFingerprint)
	}
	delete(p.triedPeers, addr)
	delete(p.newPeers, addr)
	if p.DHT != nil {
		p.DHT.Remove(addr)
	}
}

// trimAddressBook applies the address book limits to entries loaded from disk, which an older
// version may have stored without them. It keeps seeds first, then the peers seen most recently, and
// drops addresses that must not be dialed. It runs when the server starts, because the limits and
// the seeds are configured only after the file was loaded.
func (p *PeerServer) trimAddressBook() int {
	p.Lock.Lock()
	defer p.Lock.Unlock()

	type entry struct {
		addr string
		info *PeerInfo
		rank int // 2: configured seed, 1: address of a seed when it was stored, 0: other peer
	}
	entries := make([]entry, 0, len(p.triedPeers)+len(p.newPeers))
	for _, table := range []map[string]*PeerInfo{p.triedPeers, p.newPeers} {
		for addr, info := range table {
			e := entry{addr: addr, info: info}
			if e.info == nil {
				e.info = &PeerInfo{}
			}
			switch {
			case p.isSeedEndpoint(addr):
				e.rank = 2
			case e.info.SeedHost != "":
				e.rank = 1
			}
			entries = append(entries, e)
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		if a.rank != b.rank {
			return a.rank > b.rank
		}
		if !a.info.LastSeen.Equal(b.info.LastSeen) {
			return a.info.LastSeen.After(b.info.LastSeen)
		}
		return a.addr < b.addr
	})

	kept, dropped := 0, 0
	perSubnet := make(map[string]int)
	for _, e := range entries {
		subnet := extractSubnet(e.addr)
		limitSubnet := !p.DisableSubnetLimit && subnet != "127.0.0.1"
		if e.rank < 2 {
			host := extractHost(e.addr)
			usable := isUsablePeerIP(net.ParseIP(host), p.AllowPrivatePeers) || (host == "localhost" && p.AllowPrivatePeers)
			if !usable || kept >= MaxAddressBookSize ||
				(limitSubnet && perSubnet[subnet] >= MaxPeersPerSubnet) {
				p.forgetAddressLocked(e.addr)
				dropped++
				continue
			}
		}
		kept++
		perSubnet[subnet]++
	}
	if dropped > 0 {
		p.rebuildPeersListLocked()
		core.LogInfo(core.LogCategoryDiscovery, "Dropped %d stored peer address(es) that exceed the address book limits", dropped)
	}
	return dropped
}

// relayTargets returns the dialable peers that may be contacted now, split into peers this node has
// verified (including seeds) and addresses it only knows from other peers.
func (p *PeerServer) relayTargets() (verified, untested []string) {
	for _, peer := range p.GetDialablePeers() {
		switch {
		case !p.isRelayTarget(peer):
		case p.isPeerVerified(peer):
			verified = append(verified, peer)
		default:
			untested = append(untested, peer)
		}
	}
	return verified, untested
}

// samplePeers returns at most n random elements of peers. It may reorder peers.
func samplePeers(peers []string, n int) []string {
	if len(peers) <= n {
		return peers
	}
	rand.Shuffle(len(peers), func(i, j int) { peers[i], peers[j] = peers[j], peers[i] })
	return peers[:n]
}

// launchNewPeerProbes checks a few untested addresses in the background, so that slow or dead
// addresses cannot delay the block sync. At most one round runs at a time.
func (p *PeerServer) launchNewPeerProbes(untested []string) bool {
	if len(untested) == 0 || !p.newPeerProbesRunning.CompareAndSwap(false, true) {
		return false
	}
	sample := samplePeers(untested, maxNewPeerProbesPerRound)
	if !p.goTracked(func() {
		defer p.newPeerProbesRunning.Store(false)
		p.probeNewPeers(sample)
	}) {
		p.newPeerProbesRunning.Store(false)
		return false
	}
	return true
}

// probeNewPeers asks every address in peers for its height and records the result. An untested
// address may not displace the session of a verified peer (see evictIdleOutboundSession), so a node
// that uses all its outbound slots frees one idle non-seed session per round to keep learning peers.
func (p *PeerServer) probeNewPeers(peers []string) {
	if !p.hasFreeOutboundSlot() {
		p.evictOutboundSession("", func(addr string) bool { return !p.isSeedEndpoint(addr) })
	}
	sem := make(chan struct{}, maxConcurrentNewPeerProbes)
	var wg sync.WaitGroup
	defer wg.Wait()
	for _, peer := range peers {
		sem <- struct{}{}
		if p.isShuttingDown() {
			<-sem
			return
		}
		wg.Add(1)
		go func(peer string) {
			defer func() {
				<-sem
				wg.Done()
			}()
			p.probeNewPeer(peer)
		}(peer)
	}
}

// probeNewPeer moves peer to the verified peers if it answers, and counts a failure otherwise.
func (p *PeerServer) probeNewPeer(peer string) {
	var hr HeightResponse
	resp, err := p.QueryPeer(peer, Message{NetworkID: p.GetNetworkID(), Type: "GET_HEIGHT"}, InboundProbeTimeout)
	if err == nil {
		if resp == nil || resp.Type != "HEIGHT_RESPONSE" {
			err = errors.New("unexpected answer to GET_HEIGHT")
		} else if payload, payloadErr := resp.PayloadBytes(); payloadErr != nil {
			err = payloadErr
		} else {
			err = json.Unmarshal(payload, &hr)
		}
	}
	if err != nil {
		if p.isLocalOutboundError(err) {
			return
		}
		if rerr := p.RecordPeerFailure(peer); rerr != nil {
			core.LogDebug(core.LogCategoryNet, "Failed to persist peer store on failure for %s: %v", peer, rerr)
		}
		return
	}

	if chainwork, ok := parsePeerChainwork(hr.Chainwork); ok {
		p.recordPeerTipClaim(peer, hr.Height, chainwork)
	}
	if rerr := p.RecordPeerSuccess(peer, hr.Height, resp.NetworkID); rerr != nil {
		core.LogDebug(core.LogCategoryNet, "Failed to persist peer store on success for %s: %v", peer, rerr)
	}
	// Leave the slot to the next probe if it is the last one. The peer is dialed again when needed.
	if !p.hasFreeOutboundSlot() {
		if sess := p.getExistingOutboundSession(peer); sess != nil {
			p.dropOutboundSession(peer, sess)
		}
	}
}

// hasFreeOutboundSlot reports whether a new outbound connection fits without closing another one.
func (p *PeerServer) hasFreeOutboundSlot() bool {
	totalMax, _, maxOut := p.effectiveSlotLimits()
	in := int(atomic.LoadInt32(&p.activeInbound))
	out := int(atomic.LoadInt32(&p.activeOutbound))
	return out < maxOut && in+out < totalMax
}

// evictIdleOutboundSession closes one idle outbound session to make room for requester. A seed may
// displace any session, though other seeds come last. A verified peer may displace every non-seed
// session, and an untested address only the session of another untested address.
func (p *PeerServer) evictIdleOutboundSession(requester string) bool {
	if p == nil {
		return false
	}
	if p.isSeedEndpoint(requester) {
		return p.evictOutboundSession(requester, func(string) bool { return true })
	}
	verified := p.isPeerVerified(requester)
	return p.evictOutboundSession(requester, func(addr string) bool {
		return !p.isSeedEndpoint(addr) && (verified || !p.isPeerVerified(addr))
	})
}

// probeBudget counts the endpoints of one source that were probed until resetAt.
type probeBudget struct {
	used    int
	resetAt time.Time
}

// probeSourceKey groups addresses that one operator controls: an IPv4 address or an IPv6 /64.
func probeSourceKey(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String()
}

// clientSourceKey is probeSourceKey for the host part of a remote address. Limits that count per
// client use it as their key, because one IPv6 client can send from any address of its /64. Loopback
// addresses and hosts that are no IP address stay as they are.
func clientSourceKey(host string) string {
	ip := parseIPWithoutZone(host)
	if ip == nil || ip.IsLoopback() {
		return host
	}
	return probeSourceKey(ip)
}

// takeInboundProbeLocked reports whether another self-announced endpoint on ip may be probed now,
// and counts it. The caller holds reachabilityMu.
func (p *PeerServer) takeInboundProbeLocked(ip net.IP, now time.Time) bool {
	if ip == nil || ip.IsLoopback() {
		return true
	}
	key := probeSourceKey(ip)
	budget := p.inboundProbeBudgets[key]
	if !now.Before(budget.resetAt) {
		budget = probeBudget{resetAt: now.Add(SelfAnnounceInterval)}
	}
	if budget.used >= maxInboundProbesPerSource {
		return false
	}
	budget.used++
	if p.inboundProbeBudgets == nil {
		p.inboundProbeBudgets = make(map[string]probeBudget)
	}
	if _, known := p.inboundProbeBudgets[key]; !known && len(p.inboundProbeBudgets) >= maxInboundProbeSources {
		p.pruneInboundProbeBudgetsLocked(now)
		if len(p.inboundProbeBudgets) >= maxInboundProbeSources {
			return false
		}
	}
	p.inboundProbeBudgets[key] = budget
	return true
}

// pruneInboundProbeBudgetsLocked drops expired budgets. The caller holds reachabilityMu.
func (p *PeerServer) pruneInboundProbeBudgetsLocked(now time.Time) {
	for key, budget := range p.inboundProbeBudgets {
		if !now.Before(budget.resetAt) {
			delete(p.inboundProbeBudgets, key)
		}
	}
}

// makeUnreachableRoomLocked keeps the unreachable cache below maxUnreachablePeers. It drops expired
// entries first and then those that expire next. The caller holds reachabilityMu.
func (p *PeerServer) makeUnreachableRoomLocked(now time.Time) {
	const entriesPerPeer = 2 // the address as given and its normalized form
	if len(p.unreachablePeers) <= maxUnreachablePeers-entriesPerPeer {
		return
	}
	for addr, expiry := range p.unreachablePeers {
		if now.After(expiry) {
			delete(p.unreachablePeers, addr)
		}
	}
	if len(p.unreachablePeers) > maxUnreachablePeers-entriesPerPeer {
		evictOldestTimeMapEntries(p.unreachablePeers, maxUnreachablePeers*3/4)
	}
}
