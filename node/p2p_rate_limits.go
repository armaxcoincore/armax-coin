package node

import (
	"fmt"
	"time"
)

const (
	// inboundHandshakeBurst and inboundHandshakeRefillPerSec bound inbound attempts per subnet.
	inboundHandshakeBurst        = 30.0
	inboundHandshakeRefillPerSec = 5.0
	// maxHandshakeTrackers caps the subnets with a stored handshake bucket.
	maxHandshakeTrackers = 4096
	// inboundHandshakeIdleTTL is longer than an empty handshake bucket needs to fill up again, so
	// forgetting a bucket that was idle for this long gives the subnet nothing it did not have.
	inboundHandshakeIdleTTL = 10 * time.Second

	// newTxBurst and newTxRefillPerSec bound the NEW_TX messages processed per IP. The burst covers a
	// peer that offers a full rebroadcast round (maxRebroadcastTxsPerCycle) at once, as versions
	// without send pacing do.
	newTxBurst        = 150.0
	newTxRefillPerSec = 20.0
	// newTxExcessBurst and newTxExcessRefillPerSec bound the NEW_TX messages above that limit which
	// are dropped without ban score. Only a sender that ignores the limit for longer than an honest
	// burst can last pays newTxExcessBanScore for every further message.
	newTxExcessBurst        = 300.0
	newTxExcessRefillPerSec = 5.0
	newTxExcessBanScore     = 5

	// invalidTxSignatureBanScore is charged for a transaction whose signature does not verify. Every
	// node checks the signature before it relays, so an honest peer has no such transaction.
	invalidTxSignatureBanScore = 10

	// banScoreThreshold is the misbehavior score at which an IP is banned.
	banScoreThreshold = 100
	// maxBannedIPs caps the active bans kept in memory and in the ban file.
	maxBannedIPs = 8192
)

// tokenBucket is a rate limiter that starts full. The caller holds the lock that guards it.
type tokenBucket struct {
	tokens float64
	last   time.Time // zero until first used
}

// take refills the bucket up to burst at perSec tokens per second and removes one token. It returns
// false when none is left.
func (b *tokenBucket) take(now time.Time, burst, perSec float64) bool {
	if b.last.IsZero() {
		b.tokens = burst
		b.last = now
	} else if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens = min(burst, b.tokens+elapsed*perSec)
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// batchEvictionTarget returns how many entries stay in a full map that may hold limit entries.
// Finding the oldest entries takes a sort of the whole map, so an eighth is removed at once: the next
// sort follows after limit/8 more insertions instead of on every one.
func batchEvictionTarget(limit int) int {
	return limit - limit/8
}

// allowInboundHandshake charges one inbound connection attempt to the remote subnet (/24 IPv4,
// /48 IPv6, the same grouping as tryReserveInboundSlot) before any TLS work (ML-KEM and signature
// operations make the handshake the most expensive step for an unauthenticated peer).
//
// The bucket is per subnet, not per IP, so rotating through the addresses of one subnet gives no
// fresh burst. The buckets have their own map: attempts from many subnets cannot push out the
// message limits of connected peers. An empty bucket only refuses the connection and adds no ban
// score, so honest peers behind one address recover as it refills. Whitelisted hosts and disabled
// rate limiting are honoured, and an actively banned host is refused.
func (p *PeerServer) allowInboundHandshake(remoteAddr string) bool {
	host := extractHost(remoteAddr)
	if p.isRateLimitDisabled() || p.isWhitelisted(host) {
		return true
	}
	now := time.Now()
	p.banLock.Lock()
	defer p.banLock.Unlock()
	if p.isIPActivelyBannedLocked(host, now) {
		return false
	}

	subnet := extractSubnet(remoteAddr)
	bucket, known := p.handshakeTrackers[subnet]
	if !known {
		if len(p.handshakeTrackers) >= maxHandshakeTrackers {
			p.pruneHandshakeTrackersLocked(now)
		}
		if p.handshakeTrackers == nil {
			p.handshakeTrackers = make(map[string]tokenBucket)
		}
	}
	allowed := bucket.take(now, inboundHandshakeBurst, inboundHandshakeRefillPerSec)
	p.handshakeTrackers[subnet] = bucket
	return allowed
}

// pruneHandshakeTrackersLocked drops handshake buckets that are full again, and the least recently
// used ones while the map is at its cap. The caller holds banLock.
func (p *PeerServer) pruneHandshakeTrackersLocked(now time.Time) {
	for subnet, bucket := range p.handshakeTrackers {
		if now.Sub(bucket.last) >= inboundHandshakeIdleTTL {
			delete(p.handshakeTrackers, subnet)
		}
	}
	if len(p.handshakeTrackers) < maxHandshakeTrackers {
		return
	}
	lastUsed := make(map[string]time.Time, len(p.handshakeTrackers))
	for subnet, bucket := range p.handshakeTrackers {
		lastUsed[subnet] = bucket.last
	}
	evictOldestTimeMapEntries(lastUsed, batchEvictionTarget(maxHandshakeTrackers))
	for subnet := range p.handshakeTrackers {
		if _, keep := lastUsed[subnet]; !keep {
			delete(p.handshakeTrackers, subnet)
		}
	}
}

// allowNewTxLocked charges one NEW_TX message to the tracker of ip. The caller holds banLock.
func (p *PeerServer) allowNewTxLocked(ip string, tracker *peerRateTracker, now time.Time) bool {
	if tracker.newTx.take(now, newTxBurst, newTxRefillPerSec) {
		return true
	}
	if !tracker.newTxExcess.take(now, newTxExcessBurst, newTxExcessRefillPerSec) {
		p.addBanScoreLocked(ip, newTxExcessBanScore, now)
	}
	return false
}

// banScoreEntry is the misbehavior score of one IP.
type banScoreEntry struct {
	score   int
	updated time.Time // last time score was added
}

// expired reports whether the last misbehavior is long enough ago to be forgotten.
func (e banScoreEntry) expired(now time.Time) bool {
	return now.Sub(e.updated) >= banScoreIdleTTL
}

// addBanScoreLocked adds misbehavior score to ip and bans it at banScoreThreshold. Score older than
// banScoreIdleTTL no longer counts, so an IP whose ban has ended is not banned again for the first
// minor fault. The caller holds banLock and has exempted whitelisted hosts.
func (p *PeerServer) addBanScoreLocked(ip string, score int, now time.Time) {
	if p.banScores == nil {
		p.banScores = make(map[string]banScoreEntry)
	}
	entry := p.banScores[ip]
	if entry.expired(now) {
		entry.score = 0
	}
	entry.score += score
	entry.updated = now
	p.banScores[ip] = entry
	if entry.score >= banScoreThreshold {
		p.banIPLocked(ip, now.Add(DefaultBanDuration))
		fmt.Printf("[P2P] [!] Banned peer IP %s for 12h (ban score: %d)\n", ip, entry.score)
	}
	if len(p.banScores) > maxBanScores {
		p.pruneBanScoresLocked(now)
	}
}

// pruneBannedIPsLocked drops ended bans, and the bans that end first while the map is at its cap.
// The caller holds banLock.
func (p *PeerServer) pruneBannedIPsLocked(now time.Time) {
	for ip, expiry := range p.bannedIPs {
		if !now.Before(expiry) {
			delete(p.bannedIPs, ip)
		}
	}
	if len(p.bannedIPs) >= maxBannedIPs {
		evictOldestTimeMapEntries(p.bannedIPs, batchEvictionTarget(maxBannedIPs))
	}
}
