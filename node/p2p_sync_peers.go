package node

import (
	"errors"
	"fmt"
	"math/big"
	"sort"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
)

const (
	// maxChainworkDigits bounds the decimal chainwork accepted from a peer. Parsing decimal digits
	// into a big.Int is superlinear, and 128 digits is far above the total work of any real chain.
	maxChainworkDigits = 128
	// maxSyncCandidatesPerRound is how many peers that claim more work SyncBestPeer tries per round.
	maxSyncCandidatesPerRound = 3
	// maxSyncFailovers is how many alternative peers one chain sync may switch to.
	maxSyncFailovers = 3

	// syncFailureBaseCooldown is the pause after the first sync in which a peer delivered nothing.
	// It doubles with each consecutive failure up to syncFailureMaxCooldown.
	syncFailureBaseCooldown = 30 * time.Second
	syncFailureMaxCooldown  = 10 * time.Minute
	// syncClaimRefutedAfter is the number of consecutive failures after which the claim of a peer to
	// be ahead no longer delays the end of the initial sync. One failure can be a network problem.
	syncClaimRefutedAfter = 2
)

// syncBatchTimeout ends the download of one batch, so a peer that answers every request just before
// its timeout cannot occupy the sync worker indefinitely. It is a variable only for tests.
var syncBatchTimeout = 5 * time.Minute

var (
	// errPeerBanned is returned for outbound traffic to a host this node has banned.
	errPeerBanned = errors.New("peer is banned")
	// errSegmentDetached reports a block range that does not connect to the blocks before it. An
	// honest peer on another branch answers like this, so it carries no penalty.
	errSegmentDetached = errors.New("block range does not connect to the previous block")
)

// syncOutcome is the result of one chain sync attempt with a peer.
type syncOutcome int

const (
	// syncSkipped means that the attempt did not run, or ended for a reason local to this node.
	syncSkipped syncOutcome = iota
	// syncNotAhead means that the peer has no more work than the local chain.
	syncNotAhead
	// syncDelivered means that blocks from the peer were adopted.
	syncDelivered
	// syncFailed means that the peer claimed more work but none of its blocks were adopted.
	syncFailed
)

// syncFailure records consecutive syncs in which a host claimed more work but delivered nothing.
type syncFailure struct {
	count int
	until time.Time // end of the cooldown
}

// active reports whether the record still counts. It lapses one maximum cooldown after its own
// cooldown ended, so occasional failures of an honest peer do not add up.
func (f syncFailure) active(now time.Time) bool {
	return f.count > 0 && now.Before(f.until.Add(syncFailureMaxCooldown))
}

// syncCandidate is a peer that claims more work than the local chain.
type syncCandidate struct {
	addr      string
	height    int
	chainwork *big.Int
}

// parsePeerChainwork parses the decimal chainwork claimed by a peer. It accepts only ASCII digits,
// at most maxChainworkDigits of them, and checks this before the conversion.
func parsePeerChainwork(s string) (*big.Int, bool) {
	if s == "" || len(s) > maxChainworkDigits {
		return nil, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return nil, false
		}
	}
	return new(big.Int).SetString(s, 10)
}

// claimsMoreWork reports whether a claimed tip is ahead of the local one: more chainwork, or equal
// chainwork at a greater height.
func claimsMoreWork(claimedCW *big.Int, claimedHeight int, localCW *big.Int, localHeight int) bool {
	cmp := claimedCW.Cmp(localCW)
	return cmp > 0 || (cmp == 0 && claimedHeight > localHeight)
}

// isPeerBanned reports whether the host of peerAddress is banned.
func (p *PeerServer) isPeerBanned(peerAddress string) bool {
	return p.IsBanned(extractHost(peerAddress))
}

// isLocalOutboundError reports whether an outbound request failed because of this node's own limits
// or state, which says nothing about the peer.
func (p *PeerServer) isLocalOutboundError(err error) bool {
	return p.isShuttingDown() || errors.Is(err, errOutboundLimitExceeded) || errors.Is(err, errPeerBanned)
}

// noteSyncFailure drops the claim of a peer that claimed more work but delivered nothing, and pauses
// syncs with its host.
func (p *PeerServer) noteSyncFailure(peerAddress string) {
	key := peerTipClaimKey(peerAddress)
	now := time.Now()

	p.syncStateMu.Lock()
	defer p.syncStateMu.Unlock()
	delete(p.peerTipClaims, key)

	f := p.syncFailures[key]
	if !f.active(now) {
		f.count = 0
	}
	f.count++
	cooldown := syncFailureMaxCooldown
	if shift := f.count - 1; shift < 5 {
		cooldown = min(syncFailureBaseCooldown<<shift, syncFailureMaxCooldown)
	}
	f.until = now.Add(cooldown)

	if p.syncFailures == nil {
		p.syncFailures = make(map[string]syncFailure)
	}
	if _, exists := p.syncFailures[key]; !exists && len(p.syncFailures) >= maxPeerTipClaims {
		var oldestKey string
		var oldest time.Time
		for k, old := range p.syncFailures {
			if oldestKey == "" || old.until.Before(oldest) {
				oldestKey, oldest = k, old.until
			}
		}
		delete(p.syncFailures, oldestKey)
	}
	p.syncFailures[key] = f
}

// clearSyncFailure forgets the failures of a peer after a complete sync.
func (p *PeerServer) clearSyncFailure(peerAddress string) {
	p.syncStateMu.Lock()
	delete(p.syncFailures, peerTipClaimKey(peerAddress))
	p.syncStateMu.Unlock()
}

// syncFailureCount returns the consecutive failures that still count against the host of a peer.
func (p *PeerServer) syncFailureCount(peerAddress string) int {
	p.syncStateMu.RLock()
	defer p.syncStateMu.RUnlock()
	if f := p.syncFailures[peerTipClaimKey(peerAddress)]; f.active(time.Now()) {
		return f.count
	}
	return 0
}

// isSyncCoolingDown reports whether syncs with the host of a peer are paused after a failure.
func (p *PeerServer) isSyncCoolingDown(peerAddress string) bool {
	p.syncStateMu.RLock()
	defer p.syncStateMu.RUnlock()
	return time.Now().Before(p.syncFailures[peerTipClaimKey(peerAddress)].until)
}

// rankSyncCandidates orders the candidates that may be tried now by claimed work, then height. Each
// host appears once, so one host cannot fill the round through several ports.
func (p *PeerServer) rankSyncCandidates(candidates []syncCandidate) []syncCandidate {
	ranked := make([]syncCandidate, 0, len(candidates))
	for _, c := range candidates {
		if !p.isSyncCoolingDown(c.addr) {
			ranked = append(ranked, c)
		}
	}
	sort.SliceStable(ranked, func(i, j int) bool {
		if cmp := ranked[i].chainwork.Cmp(ranked[j].chainwork); cmp != 0 {
			return cmp > 0
		}
		return ranked[i].height > ranked[j].height
	})
	hosts := make(map[string]bool, len(ranked))
	unique := ranked[:0]
	for _, c := range ranked {
		if key := peerTipClaimKey(c.addr); !hosts[key] {
			hosts[key] = true
			unique = append(unique, c)
		}
	}
	return unique
}

// syncClaimsSettled reports whether every claim to be ahead was either met by the local chain or
// refuted by repeated failures to deliver.
func (p *PeerServer) syncClaimsSettled(candidates []syncCandidate, localCW *big.Int, localHeight int) bool {
	for _, c := range candidates {
		if claimsMoreWork(c.chainwork, c.height, localCW, localHeight) && p.syncFailureCount(c.addr) < syncClaimRefutedAfter {
			return false
		}
	}
	return true
}

// isLocalAncestor reports whether hash is the local block at height.
func (p *PeerServer) isLocalAncestor(height int, hash string) bool {
	p.Blockchain.Lock.RLock()
	defer p.Blockchain.Lock.RUnlock()
	return height >= 0 && height < len(p.Blockchain.Chain) && p.Blockchain.Chain[height].Hash == hash
}

// nextFailoverPeer picks another peer to continue a sync at block from and adds its host to tried.
// It returns "" once maxSyncFailovers peers were used or no suitable peer is left. Verified peers
// are preferred, and peers known to be below from are skipped.
func (p *PeerServer) nextFailoverPeer(tried map[string]bool, from int) string {
	if len(tried) > maxSyncFailovers {
		return ""
	}
	fallback := ""
	for _, peer := range p.GetDialablePeers() {
		if peer == "" || tried[peerTipClaimKey(peer)] || !p.isRelayTarget(peer) || p.isSyncCoolingDown(peer) {
			continue
		}
		p.syncStateMu.RLock()
		claim, known := p.peerTipClaims[peerTipClaimKey(peer)]
		p.syncStateMu.RUnlock()
		if known && claim.height < from {
			continue
		}
		if p.isPeerVerified(peer) {
			tried[peerTipClaimKey(peer)] = true
			return peer
		}
		if fallback == "" {
			fallback = peer
		}
	}
	if fallback != "" {
		tried[peerTipClaimKey(fallback)] = true
	}
	return fallback
}

// fetchSyncSegment downloads blocks from..to from a peer and checks everything that can be checked
// without chain state: linkage to prevHash and within the segment, header fields and work.
//
// Invalid data is always penalised. claimed tells whether the peer itself announced these heights;
// a failover peer did not, so it is not penalised for having no blocks there.
func (p *PeerServer) fetchSyncSegment(peer string, from, to int, prevHash string, claimed bool) ([]core.Block, error) {
	fail := func(banScore int, format string, args ...any) ([]core.Block, error) {
		if banScore > 0 {
			p.AddBanScore(extractHost(peer), banScore)
		}
		if err := p.RecordPeerFailure(peer); err != nil {
			core.LogDebug(core.LogCategoryNet, "Failed to persist peer store on failure for %s: %v", peer, err)
		}
		return nil, fmt.Errorf(format, args...)
	}

	req := BlockRangeRequest{FromIndex: from, ToIndex: to}
	if p2pCompressionEnabled() {
		req.Accept = []string{encDeflate}
	}
	resp, err := p.QueryPeer(peer, Message{NetworkID: p.GetNetworkID(), Type: "GET_BLOCK_RANGE", Payload: req}, 15*time.Second)
	if err != nil {
		if p.isLocalOutboundError(err) {
			return nil, err
		}
		return fail(0, "GET_BLOCK_RANGE failed: %w", err)
	}
	payload, err := resp.PayloadBytes()
	if err != nil {
		return fail(0, "unreadable block range: %w", err)
	}
	br, err := decodeBlockRangeResponse(payload)
	if err != nil {
		return fail(0, "malformed block range: %w", err)
	}
	if err := p.expandSyncBlockRange(&br); err != nil {
		return fail(0, "bad compressed block range: %w", err)
	}
	if len(br.Blocks) > SyncChunkSize {
		return fail(0, "oversized block range: %d blocks", len(br.Blocks))
	}
	if len(br.Blocks) == 0 {
		if !claimed {
			return nil, errors.New("peer has no blocks in this range")
		}
		return fail(0, "empty block range")
	}

	// Validate the start index and the linkage of the received range [HIGH-09].
	if br.Blocks[0].Index != from {
		return fail(20, "block range starts at #%d", br.Blocks[0].Index)
	}
	for i := 1; i < len(br.Blocks); i++ {
		if br.Blocks[i].Index != br.Blocks[i-1].Index+1 || br.Blocks[i].PrevHash != br.Blocks[i-1].Hash {
			return fail(50, "block range is not contiguous at #%d", br.Blocks[i].Index)
		}
	}
	// Check the work of each segment as it arrives, before it is buffered and before its claimed
	// targets count towards the batch chainwork.
	if i := firstBlockWithoutWork(br.Blocks); i >= 0 {
		return fail(50, "invalid proof of work in block #%d", br.Blocks[i].Index)
	}
	if br.Blocks[0].PrevHash != prevHash {
		return nil, errSegmentDetached
	}
	return br.Blocks, nil
}
