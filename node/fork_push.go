package node

import (
	"encoding/json"
	"flag"
	"math/big"
	"strings"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
)

const (
	// MsgPushBlocks carries a contiguous run of blocks pushed by a peer that holds a heavier chain
	// than the receiver. It lets a node without an inbound-reachable port propagate its chain over
	// the connection it opened itself. Older nodes ignore unknown message types.
	MsgPushBlocks = "PUSH_BLOCKS"

	// MaxPushBlocks bounds the blocks sent to one peer per push round.
	MaxPushBlocks = 1000

	// maxPushSessions bounds concurrent staged fork-push sessions across remote peers.
	maxPushSessions = 64

	// MaxPushSessionBytes bounds cumulative canonical block bytes buffered per fork-push session.
	MaxPushSessionBytes = 32 * 1024 * 1024

	// pushSessionIdleTimeout ends a staged session that receives no further chunk.
	pushSessionIdleTimeout = 30 * time.Second
	// pushSessionMaxAge ends a staged session however often it is extended. A pusher sends chunks of
	// up to MaxBlockRangeResponseBytes with a 15-second write deadline each, so even the largest
	// session is complete within about four minutes.
	pushSessionMaxAge = 5 * time.Minute

	pushCooldown     = 30 * time.Second
	maxPushCooldowns = 4096
)

// maxPushSessionsTotalBytes bounds canonical block bytes staged across all fork-push sessions, so
// many sessions cannot together hold maxPushSessions × MaxPushSessionBytes. A variable so tests can
// exercise the cap without building tens of MiB of blocks.
var maxPushSessionsTotalBytes = 64 * 1024 * 1024

// maxHeaderMinerLen is the longest Miner field a valid header carries (BIP-173 address limit).
const maxHeaderMinerLen = 90

// headerFieldsWellFormed checks, without hashing, that b is not a Genesis-height block and that its
// header fields have the sizes every valid block has. It bounds the header that a peer can make
// this node hash to a few hundred bytes. An empty Target is let through because it is hashed as the
// target derived from Difficulty, so core.CheckHeaderBinding has to classify such a copy.
func headerFieldsWellFormed(b *core.Block) bool {
	return b.Index > 0 &&
		len(b.Hash) == 64 && len(b.PrevHash) == 64 && len(b.MerkleRoot) == 64 &&
		len(b.Miner) <= maxHeaderMinerLen &&
		(b.Target == "" || core.IsCanonicalTargetHex(b.Target))
}

// belowReorgWindow reports whether a block at height index cannot join a branch that ResolveFork
// would adopt over a local tip at height tip: the branch forks at index-1 or lower, which is
// already more than MaxReorganizationDepth blocks below the tip.
func belowReorgWindow(index, tip int) bool {
	return tip-(index-1) > core.MaxReorganizationDepth
}

// headerPoWHash recomputes the block hash and checks it with headerMeetsPoW.
func headerPoWHash(b core.Block) (string, bool) {
	calcHash, err := b.CalculateHashWithError()
	if err != nil || !headerMeetsPoW(&b, calcHash) {
		return "", false
	}
	return calcHash, true
}

// headerMeetsClaimedTarget checks that calcHash, the computed hash of b's header, is the hash b
// claims, and that the claimed target is well formed and met by the hash.
func headerMeetsClaimedTarget(b *core.Block, calcHash string) bool {
	if b.Hash == "" || b.Hash != calcHash {
		return false
	}
	// GetTarget falls back to Difficulty when Target does not decode, but the header hash commits
	// to the malformed string, so the two must not be mixed.
	if b.Target != "" && !core.IsCanonicalTargetHex(b.Target) {
		return false
	}
	target := b.GetTarget()
	return target != nil && target.Sign() > 0 && core.HashMeetsTarget(calcHash, target)
}

// firstBlockWithoutWork returns the position of the first block whose header is malformed or fails
// headerMeetsClaimedTarget, or -1 when every header carries the work it claims.
//
// Unlike headerMeetsPoW it does not apply the network target limit, because it screens historical
// blocks: the difficulty adjustment right after Testnet switched to ArmaxHash v1 produced valid
// blocks (#521-#545) whose targets are above that limit, and a node syncing from Genesis has to
// accept them. An easy target gains a sender nothing, since it counts as equally little chainwork
// and ResolveFork checks every target against the difficulty schedule.
func firstBlockWithoutWork(blocks []core.Block) int {
	for i := range blocks {
		b := &blocks[i]
		if !headerFieldsWellFormed(b) {
			return i
		}
		calcHash, err := b.CalculateHashWithError()
		if err != nil || !headerMeetsClaimedTarget(b, calcHash) {
			return i
		}
	}
	return -1
}

// mayExceedTargetLimit reports whether a block at height index can be valid with a target above the
// network limit, which is the case early in the ArmaxHash v1 era (see firstBlockWithoutWork).
func mayExceedTargetLimit(index int) bool {
	return core.IsArmaxHashActive(index) && !core.IsArmaxHashV2Active(index)
}

// headerMeetsPoW is headerMeetsClaimedTarget plus the network limit on the claimed target. It does
// not validate the difficulty schedule or the block body.
func headerMeetsPoW(b *core.Block, calcHash string) bool {
	if !headerMeetsClaimedTarget(b, calcHash) {
		return false
	}

	// Maximum allowable target ceiling (minimum network difficulty) [T3]
	maxAllowedTarget := core.GetPowLimit()
	if core.IsAnyArmaxHashActive(b.Index) {
		maxAllowedTarget = core.GetArmaxHashPowLimit()
	}
	if flag.Lookup("test.v") != nil && !core.GetActiveNetwork().IsMainnet {
		if maxAllowedTarget.Cmp(core.DifficultyToTarget(1)) < 0 {
			maxAllowedTarget = core.DifficultyToTarget(1)
		}
	}

	return b.GetTarget().Cmp(maxAllowedTarget) <= 0
}

type pushBufferSession struct {
	ancestor   int
	blocks     []core.Block
	totalBytes int
	lastSeen   time.Time // last chunk
	startedAt  time.Time // first chunk, kept when the session is extended
}

// stagePushSession stores sess as the only staged session of the sender identified by key.
//
// When maxPushSessionsTotalBytes is exceeded, the largest session gives way, and sess is refused if
// that is sess itself. A few senders with large branches therefore cannot crowd out the others,
// however often they refresh their sessions. When maxPushSessions is reached, the least recently
// seen session gives way.
func (p *PeerServer) stagePushSession(key string, sess *pushBufferSession) {
	p.pushSessionsMu.Lock()
	defer p.pushSessionsMu.Unlock()
	if p.pushSessions == nil {
		p.pushSessions = make(map[string]*pushBufferSession)
	}
	p.cleanupExpiredPushSessionsLocked()
	delete(p.pushSessions, key)
	if sess.totalBytes > maxPushSessionsTotalBytes {
		return
	}

	stagedBytes := 0
	largestKey, oldestKey := "", ""
	for k, s := range p.pushSessions {
		stagedBytes += s.totalBytes
		if largest := p.pushSessions[largestKey]; largest == nil || s.totalBytes > largest.totalBytes ||
			(s.totalBytes == largest.totalBytes && s.lastSeen.Before(largest.lastSeen)) {
			largestKey = k
		}
		if oldest := p.pushSessions[oldestKey]; oldest == nil || s.lastSeen.Before(oldest.lastSeen) {
			oldestKey = k
		}
	}
	if stagedBytes+sess.totalBytes > maxPushSessionsTotalBytes {
		if sess.totalBytes > p.pushSessions[largestKey].totalBytes {
			return
		}
		// The staged sessions fit the budget, so removing one at least as large as sess is enough.
		delete(p.pushSessions, largestKey)
	} else if len(p.pushSessions) >= maxPushSessions {
		delete(p.pushSessions, oldestKey)
	}
	p.pushSessions[key] = sess
}

// cleanupExpiredPushSessionsLocked drops sessions that received no chunk for pushSessionIdleTimeout
// or are older than pushSessionMaxAge. The caller holds p.pushSessionsMu.
func (p *PeerServer) cleanupExpiredPushSessionsLocked() {
	now := time.Now()
	for key, sess := range p.pushSessions {
		if now.Sub(sess.lastSeen) > pushSessionIdleTimeout || now.Sub(sess.startedAt) > pushSessionMaxAge {
			delete(p.pushSessions, key)
		}
	}
}

// handlePushedBlocks applies blocks pushed by a peer. A run that extends the local tip is appended;
// a run that branches off the active chain is adopted only through ResolveFork, which enforces the
// strictly-greater chainwork rule, reorg depth limit and full block validation. Multi-chunk reorgs
// are staged in a peer buffer until cumulative chainwork is sufficient to reorganize [HIGH-07].
// Staging is bounded to one session per sender, a global byte budget, and fork points within
// MaxReorganizationDepth of the local tip.
func (p *PeerServer) handlePushedBlocks(blocks []core.Block, remoteIP, remoteAddr string) {
	if p.Blockchain == nil || len(blocks) == 0 {
		return
	}
	if len(blocks) > SyncChunkSize {
		p.AddBanScore(remoteIP, 20)
		return
	}
	// The fork point is below the last block, so a run that ends below the reorganization window
	// cannot be adopted. Refuse it before hashing its headers; see the same check on the fork point
	// below for why this is no misbehaviour.
	p.Blockchain.Lock.RLock()
	localTip := len(p.Blockchain.Chain) - 1
	p.Blockchain.Lock.RUnlock()
	if last := blocks[len(blocks)-1].Index; belowReorgWindow(last, localTip) {
		debugLogf("[P2P] PUSH_BLOCKS from %s refused: last block #%d is below the reorganization window of tip #%d", remoteAddr, last, localTip)
		return
	}
	incomingBytes := 0
	for i := range blocks {
		if i > 0 && (blocks[i].Index != blocks[i-1].Index+1 || blocks[i].PrevHash != blocks[i-1].Hash) {
			p.AddBanScore(remoteIP, 20)
			return
		}
		if !headerFieldsWellFormed(&blocks[i]) {
			p.AddBanScore(remoteIP, 20)
			return
		}
		if _, ok := headerPoWHash(blocks[i]); !ok {
			p.AddBanScore(remoteIP, 20)
			return
		}
		incomingBytes += blocks[i].Size()
		if incomingBytes > MaxPushSessionBytes {
			p.AddBanScore(remoteIP, 20)
			return
		}
	}

	p.pushMu.Lock()
	defer p.pushMu.Unlock()

	var candidateBranch []core.Block
	var effectiveAncestor int
	var candidateBytes int
	startedAt := time.Now()

	// Sessions are keyed by the sender's IPv4 address or IPv6 /64, not by ip:port, so reconnecting
	// from new ports or addresses cannot open more than one staged session per sender.
	sessionKey := clientSourceKey(remoteIP)
	p.pushSessionsMu.Lock()
	if p.pushSessions == nil {
		p.pushSessions = make(map[string]*pushBufferSession)
	}
	p.cleanupExpiredPushSessionsLocked()
	if session, hasSession := p.pushSessions[sessionKey]; hasSession && len(session.blocks) > 0 {
		lastSessionBlock := session.blocks[len(session.blocks)-1]
		if blocks[0].Index == lastSessionBlock.Index+1 && blocks[0].PrevHash == lastSessionBlock.Hash {
			// Contiguous continuation of an active session. The staged copy is left untouched
			// here and replaced as a whole when the extended branch is staged again.
			if len(session.blocks)+len(blocks) > MaxPushBlocks || session.totalBytes+incomingBytes > MaxPushSessionBytes {
				delete(p.pushSessions, sessionKey)
				p.pushSessionsMu.Unlock()
				p.AddBanScore(remoteIP, 20)
				return
			}
			candidateBranch = make([]core.Block, 0, len(session.blocks)+len(blocks))
			candidateBranch = append(candidateBranch, session.blocks...)
			candidateBranch = append(candidateBranch, blocks...)
			effectiveAncestor = session.ancestor
			startedAt = session.startedAt
			candidateBytes = session.totalBytes + incomingBytes
		}
	}
	p.pushSessionsMu.Unlock()

	dropSession := func() {
		p.pushSessionsMu.Lock()
		delete(p.pushSessions, sessionKey)
		p.pushSessionsMu.Unlock()
	}

	p.Blockchain.Lock.RLock()
	chain := p.Blockchain.Chain
	currentLen := len(chain)
	expectedTip := p.Blockchain.GetLatestBlockUnsafe().Hash // tip the candidate is judged against
	if candidateBranch == nil {
		// New or standalone push: drop the prefix we already have and require it to connect.
		for len(blocks) > 0 && blocks[0].Index < currentLen && chain[blocks[0].Index].Hash == blocks[0].Hash {
			blocks = blocks[1:]
		}
		if len(blocks) == 0 {
			p.Blockchain.Lock.RUnlock()
			return
		}
		ancestor := blocks[0].Index - 1
		if ancestor < 0 || ancestor >= currentLen || chain[ancestor].Hash != blocks[0].PrevHash {
			p.Blockchain.Lock.RUnlock()
			return
		}
		effectiveAncestor = ancestor
		candidateBranch = blocks
	}
	// A branch forking deeper than MaxReorganizationDepth below our tip can never be adopted by
	// ResolveFork, so it is refused before any staging. Honest pushers apply the same bound from
	// their side; the difference in tip heights is not misbehaviour, so there is no ban score.
	if effectiveAncestor < 0 || effectiveAncestor >= currentLen || currentLen-1-effectiveAncestor > core.MaxReorganizationDepth {
		p.Blockchain.Lock.RUnlock()
		dropSession()
		debugLogf("[P2P] PUSH_BLOCKS from %s refused: fork point #%d is deeper than %d blocks below tip #%d",
			remoteAddr, effectiveAncestor, core.MaxReorganizationDepth, currentLen-1)
		return
	}
	// Chainwork is additive per block, so the candidate beats the local chain exactly when its
	// branch outweighs our blocks above the fork point: O(reorg depth + branch), no Genesis copy.
	var localSuffixWork *big.Int
	if effectiveAncestor < currentLen-1 {
		localSuffixWork = core.CalculateChainwork(chain[effectiveAncestor+1:])
	}
	p.Blockchain.Lock.RUnlock()

	if candidateBytes == 0 {
		for i := range candidateBranch {
			candidateBytes += candidateBranch[i].Size()
			if candidateBytes > MaxPushSessionBytes {
				p.AddBanScore(remoteIP, 20)
				return
			}
		}
	}

	// 1. If candidate branch directly extends the current active chain tip
	if effectiveAncestor == currentLen-1 {
		dropSession()

		for _, blk := range candidateBranch {
			ok, addErr := p.Blockchain.ValidateAndAddBlockWithError(blk)
			if !ok {
				if p.tipMovedFrom(expectedTip) {
					debugLogf("[P2P] PUSH_BLOCKS from %s stopped at #%d: the tip moved meanwhile: %v", remoteAddr, blk.Index, addErr)
					return
				}
				p.handleBlockValidationError(remoteIP, p.boundBlockHash(&blk), addErr)
				return
			}
			p.markBlockSeen(blk.Hash)
			expectedTip = blk.Hash
		}
		tip := candidateBranch[len(candidateBranch)-1]
		core.LogInfo(core.LogCategorySync, "Applied %d pushed blocks from %s, new height #%d", len(candidateBranch), remoteAddr, tip.Index)
		go p.RelayBlock(tip, remoteAddr)
		p.processOrphans(tip.Hash)
		p.processOrphanTxs()
		return
	}

	// 2. Candidate branch is a reorganization
	if core.CalculateChainwork(candidateBranch).Cmp(localSuffixWork) <= 0 {
		// Heavier chain not yet reached; stage in session buffer awaiting subsequent chunks [HIGH-07]
		p.stagePushSession(sessionKey, &pushBufferSession{
			ancestor:   effectiveAncestor,
			blocks:     append([]core.Block(nil), candidateBranch...),
			totalBytes: candidateBytes,
			lastSeen:   time.Now(),
			startedAt:  startedAt,
		})
		debugLogf("[P2P] PUSH_BLOCKS from %s staged (%d blocks, height #%d..#%d), awaiting remaining chunks",
			remoteAddr, len(candidateBranch), candidateBranch[0].Index, candidateBranch[len(candidateBranch)-1].Index)
		return
	}

	// Candidate branch has greater cumulative chainwork! Execute reorganization.
	dropSession()

	if err := p.Blockchain.ResolveFork(effectiveAncestor, candidateBranch); err != nil {
		if !strings.Contains(err.Error(), "chainwork") && !p.tipMovedFrom(expectedTip) {
			p.handleBlockValidationError(remoteIP, "", err)
		}
		debugLogf("[P2P] PUSH_BLOCKS from %s not applied: %v", remoteAddr, err)
		return
	}

	tip := candidateBranch[len(candidateBranch)-1]
	for _, blk := range candidateBranch {
		p.markBlockSeen(blk.Hash)
	}
	core.LogInfo(core.LogCategorySync, "Applied %d pushed blocks from %s across reorg, new height #%d", len(candidateBranch), remoteAddr, tip.Index)
	go p.RelayBlock(tip, remoteAddr)
	p.processOrphans(tip.Hash)
	p.processOrphanTxs()
}

// prunePushCooldownsLocked drops expired push cooldowns and caps the map size.
// The caller holds p.pushCooldownMu.
func (p *PeerServer) prunePushCooldownsLocked(now time.Time) {
	for addr, last := range p.pushCooldowns {
		if now.Sub(last) >= pushCooldown {
			delete(p.pushCooldowns, addr)
		}
	}
	if len(p.pushCooldowns) > maxPushCooldowns {
		evictOldestTimeMapEntries(p.pushCooldowns, batchEvictionTarget(maxPushCooldowns))
	}
}

// pushCooldownElapsed reports whether a push to peerAddr is allowed and records the attempt.
func (p *PeerServer) pushCooldownElapsed(peerAddr string) bool {
	p.pushCooldownMu.Lock()
	defer p.pushCooldownMu.Unlock()
	if p.pushCooldowns == nil {
		p.pushCooldowns = make(map[string]time.Time)
	}
	now := time.Now()
	if last, ok := p.pushCooldowns[peerAddr]; ok && now.Sub(last) < pushCooldown {
		return false
	}
	if _, known := p.pushCooldowns[peerAddr]; !known && len(p.pushCooldowns) >= maxPushCooldowns {
		p.prunePushCooldownsLocked(now)
	}
	p.pushCooldowns[peerAddr] = now
	return true
}

// shouldPushTo decides whether this node holds a chain a peer is missing. A peer one block behind is
// ordinary propagation lag and is left alone.
func shouldPushTo(localHeight int, peerHeight int, localWorkGreater bool) bool {
	if !localWorkGreater {
		return false
	}
	return peerHeight >= localHeight || localHeight-peerHeight >= 2
}

// pushChainToPeer finds the common ancestor with a peer and sends our branch as PUSH_BLOCKS over a
// connection we dial ourselves, so it works when the peer cannot dial us back.
func (p *PeerServer) pushChainToPeer(peerAddress string, peerHeight int) {
	if p.Blockchain == nil || p.isShuttingDown() || !p.pushCooldownElapsed(peerAddress) {
		return
	}

	forkResp, err := p.QueryPeer(peerAddress, Message{
		NetworkID: p.GetNetworkID(),
		Type:      "GET_FORKPOINT",
		Payload:   ForkpointRequest{Locators: p.GenerateBlockLocators()},
	}, 5*time.Second)
	if err != nil || forkResp == nil || forkResp.Type != "FORKPOINT_RESPONSE" {
		return
	}
	fb, err := forkResp.PayloadBytes()
	if err != nil {
		return
	}
	var fp ForkpointResponse
	if json.Unmarshal(fb, &fp) != nil || fp.AncestorHeight < 0 {
		return
	}

	p.Blockchain.Lock.RLock()
	tip := p.Blockchain.GetLatestBlockUnsafe().Index
	if fp.AncestorHeight >= tip || tip-fp.AncestorHeight > core.MaxReorganizationDepth {
		p.Blockchain.Lock.RUnlock()
		return
	}
	count := tip - fp.AncestorHeight
	if count <= 0 {
		p.Blockchain.Lock.RUnlock()
		return
	}
	if count > MaxPushBlocks {
		count = MaxPushBlocks
	}
	end := fp.AncestorHeight + count
	if fp.AncestorHeight+1 < 0 || end >= len(p.Blockchain.Chain) {
		p.Blockchain.Lock.RUnlock()
		return
	}
	pending := make([]core.Block, count)
	copy(pending, p.Blockchain.Chain[fp.AncestorHeight+1:end+1])
	p.Blockchain.Lock.RUnlock()

	conn, release, err := p.DialPeer(peerAddress, 15*time.Second)
	if err != nil {
		return
	}
	quitCh, unregisterStream, ok := p.registerStreamConn(conn)
	if !ok {
		_ = conn.Close()
		release()
		return
	}
	defer func() {
		unregisterStream()
		_ = conn.Close()
		release()
	}()

	core.LogInfo(core.LogCategorySync, "Pushing %d blocks (#%d..#%d) to peer %s", len(pending), pending[0].Index, end, peerAddress)
	for len(pending) > 0 {
		if p.isShuttingDown() {
			return
		}
		n, size := 0, 0
		for n < len(pending) && n < SyncChunkSize {
			bs := pending[n].Size()
			if n > 0 && size+bs > MaxBlockRangeResponseBytes {
				break
			}
			size += bs
			n++
		}
		data, err := json.Marshal(Message{
			NetworkID: p.GetNetworkID(),
			Type:      MsgPushBlocks,
			Payload:   BlockRangeResponse{FromIndex: pending[0].Index, ToIndex: pending[n-1].Index, Blocks: pending[:n]},
		})
		if err != nil {
			return
		}
		_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		if _, err := conn.Write(append(data, '\n')); err != nil {
			return
		}
		pending = pending[n:]
		if quitCh != nil {
			timer := time.NewTimer(50 * time.Millisecond)
			select {
			case <-timer.C:
			case <-quitCh:
				timer.Stop()
				return
			}
		} else {
			time.Sleep(50 * time.Millisecond)
		}
	}
}
