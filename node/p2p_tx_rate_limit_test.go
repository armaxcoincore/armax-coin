//go:build testhooks

package node

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
)

// fundedTestTxs returns perSender valid transactions with consecutive nonces for each of senders
// accounts, which are funded on every chain.
func fundedTestTxs(t *testing.T, name string, senders, perSender int, chains ...*core.Blockchain) []core.Transaction {
	t.Helper()
	recipient := newTestAccount(t, name+"_recipient").Address
	txs := make([]core.Transaction, 0, senders*perSender)
	for s := range senders {
		sender := newTestAccount(t, fmt.Sprintf("%s_sender_%d", name, s))
		for _, bc := range chains {
			fundAccount(bc, sender.Address, 1000*core.CoinUnit)
		}
		for n := range perSender {
			tx := core.Transaction{
				Sender:    sender.Address,
				Recipient: recipient,
				Amount:    core.CoinUnit,
				Fee:       core.MinRelayFee * 20,
				Nonce:     int64(n + 1),
				Type:      core.TxTypeStandard,
			}
			if err := tx.Sign(sender.PrivKey); err != nil {
				t.Fatalf("sign: %v", err)
			}
			txs = append(txs, tx)
		}
	}
	return txs
}

// withBrokenSignature returns a copy of tx that is well formed but does not verify.
func withBrokenSignature(tx core.Transaction) core.Transaction {
	last := "0"
	if strings.HasSuffix(tx.Signature, "0") {
		last = "1"
	}
	tx.Signature = tx.Signature[:len(tx.Signature)-1] + last
	tx.InvalidateCache()
	return tx
}

func mempoolSize(bc *core.Blockchain) int {
	bc.Lock.RLock()
	defer bc.Lock.RUnlock()
	return len(bc.Mempool)
}

// inboundTestSession returns an established inbound session from remoteIP and the remote end of its
// connection.
func inboundTestSession(t *testing.T, remoteIP string) (*inboundConnSession, net.Conn) {
	t.Helper()
	local, remote := net.Pipe()
	t.Cleanup(func() { _ = local.Close(); _ = remote.Close() })
	return &inboundConnSession{
		conn:            local,
		remoteIP:        remoteIP,
		remoteAddr:      net.JoinHostPort(remoteIP, "40000"),
		identityChecked: true,
		readTimeout:     AuthenticatedIdleTimeout,
		deadline:        time.Now().Add(AuthenticatedIdleTimeout),
	}, remote
}

func testFrame(t *testing.T, ps *PeerServer, msgType string, payload any) []byte {
	t.Helper()
	frame, err := json.Marshal(Message{NetworkID: ps.GetNetworkID(), Type: msgType, Payload: payload})
	if err != nil {
		t.Fatalf("marshal %s: %v", msgType, err)
	}
	return frame
}

func TestTokenBucket(t *testing.T) {
	now := time.Now()
	var b tokenBucket
	taken := func(at time.Time) int {
		n := 0
		for b.take(at, 5, 2) {
			n++
		}
		return n
	}
	if n := taken(now); n != 5 {
		t.Fatalf("a new bucket gave %d tokens, want its burst of 5", n)
	}
	if n := taken(now.Add(1500 * time.Millisecond)); n != 3 {
		t.Fatalf("1.5 s at 2 per second gave %d tokens, want 3", n)
	}
	if n := taken(now.Add(time.Second)); n != 0 {
		t.Fatalf("a clock that went back gave %d tokens, want 0", n)
	}
	if n := taken(now.Add(time.Hour)); n != 5 {
		t.Fatalf("a long pause gave %d tokens, want the burst of 5", n)
	}
}

// TestAllowMessage_NewTxHasOwnSoftLimit checks that transactions do not use up the general limit, that
// an honest burst costs no ban score, and that a flood still ends in a ban.
func TestAllowMessage_NewTxHasOwnSoftLimit(t *testing.T) {
	const ip = "198.51.100.80"
	ps := &PeerServer{}
	allowed, dropped := 0, 0
	for range int(newTxBurst + newTxExcessBurst) {
		if ps.AllowMessage(ip, "NEW_TX") {
			allowed++
		} else {
			dropped++
		}
	}
	if allowed < int(newTxBurst) || dropped < int(newTxExcessBurst)/2 {
		t.Fatalf("%d allowed and %d dropped, want about %v and %v", allowed, dropped, newTxBurst, newTxExcessBurst)
	}
	if allowed < maxRebroadcastTxsPerCycle {
		t.Fatalf("only %d allowed, want a full rebroadcast round of %d", allowed, maxRebroadcastTxsPerCycle)
	}
	if score := ps.GetBanScore(ip); score != 0 {
		t.Fatalf("a burst added ban score %d, want 0", score)
	}
	for i := range 30 {
		if !ps.AllowMessage(ip, "GET_HEIGHT") {
			t.Fatalf("GET_HEIGHT %d refused: transactions used up the general limit", i+1)
		}
	}

	// A peer that sends nothing but transactions counts as active, so its limits are not forgotten.
	old := time.Now().Add(-2 * rateTrackerIdleTTL)
	tracker := ps.rateTrackers[ip]
	tracker.lastRefill, tracker.lastBlockRefill, tracker.lastBlockRangeRefill = old, old, old
	tracker.lastForkpointRefill, tracker.lastMempoolRefill = old, old
	ps.pruneStaleRuntimeMaps()
	if ps.rateTrackers[ip] != tracker {
		t.Fatal("cleanup dropped the limits of a peer that just sent transactions")
	}

	for range 200 {
		ps.AllowMessage(ip, "NEW_TX")
	}
	if !ps.IsBanned(ip) {
		t.Fatalf("a flood of NEW_TX was not banned (score %d)", ps.GetBanScore(ip))
	}
}

// TestNewTx_UnpacedRoundFromOlderPeer checks that a peer that sends a full rebroadcast round at once
// keeps a clean record and loses no transaction.
func TestNewTx_UnpacedRoundFromOlderPeer(t *testing.T) {
	ps, bc := newSyncTestNode(t)
	sess, _ := inboundTestSession(t, "198.51.100.81")
	txs := fundedTestTxs(t, "older", 4, maxRebroadcastTxsPerCycle/4, bc)
	for i, tx := range txs {
		if !ps.processInboundFrame(sess, testFrame(t, ps, "NEW_TX", tx), nil) {
			t.Fatalf("connection closed at transaction %d", i+1)
		}
	}
	if n := mempoolSize(bc); n != len(txs) {
		t.Errorf("mempool holds %d transactions, want %d", n, len(txs))
	}
	if score := ps.GetBanScore(sess.remoteIP); score != 0 {
		t.Errorf("ban score %d, want 0", score)
	}
}

// TestInboundHandshake_KeepsMessageLimits checks that connection attempts from many subnets neither
// reset the message limits of a peer nor grow without bound.
func TestInboundHandshake_KeepsMessageLimits(t *testing.T) {
	const ip = "198.51.100.82"
	subnetAddr := func(i int) string { return fmt.Sprintf("11.%d.%d.1:40000", i/256, i%256) }
	ps := &PeerServer{}
	ps.AllowMessage(ip, "GET_HEIGHT")
	ps.AddBanScore(ip, 40)
	tracker := ps.rateTrackers[ip]

	for i := range maxHandshakeTrackers - 1 {
		if !ps.allowInboundHandshake(subnetAddr(i)) {
			t.Fatalf("first attempt of subnet %d refused", i)
		}
	}
	const active = "198.51.100.1:40000"
	time.Sleep(20 * time.Millisecond) // so that active is the most recently used subnet
	ps.allowInboundHandshake(active)
	if n := len(ps.handshakeTrackers); n != maxHandshakeTrackers {
		t.Fatalf("%d handshake trackers, want %d", n, maxHandshakeTrackers)
	}
	ps.allowInboundHandshake(subnetAddr(maxHandshakeTrackers))
	if n, want := len(ps.handshakeTrackers), batchEvictionTarget(maxHandshakeTrackers)+1; n != want {
		t.Errorf("%d handshake trackers after a full map took one more, want %d", n, want)
	}
	if _, ok := ps.handshakeTrackers[extractSubnet(active)]; !ok {
		t.Error("the most recently used subnet was evicted")
	}
	if _, ok := ps.handshakeTrackers[extractSubnet(subnetAddr(0))]; ok {
		t.Error("the least recently used subnet was kept")
	}
	if len(ps.rateTrackers) != 1 || ps.rateTrackers[ip] != tracker {
		t.Error("connection attempts changed the message limits of a peer")
	}
	ps.pruneStaleRuntimeMaps()
	if score := ps.GetBanScore(ip); score != 40 {
		t.Errorf("ban score %d after the attempts, want 40", score)
	}
}

// TestBanScore_MalformedFramesAddUp checks that faults of a peer that never sent a valid message still
// count after several cleanup rounds.
func TestBanScore_MalformedFramesAddUp(t *testing.T) {
	const ip = "198.51.100.83"
	ps, _ := newSyncTestNode(t)
	sess, _ := inboundTestSession(t, ip)
	backdate := func(age time.Duration) {
		ps.banLock.Lock()
		defer ps.banLock.Unlock()
		entry := ps.banScores[ip]
		entry.updated = entry.updated.Add(-age)
		ps.banScores[ip] = entry
	}

	for range 5 {
		ps.processInboundFrame(sess, []byte(`{"type":`), nil)
	}
	backdate(3 * runtimeMapGCInterval)
	ps.pruneStaleRuntimeMaps()
	if score := ps.GetBanScore(ip); score != 50 {
		t.Fatalf("ban score %d after three cleanup intervals, want 50", score)
	}
	for range 5 {
		ps.processInboundFrame(sess, []byte(`{"type":`), nil)
	}
	if !ps.IsBanned(ip) {
		t.Fatalf("ten malformed frames did not lead to a ban (score %d)", ps.GetBanScore(ip))
	}

	// The score of a banned IP is kept, whatever its age.
	backdate(banScoreIdleTTL)
	ps.pruneStaleRuntimeMaps()
	if score := ps.GetBanScore(ip); score != 100 {
		t.Fatalf("ban score %d during the ban, want 100", score)
	}
}

func TestBanScore_ForgottenAfterIdleTime(t *testing.T) {
	const ip = "198.51.100.84"
	ps := &PeerServer{}
	ps.AddBanScore(ip, banScoreThreshold)
	if !ps.IsBanned(ip) {
		t.Fatal("not banned at the threshold")
	}

	// The ban has ended, and the cleanup has not run since.
	entry := ps.banScores[ip]
	entry.updated = entry.updated.Add(-DefaultBanDuration)
	ps.banScores[ip] = entry
	ps.bannedIPs[ip] = time.Now().Add(-time.Second)
	ps.AddBanScore(ip, 2)
	if score := ps.GetBanScore(ip); score != 2 || ps.IsBanned(ip) {
		t.Fatalf("score %d, banned %v after a minor fault, want 2 and false", score, ps.IsBanned(ip))
	}
	ps.AddBanScore(ip, 2)
	if score := ps.GetBanScore(ip); score != 4 {
		t.Fatalf("score %d after a second fault, want 4", score)
	}

	entry = ps.banScores[ip]
	entry.updated = entry.updated.Add(-banScoreIdleTTL)
	ps.banScores[ip] = entry
	ps.pruneStaleRuntimeMaps()
	if n := len(ps.banScores); n != 0 {
		t.Fatalf("%d expired scores kept, want 0", n)
	}
}

func TestBannedIPs_Bounded(t *testing.T) {
	t.Run("new ban", func(t *testing.T) {
		now := time.Now()
		ps := &PeerServer{bannedIPs: make(map[string]time.Time)}
		for i := range maxBannedIPs {
			ps.bannedIPs[fmt.Sprintf("old-%05d", i)] = now.Add(time.Hour + time.Duration(i)*time.Second)
		}
		ps.AddBanScore("198.51.100.85", banScoreThreshold)
		if n, want := len(ps.bannedIPs), batchEvictionTarget(maxBannedIPs)+1; n != want {
			t.Errorf("%d bans after a full list took one more, want %d", n, want)
		}
		if !ps.IsBanned("198.51.100.85") || !ps.IsBanned(fmt.Sprintf("old-%05d", maxBannedIPs-1)) {
			t.Error("the new ban or the ban that lasts longest was dropped")
		}
		if ps.IsBanned("old-00000") {
			t.Error("the ban that ends first was kept")
		}

		// Ended bans make room first.
		for ip := range ps.bannedIPs {
			ps.bannedIPs[ip] = now.Add(-time.Second)
		}
		for i := len(ps.bannedIPs); i < maxBannedIPs; i++ {
			ps.bannedIPs[fmt.Sprintf("new-%05d", i)] = now.Add(time.Hour)
		}
		active := maxBannedIPs - batchEvictionTarget(maxBannedIPs) - 1
		ps.AddBanScore("198.51.100.86", banScoreThreshold)
		if n := len(ps.bannedIPs); n != active+1 {
			t.Errorf("%d bans, want the %d active ones and the new one", n, active)
		}
	})

	t.Run("ban file", func(t *testing.T) {
		now := time.Now()
		dir := t.TempDir()
		stored := make(map[string]int64)
		for i := range maxBannedIPs + 10 {
			stored[fmt.Sprintf("ip-%05d", i)] = now.Add(time.Hour + time.Duration(i)*time.Second).Unix()
		}
		data, err := json.Marshal(stored)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, BansFile), data, 0o600); err != nil {
			t.Fatal(err)
		}
		ps := &PeerServer{peerStorePath: filepath.Join(dir, PeersFile)}
		ps.loadBans()
		if n := len(ps.bannedIPs); n > maxBannedIPs || n < batchEvictionTarget(maxBannedIPs) {
			t.Errorf("%d bans loaded, want at most %d", n, maxBannedIPs)
		}
		if !ps.IsBanned(fmt.Sprintf("ip-%05d", maxBannedIPs+9)) || ps.IsBanned("ip-00000") {
			t.Error("the bans that last longest must be kept")
		}
	})
}

// TestFullMaps_EvictInBatches checks that a full map makes room for many entries at once, so the sort
// behind an eviction does not run for every insertion.
func TestFullMaps_EvictInBatches(t *testing.T) {
	now := time.Now()
	ps := &PeerServer{
		seenTxs:      make(map[string]time.Time),
		seenBlks:     make(map[string]time.Time),
		relayedTxs:   make(map[string]map[string]time.Time),
		rateTrackers: make(map[string]*peerRateTracker),
		banScores:    make(map[string]banScoreEntry),
	}
	for name, tc := range map[string]struct {
		limit int
		fill  func(key string, age time.Duration)
		add   func(key string)
		has   func(key string) bool
		size  func() int
	}{
		"seen transactions": {
			maxSeenTxs,
			func(key string, age time.Duration) { ps.seenTxs[key] = now.Add(-age) },
			ps.markTxSeen,
			ps.isTxSeen,
			func() int { return len(ps.seenTxs) },
		},
		"seen blocks": {
			maxSeenBlks,
			func(key string, age time.Duration) { ps.seenBlks[key] = now.Add(-age) },
			ps.markBlockSeen,
			ps.isBlockSeen,
			func() int { return len(ps.seenBlks) },
		},
		"relayed transactions": {
			maxRelayedTxs,
			func(key string, age time.Duration) {
				ps.relayedTxs[key] = map[string]time.Time{"peer": now.Add(-age)}
			},
			func(key string) { ps.claimTxRelay(key, "peer") },
			func(key string) bool { return ps.relayedTxs[key] != nil },
			func() int { return len(ps.relayedTxs) },
		},
		"rate trackers": {
			maxRateTrackers,
			func(key string, age time.Duration) {
				ps.rateTrackers[key] = &peerRateTracker{lastRefill: now.Add(-age)}
			},
			func(key string) { ps.AllowMessage(key, "NEW_TX") },
			func(key string) bool { return ps.rateTrackers[key] != nil },
			func() int { return len(ps.rateTrackers) },
		},
		"ban scores": {
			maxBanScores,
			func(key string, age time.Duration) { ps.banScores[key] = banScoreEntry{10, now.Add(-age)} },
			func(key string) { ps.AddBanScore(key, 20) },
			func(key string) bool { return ps.GetBanScore(key) != 0 },
			func() int { return len(ps.banScores) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			for i := range tc.limit {
				tc.fill(fmt.Sprintf("old-%d", i), time.Duration(i+1)*time.Millisecond)
			}
			tc.add("new")
			size := tc.size()
			if size > tc.limit*9/10 || size < tc.limit*8/10 {
				t.Errorf("%d entries after a full map took one more, want 80-90%% of %d", size, tc.limit)
			}
			if !tc.has("new") || !tc.has("old-0") || tc.has(fmt.Sprintf("old-%d", tc.limit-1)) {
				t.Errorf("kept: new %v, newest %v, oldest %v; want true, true, false",
					tc.has("new"), tc.has("old-0"), tc.has(fmt.Sprintf("old-%d", tc.limit-1)))
			}
			for i := size; i < tc.limit; i++ {
				tc.add(fmt.Sprintf("more-%d", i))
			}
			if n := tc.size(); n != tc.limit {
				t.Errorf("%d entries, want the map to fill up to %d before it evicts again", n, tc.limit)
			}
		})
	}
}

func TestMempoolResponse_UnrequestedIgnored(t *testing.T) {
	ps, bc := newSyncTestNode(t)
	sess, _ := inboundTestSession(t, "198.51.100.87")
	txs := fundedTestTxs(t, "unrequested", 1, 3, bc)
	if !ps.processInboundFrame(sess, testFrame(t, ps, "MEMPOOL_RESPONSE", txs), nil) {
		t.Error("connection closed")
	}
	if n := mempoolSize(bc); n != 0 {
		t.Fatalf("%d transactions taken from an unrequested response, want 0", n)
	}
	ps.processInboundFrame(sess, testFrame(t, ps, "NEW_TX", txs[0]), nil)
	if n := mempoolSize(bc); n != 1 {
		t.Fatalf("mempool holds %d transactions after NEW_TX, want 1", n)
	}
}

func TestProcessIncomingTx_InvalidSignaturePenalised(t *testing.T) {
	ps, bc := newSyncTestNode(t)
	txs := fundedTestTxs(t, "signature", 1, 10, bc)

	t.Run("only a failed signature check counts", func(t *testing.T) {
		unknownAlg, short := txs[0], txs[0]
		unknownAlg.SigAlg = 0x7f
		short.Signature = short.Signature[2:]
		poor := fundedTestTxs(t, "poor", 1, 1)[0]
		for name, tx := range map[string]core.Transaction{"unknown algorithm": unknownAlg, "short signature": short, "no balance": poor} {
			tx.InvalidateCache()
			if ps.ProcessIncomingTx(tx, "198.51.100.88") {
				t.Errorf("%s: transaction accepted", name)
			}
			if score := ps.GetBanScore("198.51.100.88"); score != 0 {
				t.Errorf("%s: ban score %d, want 0", name, score)
			}
		}
		if ps.ProcessIncomingTx(withBrokenSignature(txs[0]), "198.51.100.88:19333") {
			t.Error("transaction with a broken signature accepted")
		}
		if score := ps.GetBanScore("198.51.100.88"); score != invalidTxSignatureBanScore {
			t.Errorf("ban score %d, want %d for the host", score, invalidTxSignatureBanScore)
		}
	})

	t.Run("mempool answer is abandoned once its sender is banned", func(t *testing.T) {
		var served []core.Transaction
		for range 3 {
			for _, tx := range txs {
				served = append(served, withBrokenSignature(tx))
			}
		}
		netID := ps.GetNetworkID()
		addr := startScriptedPeer(t, func(msg rawInboundMessage) *Message {
			if msg.Type != "GET_MEMPOOL" {
				return nil
			}
			return &Message{NetworkID: netID, Type: "MEMPOOL_RESPONSE", Payload: served}
		})
		storeVerifiedPeers(ps, addr)
		ps.SyncMempool()
		if score := ps.GetBanScore("127.0.0.1"); score != banScoreThreshold || !ps.isPeerBanned(addr) {
			t.Errorf("ban score %d, banned %v, want %d and true", score, ps.isPeerBanned(addr), banScoreThreshold)
		}
	})
}

// TestProcessIncomingTx_HeldCopiesSkipSignatureCheck sends copies of transactions this node already
// holds whose signature does not verify. They would add ban score if the signature was checked.
func TestProcessIncomingTx_HeldCopiesSkipSignatureCheck(t *testing.T) {
	const ip = "198.51.100.89"
	ps, bc := newSyncTestNode(t)
	txs := fundedTestTxs(t, "copies", 1, 3, bc)
	pending, orphan := txs[0], txs[2]
	if !ps.ProcessIncomingTx(pending, "198.51.100.90") || !ps.ProcessIncomingTx(orphan, "198.51.100.90") {
		t.Fatal("setup: transactions refused")
	}
	if mempoolSize(bc) != 1 || !ps.HasOrphanTx(orphan.HashHex()) {
		t.Fatal("setup: want one pending and one out-of-order transaction")
	}

	for name, tx := range map[string]core.Transaction{"pending": pending, "out of order": orphan} {
		broken := withBrokenSignature(tx)
		ps.ProcessIncomingTx(broken, ip)
		if score := ps.GetBanScore(ip); score != 0 {
			t.Errorf("%s: the signature of the copy was checked (ban score %d)", name, score)
		}
		if ps.isTxSeen(broken.WitnessHashHex()) {
			t.Errorf("%s: the unchecked copy was marked seen", name)
		}
	}

	// Once the orphan is given up, the transaction is accepted again.
	ps.orphanLock.Lock()
	ps.dropOrphanTxLocked(orphan.HashHex())
	ps.orphanLock.Unlock()
	if !ps.ProcessIncomingTx(orphan, ip) || !ps.HasOrphanTx(orphan.HashHex()) {
		t.Error("an evicted out-of-order transaction was not accepted again")
	}
	if !ps.ProcessIncomingTx(txs[1], ip) {
		t.Error("the missing transaction was refused")
	}
	waitUntil(t, "the out-of-order transaction to be admitted", 5*time.Second, func() bool { return mempoolSize(bc) == 3 })
}

func TestGetBlockRange_CompressionBounded(t *testing.T) {
	ps, bc := newSyncTestNode(t)
	appendTestDiff1Chain(t, bc, 20, core.GenesisMiner)
	blocks := bc.Chain[:20]
	if ps.compressRange(blocks, time.Time{}, nil) == "" {
		t.Fatal("setup: the test blocks do not compress")
	}

	releases := make([]func(), 0, maxConcurrentRangeCompress)
	for i := range maxConcurrentRangeCompress {
		release, ok := acquireSlot(ps.rangeCompressSem, time.Time{}, nil)
		if !ok {
			t.Fatalf("slot %d is still in use", i+1)
		}
		releases = append(releases, release)
	}
	if ps.compressRange(blocks, time.Now().Add(50*time.Millisecond), nil) != "" {
		t.Error("compressed without a free slot")
	}

	// A peer that asks meanwhile gets the same blocks uncompressed.
	sess, remote := inboundTestSession(t, "198.51.100.91")
	go ps.processInboundFrame(sess, testFrame(t, ps, "GET_BLOCK_RANGE", BlockRangeRequest{ToIndex: 9, Accept: []string{encDeflate}}), nil)
	_ = remote.SetReadDeadline(time.Now().Add(LargePayloadAcquireTimeout + 5*time.Second))
	line, err := bufio.NewReader(remote).ReadBytes('\n')
	if err != nil {
		t.Fatalf("no answer while all slots are busy: %v", err)
	}
	var answer struct{ Payload BlockRangeResponse }
	if err := json.Unmarshal(line, &answer); err != nil {
		t.Fatal(err)
	}
	if answer.Payload.Z != "" || len(answer.Payload.Blocks) != 10 {
		t.Errorf("answer has %d plain blocks and %d compressed bytes, want 10 plain blocks", len(answer.Payload.Blocks), len(answer.Payload.Z))
	}

	releases[0]()
	if ps.compressRange(blocks, time.Time{}, nil) == "" {
		t.Error("not compressed although a slot is free")
	}
}

func TestReserveTxSend(t *testing.T) {
	now := time.Now()
	ps := &PeerServer{}
	const peer = "198.51.100.92:19333"
	reserved := 0
	for {
		wait, ok := ps.reserveTxSend(peer, now)
		if !ok {
			break
		}
		if want := max(0, time.Duration(reserved+1-txSendBurst)*txSendInterval); wait != want {
			t.Fatalf("send %d waits %v, want %v", reserved+1, wait, want)
		}
		if reserved++; reserved > 10000 {
			t.Fatal("the number of waiting sends is not bounded")
		}
	}
	if reserved < maxRebroadcastTxsPerCycle {
		t.Errorf("only %d sends queued, want room for a round of %d", reserved, maxRebroadcastTxsPerCycle)
	}
	if wait, ok := ps.reserveTxSend("198.51.100.93:19333", now); !ok || wait != 0 {
		t.Errorf("another peer waits %v (accepted %v), want 0", wait, ok)
	}
	// Refused sends reserve nothing: one interval later exactly one more fits.
	for i := range 2 {
		if _, ok := ps.reserveTxSend(peer, now.Add(txSendInterval)); ok != (i == 0) {
			t.Errorf("send %d one interval later: accepted %v", i+1, ok)
		}
	}

	ps.pruneStaleRuntimeMaps()
	if len(ps.txSendSchedule) != 2 {
		t.Errorf("cleanup kept %d of 2 running schedules", len(ps.txSendSchedule))
	}
	for p := range ps.txSendSchedule {
		ps.txSendSchedule[p] = time.Now()
	}
	ps.pruneStaleRuntimeMaps()
	if len(ps.txSendSchedule) != 0 {
		t.Errorf("cleanup kept %d finished schedules", len(ps.txSendSchedule))
	}
	for i := range txSendBurst {
		if wait, ok := ps.reserveTxSend(peer, now.Add(time.Hour)); !ok || wait != 0 {
			t.Fatalf("send %d after a pause waits %v (accepted %v), want 0", i+1, wait, ok)
		}
	}
}

// TestTxSends_WithinLimitOfOlderPeers counts every transaction a peer receives against the general
// message limit, as versions without a NEW_TX limit do. Nothing may be dropped or cost ban score.
func TestTxSends_WithinLimitOfOlderPeers(t *testing.T) {
	const count = 40
	for name, send := range map[string]func(ps *PeerServer, addr string, txs []core.Transaction){
		"rebroadcast": func(ps *PeerServer, _ string, txs []core.Transaction) {
			ps.Blockchain.Lock.Lock()
			ps.Blockchain.Mempool = append(ps.Blockchain.Mempool, txs...)
			ps.Blockchain.Lock.Unlock()
			ps.RebroadcastMempool()
		},
		"relay": func(ps *PeerServer, _ string, txs []core.Transaction) {
			for _, tx := range txs {
				ps.RelayTransaction(tx, "")
			}
		},
		"broadcast": func(ps *PeerServer, addr string, txs []core.Transaction) {
			for _, tx := range txs {
				ps.BroadcastTransaction([]string{addr}, tx)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			ps, _ := newSyncTestNode(t)
			older := &PeerServer{}
			const self = "198.51.100.94"
			var mu sync.Mutex
			received, dropped := 0, 0
			var nonces []int64
			addr := startScriptedPeer(t, func(msg rawInboundMessage) *Message {
				mu.Lock()
				defer mu.Unlock()
				received++
				if !older.AllowMessage(self, "GET_HEIGHT") {
					dropped++
				}
				var tx core.Transaction
				_ = json.Unmarshal(msg.Payload, &tx)
				nonces = append(nonces, tx.Nonce)
				return nil
			})
			storeVerifiedPeers(ps, addr)

			sender, recipient := newTestAccount(t, "sender"), newTestAccount(t, "recipient")
			txs := make([]core.Transaction, count)
			for i := range txs {
				txs[i] = core.Transaction{Sender: sender.Address, Recipient: recipient.Address, Amount: core.CoinUnit, Fee: core.MinRelayFee, Nonce: int64(i + 1), Type: core.TxTypeStandard}
			}
			send(ps, addr, txs)
			waitUntil(t, "all transactions", 15*time.Second, func() bool {
				mu.Lock()
				defer mu.Unlock()
				return received == count
			})
			if score := older.GetBanScore(self); dropped != 0 || score != 0 {
				t.Errorf("the peer dropped %d of %d transactions and has ban score %d, want 0", dropped, count, score)
			}
			if name == "rebroadcast" {
				for i, nonce := range nonces {
					if nonce != int64(i+1) {
						t.Fatalf("transaction %d has nonce %d, want mempool order", i+1, nonce)
					}
				}
			}
		})
	}
}

// TestTxSends_FailedSendsAreOfferedAgain checks that a transaction that could not be sent stays
// available for a later round, and that an unreachable peer is not dialed once per transaction.
func TestTxSends_FailedSendsAreOfferedAgain(t *testing.T) {
	ps, bc := newSyncTestNode(t)
	ps.RequireTLS = true
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var mu sync.Mutex
	dials := 0
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			dials++
			mu.Unlock()
			_ = conn.Close()
		}
	}()
	addr := ln.Addr().String()
	storeVerifiedPeers(ps, addr)
	claims := func() int {
		ps.relayLock.Lock()
		defer ps.relayLock.Unlock()
		return len(ps.relayedTxs)
	}

	sender, recipient := newTestAccount(t, "sender"), newTestAccount(t, "recipient")
	tx := core.Transaction{Sender: sender.Address, Recipient: recipient.Address, Amount: core.CoinUnit, Fee: core.MinRelayFee, Type: core.TxTypeStandard}
	bc.Lock.Lock()
	for i := range 20 {
		tx.Nonce = int64(i + 1)
		bc.Mempool = append(bc.Mempool, tx)
	}
	bc.Lock.Unlock()
	ps.RebroadcastMempool()
	mu.Lock()
	if dials == 0 || dials > 3 {
		t.Errorf("%d dials for one round to an unreachable peer, want 1 to 3", dials)
	}
	before := dials
	mu.Unlock()
	if n := claims(); n != 0 {
		t.Errorf("%d transactions still count as sent, want 0", n)
	}

	// A full send queue refuses at once, without a dial, and releases the transaction as well.
	ps.txSendSchedule[addr] = time.Now().Add(time.Hour)
	if err := ps.sendTransaction(addr, Message{Type: "NEW_TX", Payload: tx}); !errors.Is(err, errTxSendBacklog) {
		t.Errorf("sendTransaction = %v, want %v", err, errTxSendBacklog)
	}
	ps.RelayTransaction(tx, "")
	waitUntil(t, "the refused relay to be released", 5*time.Second, func() bool { return claims() == 0 })
	mu.Lock()
	defer mu.Unlock()
	if dials != before {
		t.Errorf("%d dials for refused sends, want 0", dials-before)
	}
}

// TestSendTransaction_StopsWithServer checks that a send waiting for its slot does not delay a stop.
func TestSendTransaction_StopsWithServer(t *testing.T) {
	ps, _ := newSyncTestNode(t)
	go ps.StartServer()
	waitForPeerServer(t, ps)
	const peer = "198.51.100.95:19333"
	ps.relayLock.Lock()
	ps.txSendSchedule = map[string]time.Time{peer: time.Now().Add(maxTxSendWait)}
	ps.relayLock.Unlock()

	result := make(chan error, 1)
	go func() { result <- ps.sendTransaction(peer, Message{Type: "NEW_TX"}) }()
	waitUntil(t, "the send slot", 5*time.Second, func() bool {
		ps.relayLock.Lock()
		defer ps.relayLock.Unlock()
		return time.Until(ps.txSendSchedule[peer]) > maxTxSendWait
	})
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	ps.Stop()
	select {
	case err := <-result:
		if !errors.Is(err, errServerStopped) {
			t.Errorf("sendTransaction = %v, want %v", err, errServerStopped)
		}
	case <-time.After(maxTxSendWait / 2):
		t.Fatal("the send still waits after the server stopped")
	}
	if elapsed := time.Since(start); elapsed > maxTxSendWait/2 {
		t.Errorf("stopping took %v", elapsed)
	}
}

// TestHonestNodes_ExchangeFullMempools lets two nodes offer each other a full rebroadcast round at the
// same time. Both must end up with every transaction and without a mark against the other.
func TestHonestNodes_ExchangeFullMempools(t *testing.T) {
	psA, bcA := newSyncTestNode(t)
	bcB, err := core.NewBlockchainWithStoragePath(1, filepath.Join(t.TempDir(), "second.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bcB.Close() })
	psB := NewPeerServer(getFreePort(t), bcB, t.TempDir())
	t.Cleanup(psB.banPersistWg.Wait)
	psB.AllowPrivatePeers = true
	psB.RequireTLS = false
	t.Cleanup(psB.Stop)

	const senders = maxRebroadcastTxsPerCycle / core.MaxTxsPerSender
	for name, bc := range map[string]*core.Blockchain{"a": bcA, "b": bcB} {
		for _, tx := range fundedTestTxs(t, name, senders, core.MaxTxsPerSender, bcA, bcB) {
			if ok, msg := bc.AddTransaction(tx); !ok {
				t.Fatalf("AddTransaction: %s", msg)
			}
		}
	}
	for _, ps := range []*PeerServer{psA, psB} {
		go ps.StartServer()
		waitForPeerServer(t, ps)
	}
	storeVerifiedPeers(psA, "127.0.0.1:"+psB.Port)
	storeVerifiedPeers(psB, "127.0.0.1:"+psA.Port)

	var wg sync.WaitGroup
	for _, ps := range []*PeerServer{psA, psB} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ps.RebroadcastMempool()
		}()
	}
	wg.Wait()
	waitUntil(t, "both nodes to hold every transaction", 10*time.Second, func() bool {
		return mempoolSize(bcA) == 2*maxRebroadcastTxsPerCycle && mempoolSize(bcB) == 2*maxRebroadcastTxsPerCycle
	})
	for name, ps := range map[string]*PeerServer{"A": psA, "B": psB} {
		if score := ps.GetBanScore("127.0.0.1"); score != 0 || ps.IsBanned("127.0.0.1") {
			t.Errorf("node %s: ban score %d, banned %v, want 0 and false", name, score, ps.IsBanned("127.0.0.1"))
		}
	}
}
