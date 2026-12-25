package node

import (
	"context"
	"crypto/tls"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestTOFUPinPreservedAcrossFailureEvictionAndPrune(t *testing.T) {
	t.Run("failure_eviction_and_repromotion", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("ARMX_DATA_DIR", dir)

		ps := NewPeerServer("0", nil, dir, "ARMX-TESTNET-1")
		ps.AllowPrivatePeers = true
		ps.DisableSubnetLimit = true
		ps.P2PTOFU = true

		peerAddr := "203.0.113.41:19335"
		fp1 := strings.Repeat("a1", 32)
		fp2 := strings.Repeat("b2", 32)

		if err := ps.VerifyOrRecordTOFU(peerAddr, &mockTLSConn{fingerprint: fp1}); err != nil {
			t.Fatalf("initial TOFU pin failed: %v", err)
		}

		for i := 0; i < MaxPeerFailures; i++ {
			if err := ps.RecordPeerFailure(peerAddr); err != nil {
				t.Fatalf("RecordPeerFailure #%d: %v", i+1, err)
			}
		}
		if ps.HasPeer(peerAddr) {
			t.Fatalf("expected peer %s to be evicted from address book after %d failures", peerAddr, MaxPeerFailures)
		}

		if pins := ps.pinnedInboundFingerprints("203.0.113.41"); pins == nil {
			t.Fatal("expected inbound pin to remain after liveness eviction")
		} else if _, ok := pins[fp1]; !ok {
			t.Fatalf("expected fp1 in pinnedInboundFingerprints after eviction, got %v", pins)
		}

		if err := ps.VerifyOrRecordTOFU(peerAddr, &mockTLSConn{fingerprint: fp2}); err == nil {
			t.Fatal("expected VerifyOrRecordTOFU to reject alternate fingerprint after failure eviction")
		}
		if err := ps.VerifyOrRecordTOFU(peerAddr, &mockTLSConn{fingerprint: fp1}); err != nil {
			t.Fatalf("expected original fingerprint to remain accepted after eviction: %v", err)
		}

		// Reload from disk into a fresh PeerServer and verify the pin survived eviction on disk too.
		for i := 0; i < MaxPeerFailures; i++ {
			if err := ps.RecordPeerFailure(peerAddr); err != nil {
				t.Fatalf("second RecordPeerFailure #%d: %v", i+1, err)
			}
		}
		reloaded := NewPeerServer("0", nil, dir, "ARMX-TESTNET-1")
		reloaded.AllowPrivatePeers = true
		reloaded.DisableSubnetLimit = true
		reloaded.P2PTOFU = true
		if reloaded.HasPeer(peerAddr) {
			t.Fatalf("expected evicted peer %s absent from reloaded address book", peerAddr)
		}
		if err := reloaded.VerifyOrRecordTOFU(peerAddr, &mockTLSConn{fingerprint: fp2}); err == nil {
			t.Fatal("expected reloaded server to reject alternate fingerprint after eviction")
		}

		// Re-promoting via RecordPeerSuccess must restore the pinned fingerprint onto triedPeers.
		if err := reloaded.RecordPeerSuccess(peerAddr, 123, "ARMX-TESTNET-1"); err != nil {
			t.Fatalf("RecordPeerSuccess re-promotion: %v", err)
		}
		reloaded.Lock.RLock()
		info := reloaded.triedPeers[peerAddr]
		reloaded.Lock.RUnlock()
		if info == nil || info.CertFingerprint != fp1 {
			t.Fatalf("expected re-promoted peer to retain CertFingerprint %s, got %+v", fp1, info)
		}
	})

	t.Run("stale_prune", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("ARMX_DATA_DIR", dir)

		ps := NewPeerServer("0", nil, dir, "ARMX-TESTNET-1")
		ps.AllowPrivatePeers = true
		ps.DisableSubnetLimit = true
		ps.P2PTOFU = true

		peerAddr := "203.0.113.42:19335"
		fp1 := strings.Repeat("c3", 32)
		fp2 := strings.Repeat("d4", 32)

		if err := ps.VerifyOrRecordTOFU(peerAddr, &mockTLSConn{fingerprint: fp1}); err != nil {
			t.Fatalf("initial TOFU pin failed: %v", err)
		}
		ps.Lock.Lock()
		ps.triedPeers[peerAddr].LastSeen = time.Now().Add(-3 * time.Hour)
		ps.triedPeers[peerAddr].Failures = 1
		ps.Lock.Unlock()

		pruned, err := ps.PruneStalePeers()
		if err != nil {
			t.Fatalf("PruneStalePeers: %v", err)
		}
		if pruned != 1 || ps.HasPeer(peerAddr) {
			t.Fatalf("expected stale peer pruned (count=%d, hasPeer=%v)", pruned, ps.HasPeer(peerAddr))
		}
		if err := ps.VerifyOrRecordTOFU(peerAddr, &mockTLSConn{fingerprint: fp2}); err == nil {
			t.Fatal("expected VerifyOrRecordTOFU to reject alternate fingerprint after stale prune")
		}
		if err := ps.VerifyOrRecordTOFU(peerAddr, &mockTLSConn{fingerprint: fp1}); err != nil {
			t.Fatalf("expected original fingerprint accepted after stale prune: %v", err)
		}
	})
}

func TestTOFUEndpointNormalizationAndCaseInsensitiveFingerprint(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARMX_DATA_DIR", dir)

	ps := NewPeerServer("0", nil, dir, "ARMX-TESTNET-1")
	ps.AllowPrivatePeers = true
	ps.DisableSubnetLimit = true
	ps.P2PTOFU = true

	nonCanon := "[2001:0db8:0000:0000::1]:19335"
	canon := "[2001:db8::1]:19335"
	fpLower := strings.Repeat("ab", 32)
	fpUpper := strings.ToUpper(fpLower)
	fpOther := strings.Repeat("ef", 32)

	if err := ps.VerifyOrRecordTOFU(nonCanon, &mockTLSConn{fingerprint: fpLower}); err != nil {
		t.Fatalf("VerifyOrRecordTOFU non-canonical IPv6: %v", err)
	}
	if err := ps.VerifyOrRecordTOFU(canon, &mockTLSConn{fingerprint: fpUpper}); err != nil {
		t.Fatalf("VerifyOrRecordTOFU canonical IPv6 with uppercase FP: %v", err)
	}
	if err := ps.VerifyOrRecordTOFU("[2001:DB8::1]:19335", &mockTLSConn{fingerprint: fpOther}); err == nil {
		t.Fatal("expected mismatched fingerprint on alternate IPv6 spelling to be rejected")
	}

	// Verify failedPins also enforces normalized key + case-insensitive comparison.
	failAddr := "[2001:0db8::99]:19335"
	savePeersWriteHook = func(f *os.File, b []byte) (int, error) {
		return 0, fmt.Errorf("simulated write error")
	}
	if err := ps.VerifyOrRecordTOFU(failAddr, &mockTLSConn{fingerprint: fpLower}); err == nil {
		savePeersWriteHook = nil
		t.Fatal("expected write hook failure")
	}
	savePeersWriteHook = nil

	if err := ps.VerifyOrRecordTOFU("[2001:db8::99]:19335", &mockTLSConn{fingerprint: fpOther}); err == nil {
		t.Fatal("expected failedPins to reject alternate fingerprint on canonical endpoint")
	}
	if err := ps.VerifyOrRecordTOFU("[2001:db8::99]:19335", &mockTLSConn{fingerprint: fpUpper}); err != nil {
		t.Fatalf("expected failedPins to allow retry with same fingerprint (case-insensitive): %v", err)
	}
}

func TestReseedPeersRetainsResolvedIPsAndPinsOnDNSOutage(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARMX_DATA_DIR", dir)

	ps := NewPeerServer("0", nil, dir, "ARMX-TESTNET-1")
	ps.AllowPrivatePeers = true
	ps.DisableSubnetLimit = true
	ps.P2PTOFU = true

	seedHost := "seed.example.invalid:19335"
	ipA1 := "203.0.113.10:19335"
	ipA2 := "203.0.113.11:19335"
	fpA := strings.Repeat("aa", 32)
	fpEvil := strings.Repeat("ee", 32)

	var phase atomic.Int32
	ps.seedMu.Lock()
	ps.resolveSeed = func(_ context.Context, addr string, _ bool) []string {
		switch phase.Load() {
		case 0:
			return []string{ipA1}
		case 1:
			// Simulate DNS outage fallback returning raw hostname.
			return []string{addr}
		case 2:
			return nil
		default:
			return []string{ipA2}
		}
	}
	ps.seedMu.Unlock()

	if err := ps.SetSeedFingerprints(map[string]string{seedHost: fpA}); err != nil {
		t.Fatalf("SetSeedFingerprints: %v", err)
	}
	ps.SetSeedPeers([]string{seedHost})

	if !ps.isSeedEndpoint(ipA1) {
		t.Fatalf("expected %s to be marked as seed endpoint", ipA1)
	}
	if err := ps.checkSeedPin(ipA1, fpA); err != nil {
		t.Fatalf("initial checkSeedPin failed: %v", err)
	}

	for _, outagePhase := range []int32{1, 2} {
		phase.Store(outagePhase)
		ps.ReseedPeers()

		if !ps.isSeedEndpoint(ipA1) {
			t.Fatalf("phase %d: DNS outage stripped seed protection from %s", outagePhase, ipA1)
		}
		if err := ps.checkSeedPin(ipA1, fpEvil); err == nil {
			t.Fatalf("phase %d: DNS outage stripped seed pin enforcement for %s", outagePhase, ipA1)
		}
		if err := ps.checkSeedPin(ipA1, fpA); err != nil {
			t.Fatalf("phase %d: valid seed pin rejected during DNS outage: %v", outagePhase, err)
		}
	}

	// Recovery rotates to ipA2 and inherits fpA.
	phase.Store(3)
	ps.ReseedPeers()
	if err := ps.checkSeedPin(ipA2, fpA); err != nil {
		t.Fatalf("recovery checkSeedPin(ipA2, fpA): %v", err)
	}
	if err := ps.checkSeedPin(ipA2, fpEvil); err == nil {
		t.Fatal("recovery checkSeedPin(ipA2, fpEvil) must reject wrong fingerprint")
	}
}

func TestInboundPinsIPv6ZoneAndNilTLSConfigFallback(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARMX_DATA_DIR", dir)

	ps := NewPeerServer("0", nil, dir, "ARMX-MAINNET-1")
	ps.P2PTOFU = true

	fp := strings.Repeat("12", 32)
	ps.Lock.Lock()
	ps.recordTOFUPinLocked("[fe80::1]:19333", fp)
	ps.Lock.Unlock()

	for _, remote := range []string{"fe80::1%eth0", "[fe80::1%eth0]", "fe80::1"} {
		pins := ps.pinnedInboundFingerprints(remote)
		if _, ok := pins[fp]; !ok {
			t.Fatalf("pinnedInboundFingerprints(%q) = %v, want %s", remote, pins, fp)
		}
	}

	// Even when p.tlsConfig is nil, Mainnet + P2PTOFU must upgrade ClientAuth to RequireAnyClientCert.
	ps.tlsConfig = nil
	conf := ps.inboundServerTLSConfig(true)
	if conf == nil {
		t.Fatal("expected non-nil fallback inbound TLS config")
	}
	if conf.ClientAuth != tls.RequireAnyClientCert {
		t.Fatalf("inboundServerTLSConfig(true).ClientAuth = %v, want RequireAnyClientCert", conf.ClientAuth)
	}
}

func TestRecordPeerSuccessThrottlesMetadataDiskWrites(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARMX_DATA_DIR", dir)

	ps := NewPeerServer("0", nil, dir, "ARMX-TESTNET-1")
	ps.AllowPrivatePeers = true
	ps.DisableSubnetLimit = true

	peerAddr := "203.0.113.70:19335"
	if err := ps.AddPeer(peerAddr); err != nil {
		t.Fatalf("AddPeer: %v", err)
	}

	before := ps.peerStoreWrites.Load()
	if err := ps.RecordPeerSuccess(peerAddr, 10, "ARMX-TESTNET-1"); err != nil {
		t.Fatalf("initial RecordPeerSuccess: %v", err)
	}
	if got := ps.peerStoreWrites.Load() - before; got != 1 {
		t.Fatalf("promotion from newPeers wrote %d times, want 1", got)
	}

	before = ps.peerStoreWrites.Load()
	for i := 1; i <= 10; i++ {
		if err := ps.RecordPeerSuccess(peerAddr, 10+i, "ARMX-TESTNET-1"); err != nil {
			t.Fatalf("metadata-only RecordPeerSuccess #%d: %v", i, err)
		}
	}
	if got := ps.peerStoreWrites.Load() - before; got != 0 {
		t.Fatalf("throttled metadata refreshes wrote %d times, want 0", got)
	}

	ps.savePeersLock.Lock()
	dirty := ps.peerStoreDirty
	ps.lastPeerStoreSave = time.Now().Add(-peerSuccessPersistInterval - time.Second)
	ps.savePeersLock.Unlock()
	if !dirty {
		t.Fatal("expected peerStoreDirty to be true after skipped metadata write")
	}

	before = ps.peerStoreWrites.Load()
	ps.flushDirtyPeersIfDue(time.Now())
	if got := ps.peerStoreWrites.Load() - before; got != 1 {
		t.Fatalf("flushDirtyPeersIfDue wrote %d times, want 1", got)
	}

	// Recovery from a failure count > 0 must persist immediately even within the throttle window.
	ps.Lock.Lock()
	ps.triedPeers[peerAddr].Failures = 1
	ps.Lock.Unlock()
	before = ps.peerStoreWrites.Load()
	if err := ps.RecordPeerSuccess(peerAddr, 50, "ARMX-TESTNET-1"); err != nil {
		t.Fatalf("failure-recovery RecordPeerSuccess: %v", err)
	}
	if got := ps.peerStoreWrites.Load() - before; got != 1 {
		t.Fatalf("failure-recovery RecordPeerSuccess wrote %d times, want 1", got)
	}
}

func TestPruneStaleRuntimeMapsCleansAndCapsAllMaps(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARMX_DATA_DIR", dir)

	ps := NewPeerServer("0", nil, dir, "ARMX-TESTNET-1")
	oldTime := time.Now().Add(-2 * time.Hour)

	ps.pushSessionsMu.Lock()
	ps.pushSessions["203.0.113.1"] = &pushBufferSession{lastSeen: oldTime}
	ps.pushSessionsMu.Unlock()

	ps.pushCooldownMu.Lock()
	ps.pushCooldowns = map[string]time.Time{"203.0.113.2:19335": oldTime}
	for i := 0; i < maxPushCooldowns+50; i++ {
		ps.pushCooldowns[fmt.Sprintf("198.51.%d.%d:19335", i/250, i%250)] = time.Now()
	}
	ps.pushCooldownMu.Unlock()

	ps.orphanLock.Lock()
	ps.orphanBlocks["expired-blk"] = &orphanBlockEntry{PeerIP: "203.0.113.3", AddedAt: oldTime}
	ps.orphanTxs["expired-tx"] = &orphanTxEntry{PeerIP: "203.0.113.3", AddedAt: oldTime}
	ps.orphanLock.Unlock()

	ps.banLock.Lock()
	ps.skewStrikes["203.0.113.4"] = []time.Time{oldTime}
	for i := 0; i < maxSkewStrikes+50; i++ {
		ps.skewStrikes[fmt.Sprintf("192.0.%d.%d", i/250, i%250)] = []time.Time{time.Now()}
	}
	ps.banLock.Unlock()

	ps.pruneStaleRuntimeMaps()

	ps.pushSessionsMu.Lock()
	if _, exists := ps.pushSessions["203.0.113.1"]; exists {
		ps.pushSessionsMu.Unlock()
		t.Fatal("expected expired pushSessions entry to be pruned")
	}
	ps.pushSessionsMu.Unlock()

	ps.pushCooldownMu.Lock()
	if _, exists := ps.pushCooldowns["203.0.113.2:19335"]; exists {
		ps.pushCooldownMu.Unlock()
		t.Fatal("expected expired pushCooldowns entry to be pruned")
	}
	if len(ps.pushCooldowns) > maxPushCooldowns {
		n := len(ps.pushCooldowns)
		ps.pushCooldownMu.Unlock()
		t.Fatalf("pushCooldowns len %d exceeds cap %d", n, maxPushCooldowns)
	}
	ps.pushCooldownMu.Unlock()

	ps.orphanLock.Lock()
	if len(ps.orphanBlocks) != 0 || len(ps.orphanTxs) != 0 {
		ps.orphanLock.Unlock()
		t.Fatalf("expected expired orphan entries pruned, got blocks=%d txs=%d", len(ps.orphanBlocks), len(ps.orphanTxs))
	}
	ps.orphanLock.Unlock()

	ps.banLock.Lock()
	if _, exists := ps.skewStrikes["203.0.113.4"]; exists {
		ps.banLock.Unlock()
		t.Fatal("expected expired skewStrikes entry to be pruned")
	}
	if len(ps.skewStrikes) > maxSkewStrikes {
		n := len(ps.skewStrikes)
		ps.banLock.Unlock()
		t.Fatalf("skewStrikes len %d exceeds cap %d", n, maxSkewStrikes)
	}
	ps.banLock.Unlock()
}

func TestWhitelistReloadPreservesStaticEntries(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARMX_DATA_DIR", dir)

	ps := NewPeerServer("0", nil, dir, "ARMX-TESTNET-1")
	t.Cleanup(ps.banPersistWg.Wait)

	staticIP := "203.0.113.80"
	fileIP := "203.0.113.81"
	ps.AddWhitelistIP(staticIP)

	// Ban fileIP first so reloadWhitelistIfChanged exercises async ban purge + WaitGroup tracking.
	ps.AddBanScore(fileIP, banScoreThreshold)
	if !ps.IsBanned(fileIP) {
		t.Fatalf("expected %s to be banned before whitelist reload", fileIP)
	}

	wlPath := filepath.Join(filepath.Dir(ps.GetPeersPath()), WhitelistFile)
	if err := os.WriteFile(wlPath, []byte(`["`+fileIP+`"]`), 0o600); err != nil {
		t.Fatalf("write whitelist.json: %v", err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(wlPath, future, future)

	ps.reloadWhitelistIfChanged()
	ps.banPersistWg.Wait()

	if !ps.isWhitelisted(staticIP) {
		t.Fatalf("static whitelist IP %s was dropped by reloadWhitelistIfChanged", staticIP)
	}
	if !ps.isWhitelisted(fileIP) {
		t.Fatalf("file whitelist IP %s was not loaded by reloadWhitelistIfChanged", fileIP)
	}
	if ps.IsBanned(fileIP) {
		t.Fatalf("expected active ban on %s to be purged after whitelist reload", fileIP)
	}

	// Removing whitelist.json drops fileIP while keeping staticIP.
	if err := os.Remove(wlPath); err != nil {
		t.Fatalf("remove whitelist.json: %v", err)
	}
	ps.reloadWhitelistIfChanged()
	if !ps.isWhitelisted(staticIP) {
		t.Fatalf("static whitelist IP %s was dropped after whitelist.json removal", staticIP)
	}
	if ps.isWhitelisted(fileIP) {
		t.Fatalf("file whitelist IP %s remained whitelisted after whitelist.json removal", fileIP)
	}

	// Ensure concurrent reload + AddWhitelistIP has no races.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ps.AddWhitelistIP(fmt.Sprintf("198.51.100.%d", 10+idx))
			ps.reloadWhitelistIfChanged()
		}(i)
	}
	wg.Wait()
}
