package node

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// finishWithin runs fn and fails the test if it does not return in time. On failure the
// goroutine stays blocked on the deadlocked lock, so the caller must not touch the server again.
func finishWithin(t *testing.T, what string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s did not finish: bans and whitelist locks deadlocked", what)
	}
}

// writeBanAndWhitelistFiles stores bans for every IP in banned and a whitelist with allowed in
// the per-network directory that a PeerServer for netID under dataDir reads.
func writeBanAndWhitelistFiles(t *testing.T, dataDir, netID string, banned, allowed []string) {
	t.Helper()
	storePath, err := derivePeerStorePath(dataDir, netID)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(storePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().Add(time.Hour).Unix()
	bans := make(map[string]int64, len(banned))
	for _, ip := range banned {
		bans[ip] = expiry
	}
	banData, err := json.Marshal(bans)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, BansFile), banData, 0o600); err != nil {
		t.Fatal(err)
	}
	wlData, err := json.Marshal(allowed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, WhitelistFile), wlData, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestPeerServer_StartupAndHotReloadWithBansAndWhitelistNoDeadlock loads non-empty bans.json and
// whitelist.json together through every entry point that reads them, then changes whitelist.json
// while a ban is being recorded. Each step used to take banLock twice on one goroutine.
func TestPeerServer_StartupAndHotReloadWithBansAndWhitelistNoDeadlock(t *testing.T) {
	t.Setenv("ARMX_DATA_DIR", t.TempDir())
	t.Setenv("ARMX_ALLOW_PRIVATE_PEERS", "1")
	t.Setenv("ARMX_DISABLE_RATE_LIMIT", "")
	t.Setenv("ARMX_WHITELIST_PATH", "")
	t.Setenv("ARMX_WHITELIST_IPS", "")

	const (
		testnet    = "ARMX-TESTNET-1"
		regtest    = "ARMX-REGTEST-1"
		bannedIP   = "203.0.113.30"
		allowedIP  = "203.0.113.31"
		offenderIP = "203.0.113.32"
	)

	expectBans := func(t *testing.T, ps *PeerServer, step string) {
		t.Helper()
		if !ps.IsBanned(bannedIP) {
			t.Errorf("%s: ban for %s was not restored", step, bannedIP)
		}
		if ps.IsBanned(allowedIP) {
			t.Errorf("%s: whitelisted %s must not be banned", step, allowedIP)
		}
		if !ps.isWhitelisted(allowedIP) {
			t.Errorf("%s: %s missing from the whitelist", step, allowedIP)
		}
	}

	startDir := t.TempDir()
	writeBanAndWhitelistFiles(t, startDir, testnet, []string{bannedIP, allowedIP}, []string{allowedIP})
	var ps *PeerServer
	finishWithin(t, "NewPeerServer", func() {
		ps = NewPeerServer("0", nil, startDir, testnet)
	})
	defer ps.Stop()
	expectBans(t, ps, "startup")

	// Hot reload: whitelist.json changes, then a ban is recorded before the GC worker runs.
	wlPath := ps.whitelistStorePath()
	wlData, err := json.Marshal([]string{allowedIP, bannedIP})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wlPath, wlData, 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(wlPath, future, future); err != nil {
		t.Fatal(err)
	}
	finishWithin(t, "AddBanScore after whitelist.json changed", func() {
		ps.AddBanScore(offenderIP, 100)
	})
	if !ps.IsBanned(offenderIP) {
		t.Errorf("%s should be banned after reaching the ban score", offenderIP)
	}
	finishWithin(t, "pruneStaleRuntimeMaps", ps.pruneStaleRuntimeMaps)
	if !ps.isWhitelisted(bannedIP) {
		t.Errorf("GC worker did not reload whitelist.json")
	}
	if ps.IsBanned(bannedIP) {
		t.Errorf("reloaded whitelist entry %s must purge its ban", bannedIP)
	}

	ps.banPersistWg.Wait()
	movedDir := t.TempDir()
	writeBanAndWhitelistFiles(t, movedDir, testnet, []string{bannedIP, allowedIP}, []string{allowedIP})
	finishWithin(t, "SetDataDir", func() {
		if err := ps.SetDataDir(movedDir); err != nil {
			t.Errorf("SetDataDir: %v", err)
		}
	})
	expectBans(t, ps, "SetDataDir")

	writeBanAndWhitelistFiles(t, movedDir, regtest, []string{bannedIP, allowedIP}, []string{allowedIP})
	finishWithin(t, "SetNetworkID", func() {
		if err := ps.SetNetworkID(regtest); err != nil {
			t.Errorf("SetNetworkID: %v", err)
		}
	})
	expectBans(t, ps, "SetNetworkID")
}

// TestPeerServer_StoreSwitchWaitsForPendingBanWrites verifies that a ban list write started by a
// whitelist change finishes before the data directory or the network changes. A write that is still
// pending then would replace the ban list of the new location with the old one.
func TestPeerServer_StoreSwitchWaitsForPendingBanWrites(t *testing.T) {
	const bannedIP = "203.0.113.40"
	purges := map[string]func(t *testing.T, ps *PeerServer){
		"AddWhitelistIP": func(_ *testing.T, ps *PeerServer) { ps.AddWhitelistIP(bannedIP) },
		"whitelist file": func(t *testing.T, ps *PeerServer) {
			if err := os.WriteFile(ps.whitelistStorePath(), []byte(`["`+bannedIP+`"]`), 0o600); err != nil {
				t.Fatal(err)
			}
			ps.loadWhitelist()
		},
	}
	switches := map[string]func(t *testing.T, ps *PeerServer) error{
		"SetDataDir":   func(t *testing.T, ps *PeerServer) error { return ps.SetDataDir(t.TempDir()) },
		"SetNetworkID": func(_ *testing.T, ps *PeerServer) error { return ps.SetNetworkID("ARMX-REGTEST-1") },
	}
	for purgeName, purge := range purges {
		for switchName, switchStore := range switches {
			t.Run(purgeName+"/"+switchName, func(t *testing.T) {
				dir := t.TempDir()
				writeBanAndWhitelistFiles(t, dir, "ARMX-TESTNET-1", []string{bannedIP}, nil)
				ps := NewPeerServer("0", nil, dir, "ARMX-TESTNET-1")
				t.Cleanup(ps.Stop)
				if !ps.IsBanned(bannedIP) {
					t.Fatal("test setup: the stored ban was not loaded")
				}

				ps.banFileMu.Lock() // keeps the write pending
				purge(t, ps)
				switched := make(chan error, 1)
				go func() { switched <- switchStore(t, ps) }()
				select {
				case <-switched:
					ps.banFileMu.Unlock()
					t.Fatal("the store was switched while a ban list write was pending")
				case <-time.After(100 * time.Millisecond):
				}
				ps.banFileMu.Unlock()
				if err := <-switched; err != nil {
					t.Fatalf("switch after the write finished: %v", err)
				}
			})
		}
	}
}
