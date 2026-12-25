//go:build testhooks

package node

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
)

// startTestEmbeddedNode starts an embedded testnet node on loopback with the given RPC
// credentials and shuts it down when the test ends.
func startTestEmbeddedNode(t *testing.T, rpcUser, rpcPass string) *EmbeddedNodeHandle {
	t.Helper()
	core.LockNetworkForTesting(t)
	core.SetNetworkForTesting(true)
	if err := core.SetNetwork("testnet"); err != nil {
		t.Fatalf("SetNetwork(testnet) failed: %v", err)
	}
	tmpDir := t.TempDir()
	t.Setenv("ARMX_DATA_DIR", tmpDir)

	bc, err := core.OpenBlockchain(1)
	if err != nil {
		t.Fatalf("OpenBlockchain failed: %v", err)
	}
	p2pLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to reserve ephemeral P2P port: %v", err)
	}
	_, p2pPort, _ := net.SplitHostPort(p2pLn.Addr().String())
	_ = p2pLn.Close()

	cfg := DefaultConfig()
	cfg.NetworkID = core.TestnetProfile.NetworkID
	cfg.RPCBind = "127.0.0.1"
	cfg.RPCPort = "0"
	cfg.P2PBind = "127.0.0.1"
	cfg.P2PPort = p2pPort
	cfg.DataDir = tmpDir
	cfg.SeedPeers = nil // stay off the public network
	cfg.RPCUser = rpcUser
	cfg.RPCPassword = rpcPass

	handle, err := StartEmbeddedServer(bc, cfg)
	if err != nil {
		_ = bc.Close()
		t.Fatalf("StartEmbeddedServer failed: %v", err)
	}
	t.Cleanup(func() {
		// Let the P2P server enter its lifecycle before shutting down.
		time.Sleep(50 * time.Millisecond)
		if drained, err := handle.Shutdown(3 * time.Second); !drained || err != nil {
			t.Errorf("embedded node shutdown: drained=%v err=%v, want a clean shutdown", drained, err)
		}
	})
	return handle
}

// TestEmbeddedServer_IsolatedAuthAndMiningCancel verifies that an embedded node keeps its own RPC
// credentials, lockouts and /mine job: it neither overwrites GlobalAuth nor honours it, a lockout in
// the package-level tracker does not block it, and cancelling its mining leaves other jobs running,
// while the package-level CancelActiveMining wrapper still stops every job.
func TestEmbeddedServer_IsolatedAuthAndMiningCancel(t *testing.T) {
	ResetRPCAuthForTesting()
	t.Cleanup(ResetRPCAuthForTesting)
	const globalCookie = "11111111111111111111111111111111"
	GlobalAuth.lock.Lock()
	GlobalAuth.Cookie = globalCookie
	GlobalAuth.lock.Unlock()

	handle := startTestEmbeddedNode(t, "embuser", "embpass-strong-123")

	GlobalAuth.lock.RLock()
	gotGlobalCookie := GlobalAuth.Cookie
	GlobalAuth.lock.RUnlock()
	if gotGlobalCookie != globalCookie {
		t.Fatal("starting an embedded node overwrote the package-level RPC cookie")
	}

	// Lock loopback out in the package-level tracker; the embedded node must not see it.
	for i := 0; i < 12; i++ {
		probe, _ := http.NewRequest(http.MethodGet, "/", nil)
		probe.RemoteAddr = "127.0.0.1:40000"
		Authenticate(probe)
	}
	if !globalAuthLockout.isLocked("127.0.0.1") {
		t.Fatal("test setup: package-level lockout for 127.0.0.1 not active")
	}

	client := &http.Client{Timeout: 3 * time.Second}
	postPeers := func(user, pass string) int {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, "http://"+handle.RPCAddr()+"/peers", strings.NewReader(`{"peer":""}`))
		if err != nil {
			t.Fatalf("build request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.SetBasicAuth(user, pass)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST /peers: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if code := postPeers("embuser", "embpass-strong-123"); code != http.StatusOK {
		t.Fatalf("embedded credentials: expected 200, got %d", code)
	}
	if code := postPeers("__cookie__", globalCookie); code != http.StatusUnauthorized {
		t.Fatalf("package-level cookie on embedded node: expected 401, got %d", code)
	}

	other := &miningJobState{}
	otherCtx, otherCancel := context.WithCancel(context.Background())
	defer otherCancel()
	other.mu.Lock()
	other.cancel = otherCancel
	other.mu.Unlock()
	other.setRunning(true)
	defer other.setRunning(false)

	if handle.CancelActiveMining() {
		t.Fatal("embedded CancelActiveMining reported a job although the node runs none")
	}
	if otherCtx.Err() != nil {
		t.Fatal("embedded CancelActiveMining cancelled another instance's mining job")
	}
	if !CancelActiveMining() || otherCtx.Err() == nil {
		t.Fatal("package-level CancelActiveMining no longer stops every running job")
	}
}

// TestEmbeddedServer_CookieFollowsConfiguredDataDir verifies that an embedded node writes its RPC
// cookie to the data directory of its configuration, so it cannot replace the cookie of another node
// that uses the directory named by ARMX_DATA_DIR.
func TestEmbeddedServer_CookieFollowsConfiguredDataDir(t *testing.T) {
	core.LockNetworkForTesting(t)
	envDir, nodeDir := t.TempDir(), t.TempDir()
	t.Setenv("ARMX_DATA_DIR", envDir)
	otherCookie := GetRPCAuthCookiePath()
	const otherContent = "__cookie__:22222222222222222222222222222222\n"
	if err := os.WriteFile(otherCookie, []byte(otherContent), 0600); err != nil {
		t.Fatalf("write the cookie of the other node: %v", err)
	}

	bc, err := core.NewBlockchainWithStoragePath(1, filepath.Join(nodeDir, "testnet", "blockchain.db"))
	if err != nil {
		t.Fatalf("init blockchain: %v", err)
	}
	cfg := DefaultConfig()
	cfg.DataDir = nodeDir
	cfg.RPCPort = "0"
	cfg.P2PBind = "127.0.0.1"
	cfg.P2PPort = getFreePort(t)
	cfg.SeedPeers = nil
	handle, err := StartEmbeddedServer(bc, cfg)
	if err != nil {
		_ = bc.Close()
		t.Fatalf("StartEmbeddedServer: %v", err)
	}
	t.Cleanup(func() { _, _ = handle.Shutdown(3 * time.Second) })

	if got, err := os.ReadFile(otherCookie); err != nil || string(got) != otherContent {
		t.Fatalf("the embedded node changed the cookie of the other node: %q, %v", got, err)
	}
	data, err := os.ReadFile(filepath.Join(nodeDir, "testnet", "armax.cookie"))
	if err != nil {
		t.Fatalf("no cookie in the configured data directory: %v", err)
	}
	user, pass, _ := strings.Cut(strings.TrimSpace(string(data)), ":")
	req, err := http.NewRequest(http.MethodPost, "http://"+handle.RPCAddr()+"/peers", strings.NewReader(`{"peer":""}`))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.SetBasicAuth(user, pass)
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("POST /peers: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cookie from the configured data directory: got %d, want 200", resp.StatusCode)
	}
}

// TestEmbeddedServer_LocalMainnetDropsPublicSeeds verifies that an embedded local mainnet node keeps
// only loopback seeds, like the daemon.
func TestEmbeddedServer_LocalMainnetDropsPublicSeeds(t *testing.T) {
	core.LockNetworkForTesting(t)
	core.EnableLocalMainnet()
	defer core.DisableLocalMainnet()
	if err := core.SetNetwork("mainnet"); err != nil {
		t.Fatalf("SetNetwork(mainnet): %v", err)
	}
	dir := t.TempDir()
	t.Setenv("ARMX_DATA_DIR", dir)
	bc, err := core.NewBlockchainWithStoragePath(1, filepath.Join(dir, "mainnet", "blockchain.db"))
	if err != nil {
		t.Fatalf("init blockchain: %v", err)
	}
	const localSeed = "127.0.0.1:40123"
	cfg := &Config{
		NetworkID: "ARMX-MAINNET-1",
		DataDir:   dir,
		RPCBind:   "127.0.0.1",
		RPCPort:   "0",
		P2PBind:   "127.0.0.1",
		P2PPort:   getFreePort(t),
		SeedPeers: []string{"203.0.113.9:19334", localSeed, "seed.example.com:19334"},
	}
	handle, err := StartEmbeddedServer(bc, cfg)
	if err != nil {
		_ = bc.Close()
		t.Fatalf("StartEmbeddedServer: %v", err)
	}
	t.Cleanup(func() { _, _ = handle.Shutdown(3 * time.Second) })

	handle.peerServer.seedMu.RLock()
	seeds := append([]string(nil), handle.peerServer.seedPeers...)
	handle.peerServer.seedMu.RUnlock()
	if len(seeds) != 1 || seeds[0] != localSeed {
		t.Fatalf("seeds of an embedded local mainnet node = %v, want only %s", seeds, localSeed)
	}
	if len(cfg.SeedPeers) != 3 {
		t.Fatalf("StartEmbeddedServer changed the caller's configuration: %v", cfg.SeedPeers)
	}
}

// TestRPCServer_RejectsOversizedHeaders verifies that the RPC listener caps request headers at
// rpcMaxHeaderBytes instead of the net/http default of 1 MiB, while ordinary requests still work.
func TestRPCServer_RejectsOversizedHeaders(t *testing.T) {
	ResetRPCAuthForTesting()
	t.Cleanup(ResetRPCAuthForTesting)
	handle := startTestEmbeddedNode(t, "embuser", "embpass-strong-123")
	client := &http.Client{Timeout: 3 * time.Second}

	get := func(pad int) int {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, "http://"+handle.RPCAddr()+"/stats", nil)
		if err != nil {
			t.Fatalf("build request: %v", err)
		}
		req.Header.Set("X-Pad", strings.Repeat("a", pad))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("GET /stats with %d-byte header: %v", pad, err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if code := get(4 << 10); code != http.StatusOK {
		t.Fatalf("4 KiB header: expected 200, got %d", code)
	}
	// net/http allows 4 KiB of slack above MaxHeaderBytes, so 32 KiB is clearly over the cap.
	if code := get(32 << 10); code != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("32 KiB header: expected 431, got %d", code)
	}
}
