//go:build testhooks

package node

import (
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
)

// TestInitServerFromConfig_DoesNotLeakGlobalStrictTLS verifies that RequireTLS is applied per
// instance: an earlier embedded node started with RequireTLS=true must not force strict TLS on
// a later node started with RequireTLS=false.
func TestInitServerFromConfig_DoesNotLeakGlobalStrictTLS(t *testing.T) {
	core.LockNetworkForTesting(t)
	t.Setenv("ARMX_DATA_DIR", t.TempDir())
	t.Setenv("ARMX_ALLOW_PRIVATE_PEERS", "1")
	_ = core.SetNetwork("testnet")

	SetStrictTLS(false)
	t.Cleanup(func() { SetStrictTLS(false) })

	bc := core.NewBlockchain(1)
	defer bc.Close()

	strictCfg := &Config{NetworkID: "ARMX-TESTNET-1", P2PPort: getFreePort(t), RequireTLS: true}
	strictServer, _, err := InitServerFromConfig(bc, strictCfg)
	if err != nil {
		t.Fatalf("InitServerFromConfig(RequireTLS=true) failed: %v", err)
	}
	t.Cleanup(func() { UnregisterPeerServer(strictServer) })
	if !strictServer.RequireTLS {
		t.Fatal("RequireTLS=true must be applied to the PeerServer")
	}
	if !IsStrictTLS() {
		t.Fatal("IsStrictTLS must be true while a RequireTLS server is registered")
	}

	// A second instance for the same network replaces the first registry entry.
	relaxedCfg := &Config{NetworkID: "ARMX-TESTNET-1", P2PPort: getFreePort(t), RequireTLS: false}
	relaxedServer, _, err := InitServerFromConfig(bc, relaxedCfg)
	if err != nil {
		t.Fatalf("InitServerFromConfig(RequireTLS=false) failed: %v", err)
	}
	t.Cleanup(func() { UnregisterPeerServer(relaxedServer) })
	if relaxedServer.RequireTLS {
		t.Fatal("RequireTLS=false must be applied to the PeerServer")
	}
	if IsStrictTLS() {
		t.Fatal("RequireTLS=false instance must not inherit strict TLS from an earlier instance")
	}

	// The explicit global switch still works and is independent of the registry.
	SetStrictTLS(true)
	if !IsStrictTLS() {
		t.Fatal("explicit SetStrictTLS(true) must enforce strict TLS")
	}
}
