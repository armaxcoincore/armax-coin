//go:build testhooks

package node

import (
	"slices"
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
)

// TestN20_ProfileBasedSeedPeers verifies [N-20]:
// Seed peers are profile-aware (mainnet vs testnet) and configured from network profiles.
func TestN20_ProfileBasedSeedPeers(t *testing.T) {
	core.LockNetworkForTesting(t)
	core.SetNetworkForTesting(true)

	// 1. Test mainnet seeds
	_ = core.SetNetwork("mainnet")
	cfgMain := DefaultConfig()
	if len(cfgMain.SeedPeers) < 3 {
		t.Fatalf("[N-20] Expected at least 3 independent seeds on mainnet, got %d", len(cfgMain.SeedPeers))
	}
	if cfgMain.P2PPort != core.MainnetP2PPort {
		t.Fatalf("[N-20] Expected P2PPort %s on mainnet, got %s", core.MainnetP2PPort, cfgMain.P2PPort)
	}

	// 2. Test testnet seeds
	_ = core.SetNetwork("testnet")
	cfgTest := DefaultConfig()
	if len(cfgTest.SeedPeers) < 3 {
		t.Fatalf("[N-20] Expected at least 3 independent seeds on testnet, got %d", len(cfgTest.SeedPeers))
	}
	if cfgTest.P2PPort != core.TestnetP2PPort {
		t.Fatalf("[N-20] Expected P2PPort %s on testnet, got %s", core.TestnetP2PPort, cfgTest.P2PPort)
	}
}

// TestDefaultConfig_SeedsOnlyForPublicNetworks verifies that the default configuration of a private
// network names no seed, so such a node never contacts the public network by default.
func TestDefaultConfig_SeedsOnlyForPublicNetworks(t *testing.T) {
	core.LockNetworkForTesting(t)
	core.SetNetworkForTesting(true)

	seedsOf := func(network string) []string {
		t.Helper()
		if err := core.SetNetwork(network); err != nil {
			t.Fatalf("SetNetwork(%s): %v", network, err)
		}
		return DefaultConfig().SeedPeers
	}
	for _, private := range []string{"regtest", "soak"} {
		if seeds := seedsOf(private); len(seeds) != 0 {
			t.Errorf("default seeds on %s = %v, want none", private, seeds)
		}
	}
	if got, want := seedsOf("testnet"), core.TestnetProfile.DefaultSeeds; !slices.Equal(got, want) {
		t.Errorf("default seeds on testnet = %v, want %v", got, want)
	}
	if got, want := seedsOf("mainnet"), core.MainnetProfile.DefaultSeeds; !slices.Equal(got, want) {
		t.Errorf("default seeds on mainnet = %v, want %v", got, want)
	}

	core.EnableLocalMainnet()
	defer core.DisableLocalMainnet()
	if seeds := seedsOf("mainnet"); len(seeds) != 0 {
		t.Errorf("default seeds on local mainnet = %v, want none", seeds)
	}
}
