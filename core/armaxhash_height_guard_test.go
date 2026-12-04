package core

import "testing"

// TestGetArmaxHashActivationHeight_IgnoresOverrideOnMainnet checks that a runtime override,
// however it was set, never changes the fixed Mainnet PoW schedule, while it still applies on
// the other profiles.
func TestGetArmaxHashActivationHeight_IgnoresOverrideOnMainnet(t *testing.T) {
	// AcquireNetworkTestLock keeps this test in the untagged build as well.
	unlock := AcquireNetworkTestLock()
	origNet := activeNetwork
	t.Cleanup(func() {
		activeNetwork = origNet
		ResetArmaxHashActivationHeightOverride()
		unlock()
	})

	SetArmaxHashActivationHeight(42)

	activeNetwork = MainnetProfile
	if got := GetArmaxHashActivationHeight(); got != MainnetProfile.ArmaxHashActivationHeight {
		t.Fatalf("mainnet activation height = %d, want profile value %d", got, MainnetProfile.ArmaxHashActivationHeight)
	}

	for _, prof := range []NetworkProfile{TestnetProfile, RegtestProfile, SoakProfile} {
		activeNetwork = prof
		if got := GetArmaxHashActivationHeight(); got != 42 {
			t.Fatalf("%s activation height = %d, want override 42", prof.Name, got)
		}
	}
}
