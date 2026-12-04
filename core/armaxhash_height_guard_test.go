package core

import "testing"

// TestGetArmaxHashActivationHeight_IgnoresOverrideOnMainnet checks that a runtime override,
// however it was set, never changes the fixed Mainnet PoW schedule, while it still applies on
// the other profiles.
func TestGetArmaxHashActivationHeight_IgnoresOverrideOnMainnet(t *testing.T) {
	// AcquireNetworkTestLock keeps this test in the untagged build as well.
	unlock := AcquireNetworkTestLock()
	origNet := ActiveNetwork
	t.Cleanup(func() {
		ActiveNetwork = origNet
		ResetArmaxHashActivationHeightOverride()
		unlock()
	})

	SetArmaxHashActivationHeight(42)

	ActiveNetwork = MainnetProfile
	if got := GetArmaxHashActivationHeight(); got != MainnetProfile.ArmaxHashActivationHeight {
		t.Fatalf("mainnet activation height = %d, want profile value %d", got, MainnetProfile.ArmaxHashActivationHeight)
	}

	for _, prof := range []NetworkProfile{TestnetProfile, RegtestProfile, SoakProfile} {
		ActiveNetwork = prof
		if got := GetArmaxHashActivationHeight(); got != 42 {
			t.Fatalf("%s activation height = %d, want override 42", prof.Name, got)
		}
	}
}
