package main

import (
	"strings"
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
)

// TestArmcoind_RejectsArmaxHashHeightOutsideRegtest checks that the PoW schedule override is
// refused on every shared network and only applied on regtest.
func TestArmcoind_RejectsArmaxHashHeightOutsideRegtest(t *testing.T) {
	// AcquireNetworkTestLock (not the testhooks-only LockNetworkForTesting) keeps this test in
	// the untagged build, which the hygiene check compiles.
	unlock := core.AcquireNetworkTestLock()
	core.ResetArmaxHashActivationHeightOverride()
	t.Cleanup(func() {
		core.ResetArmaxHashActivationHeightOverride()
		unlock()
	})

	tests := []struct {
		name    string
		set     bool
		height  int64
		network string
		wantErr string
	}{
		{name: "unset on testnet", set: false, height: -2, network: core.TestnetProfile.Name},
		{name: "unset on mainnet", set: false, height: -2, network: core.MainnetProfile.Name},
		{name: "testnet refused", set: true, height: 10, network: core.TestnetProfile.Name, wantErr: "only allowed with -network regtest"},
		{name: "mainnet refused", set: true, height: 10, network: core.MainnetProfile.Name, wantErr: "only allowed with -network regtest"},
		{name: "soak refused", set: true, height: -1, network: core.SoakProfile.Name, wantErr: "only allowed with -network regtest"},
		{name: "regtest out of range", set: true, height: -5, network: core.RegtestProfile.Name, wantErr: "must be -1"},
		{name: "regtest applied", set: true, height: 7, network: core.RegtestProfile.Name},
		{name: "regtest disabled", set: true, height: -1, network: core.RegtestProfile.Name},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			core.ResetArmaxHashActivationHeightOverride()
			before := core.GetArmaxHashActivationHeight()

			err := applyArmaxHashHeightFlag(tc.set, tc.height, tc.network)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("applyArmaxHashHeightFlag error = %v, want containing %q", err, tc.wantErr)
				}
				if got := core.GetArmaxHashActivationHeight(); got != before {
					t.Fatalf("refused flag changed the activation height: %d -> %d", before, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("applyArmaxHashHeightFlag unexpected error: %v", err)
			}
			want := before
			if tc.set {
				want = tc.height
			}
			if got := core.GetArmaxHashActivationHeight(); got != want {
				t.Fatalf("activation height = %d, want %d", got, want)
			}
		})
	}
}
