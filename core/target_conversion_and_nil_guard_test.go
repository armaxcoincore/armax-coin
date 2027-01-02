//go:build testhooks

package core

import (
	"context"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestHashMeetsTarget_NilAndNegativeTargetFailClosed(t *testing.T) {
	const zeroHash = "0000000000000000000000000000000000000000000000000000000000000000"
	const oneHash = "0000000000000000000000000000000000000000000000000000000000000001"

	tests := []struct {
		name   string
		hash   string
		target *big.Int
		want   bool
	}{
		{name: "nil target", hash: zeroHash, target: nil, want: false},
		{name: "negative target", hash: zeroHash, target: big.NewInt(-1), want: false},
		{name: "zero target accepts zero hash", hash: zeroHash, target: big.NewInt(0), want: true},
		{name: "zero target rejects non-zero hash", hash: oneHash, target: big.NewInt(0), want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := HashMeetsTarget(tc.hash, tc.target); got != tc.want {
				t.Fatalf("HashMeetsTarget(%s, %v) = %v, want %v", tc.hash, tc.target, got, tc.want)
			}
		})
	}
}

func TestMineBlockContext_TargetConversionBounds(t *testing.T) {
	LockNetworkForTesting(t)
	if err := SetNetwork("regtest"); err != nil {
		t.Fatalf("SetNetwork(regtest) failed: %v", err)
	}
	t.Cleanup(func() { _ = SetNetwork("testnet") })
	t.Setenv("ARMX_DATA_DIR", t.TempDir())

	bc := MustNewBlockchain(1)
	defer bc.Close()

	addr := GenesisMinerForNetwork("")
	oldHook := targetOverrideHook
	t.Cleanup(func() { targetOverrideHook = oldHook })

	t.Run("rejects 257-bit target", func(t *testing.T) {
		overTarget := new(big.Int).Lsh(big.NewInt(1), 256)
		targetOverrideHook = func() *big.Int { return new(big.Int).Set(overTarget) }

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err := bc.MineBlockContext(ctx, addr, 1)
		if err == nil || !strings.Contains(err.Error(), "target exceeds 256 bits") {
			t.Fatalf("expected target exceeds 256 bits error, got %v", err)
		}
		if len(bc.Chain) != 1 {
			t.Fatalf("expected chain length 1, got %d", len(bc.Chain))
		}
	})

	t.Run("rejects negative target", func(t *testing.T) {
		targetOverrideHook = func() *big.Int { return big.NewInt(-1) }

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err := bc.MineBlockContext(ctx, addr, 1)
		if err == nil || !strings.Contains(err.Error(), "target cannot be negative") {
			t.Fatalf("expected target cannot be negative error, got %v", err)
		}
		if len(bc.Chain) != 1 {
			t.Fatalf("expected chain length 1, got %d", len(bc.Chain))
		}
	})

	t.Run("accepts max 256-bit target", func(t *testing.T) {
		maxTarget := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))
		targetOverrideHook = func() *big.Int { return new(big.Int).Set(maxTarget) }

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		blk, err := bc.MineBlockContext(ctx, addr, 1)
		if err != nil {
			t.Fatalf("expected max 256-bit target to mine block, got %v", err)
		}
		const wantTarget = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
		if blk.Target != wantTarget {
			t.Fatalf("blk.Target = %s, want %s", blk.Target, wantTarget)
		}
		if blk.Index != 1 {
			t.Fatalf("blk.Index = %d, want 1", blk.Index)
		}
	})
}
