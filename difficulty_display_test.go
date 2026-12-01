package main

import (
	"fmt"
	"math/big"
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
)

// TestChainTipDifficulty_UsesTipTarget checks that the armcoind CLI shows the tip difficulty as
// expected hashes per block rather than the stored bucket.
func TestChainTipDifficulty_UsesTipTarget(t *testing.T) {
	target := new(big.Int).Div(core.MaxTarget256, big.NewInt(275275356088))
	bc := &core.Blockchain{
		Difficulty: 10,
		Chain:      []core.Block{{Index: 0, Target: fmt.Sprintf("%064x", target), Difficulty: 10}},
	}
	if got := chainTipDifficulty(bc); got != "275.28 G" {
		t.Fatalf("chainTipDifficulty() = %q, want %q", got, "275.28 G")
	}
	if got := chainTipDifficulty(&core.Blockchain{Difficulty: 4}); got != "4" {
		t.Fatalf("chainTipDifficulty(empty) = %q, want %q", got, "4")
	}
	if got := chainTipDifficulty(nil); got != "-" {
		t.Fatalf("chainTipDifficulty(nil) = %q, want %q", got, "-")
	}
}

// TestRPCDifficultyDisplay_PrefersFormattedField checks the live getblockchaininfo output and its
// fallback for daemons that do not send difficulty_formatted.
func TestRPCDifficultyDisplay_PrefersFormattedField(t *testing.T) {
	if got := rpcDifficultyDisplay(map[string]interface{}{"difficulty": float64(10), "difficulty_formatted": "275.28 G"}); got != "275.28 G" {
		t.Fatalf("got %q, want formatted value", got)
	}
	if got := rpcDifficultyDisplay(map[string]interface{}{"difficulty": float64(10)}); got != "10" {
		t.Fatalf("got %q, want legacy fallback %q", got, "10")
	}
	if got := rpcDifficultyDisplay(map[string]interface{}{}); got != "-" {
		t.Fatalf("got %q, want %q", got, "-")
	}
}
