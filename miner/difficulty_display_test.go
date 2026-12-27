package main

import (
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
)

// TestTemplateDifficulty_PrefersTargetThenHashesThenBucket checks that template difficulty is
// shown as expected hashes per block and that the legacy bucket only appears as a last resort.
func TestTemplateDifficulty_PrefersTargetThenHashesThenBucket(t *testing.T) {
	target := new(big.Int).Div(core.MaxTarget256, big.NewInt(275275356088))
	targetHex := fmt.Sprintf("%064x", target)

	cases := []struct {
		name string
		tmpl *BlockTemplate
		want string
	}{
		{"nil template", nil, "-"},
		{"target wins over bucket", &BlockTemplate{Target: targetHex, Difficulty: 10}, "275.28 G"},
		{"hashes when target malformed", &BlockTemplate{Target: "zz", DifficultyHashes: "275275356088", Difficulty: 10}, "275.28 G"},
		{"overlong hashes are not parsed", &BlockTemplate{Target: "zz", DifficultyHashes: strings.Repeat("9", 1<<20), Difficulty: 10}, "10.0000"},
		{"bucket as last resort", &BlockTemplate{Target: "", DifficultyHashes: "", Difficulty: 10}, "10.0000"},
		{"zero target falls through", &BlockTemplate{Target: fmt.Sprintf("%064x", 0), DifficultyHashes: "1500000", Difficulty: 3}, "1.50 M"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := templateDifficulty(tc.tmpl); got != tc.want {
				t.Fatalf("templateDifficulty() = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestRPCDifficultyDisplay_FallsBackForOlderDaemons checks the formatted field is preferred and
// that daemons without it still show their difficulty value.
func TestRPCDifficultyDisplay_FallsBackForOlderDaemons(t *testing.T) {
	cases := []struct {
		name string
		info map[string]interface{}
		want string
	}{
		{"formatted present", map[string]interface{}{"difficulty": float64(10), "difficulty_formatted": "275.28 G"}, "275.28 G"},
		{"older daemon", map[string]interface{}{"difficulty": float64(10)}, "10"},
		{"blank formatted", map[string]interface{}{"difficulty": float64(9), "difficulty_formatted": " "}, "9"},
		{"nothing", map[string]interface{}{}, "-"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := rpcDifficultyDisplay(tc.info); got != tc.want {
				t.Fatalf("rpcDifficultyDisplay() = %q, want %q", got, tc.want)
			}
		})
	}
}
