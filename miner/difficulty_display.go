package main

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"

	"github.com/armaxcoincore/armax-coin/core"
)

// maxDifficultyHashesDigits is the length of 2^256 in decimal, the most hashes a block can need.
const maxDifficultyHashesDigits = 78

// templateDifficulty renders a block template's difficulty as expected hashes per block in SI
// notation, the figure the explorer shows. It derives the value from the template target, then
// from difficulty_hashes, and only falls back to the legacy bucket when neither is usable.
func templateDifficulty(tmpl *BlockTemplate) string {
	if tmpl == nil {
		return "-"
	}
	if t := parseTemplateTarget(tmpl.Target); t != nil {
		return core.FormatDifficulty(t)
	}
	if digits := strings.TrimSpace(tmpl.DifficultyHashes); len(digits) <= maxDifficultyHashesDigits {
		if h, ok := new(big.Int).SetString(digits, 10); ok && h.Sign() > 0 {
			return core.FormatHashes(h)
		}
	}
	return fmt.Sprintf("%.4f", tmpl.Difficulty)
}

// parseTemplateTarget decodes a 64-character hex target, returning nil when it is malformed.
func parseTemplateTarget(target string) *big.Int {
	if len(target) != 64 {
		return nil
	}
	b, err := hex.DecodeString(target)
	if err != nil {
		return nil
	}
	t := new(big.Int).SetBytes(b)
	if t.Sign() <= 0 {
		return nil
	}
	return t
}

// rpcDifficultyDisplay prefers the daemon's difficulty_formatted field and falls back to the
// legacy difficulty bucket for daemons that do not send it.
func rpcDifficultyDisplay(info map[string]interface{}) string {
	if s, ok := info["difficulty_formatted"].(string); ok && strings.TrimSpace(s) != "" {
		return s
	}
	if v, ok := info["difficulty"]; ok && v != nil {
		return fmt.Sprintf("%v", v)
	}
	return "-"
}
