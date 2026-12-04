package main

import (
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
	"github.com/armaxcoincore/armax-coin/internal/powjob"
)

// TestPoWJobHasher_GoldenAcrossMiningPaths checks that, for the same header and nonce, the shared
// hasher used by core.MineBlockContext and by armminer's solo and Stratum loops gives the digest
// that core.Block computes when the block is validated, and the one the Stratum share check uses,
// for SHA-256d, ArmaxHash v1 and ArmaxHash v2.
func TestPoWJobHasher_GoldenAcrossMiningPaths(t *testing.T) {
	netID := core.NetworkID()
	for _, mode := range []minerPoWMode{powModeSha256d, powModeArmaxHashV1, powModeArmaxHashV2} {
		for _, nonce := range []int64{0, 123456789, 1<<52 - 1} {
			b := core.Block{
				Index:      2600,
				Timestamp:  1_760_000_000,
				PrevHash:   strings.Repeat("ab", 32),
				MerkleRoot: strings.Repeat("cd", 32),
				Miner:      "armx1qexampleminer",
				Target:     fmt.Sprintf("%064x", core.DifficultyToTarget(1)),
				Nonce:      nonce,
			}

			var want string
			var err error
			switch mode {
			case powModeArmaxHashV2:
				want, err = b.CalculateArmaxHashV2()
			case powModeArmaxHashV1:
				want, err = b.CalculateArmaxHash()
			default:
				want = b.CalculateSha256dHash()
			}
			if err != nil {
				t.Fatalf("%s: core block hash: %v", mode, err)
			}

			// The prefix/suffix built by core.MineBlockContext's job and by armminer must match.
			corePrefix := powjob.HeaderPrefix(b.Index, b.Timestamp, b.PrevHash, b.MerkleRoot, b.Miner)
			if string(corePrefix) != string(buildHeaderPrefixBytes(&b)) {
				t.Fatalf("%s: miner header prefix differs from core job prefix", mode)
			}
			h, err := powjob.NewHasher(netID, mode, buildHeaderPrefixBytes(&b), buildHeaderSuffixBytes(&b))
			if err != nil {
				t.Fatalf("%s: NewHasher: %v", mode, err)
			}
			digest, err := h.HashNonce(nonce)
			if err != nil {
				t.Fatalf("%s: HashNonce: %v", mode, err)
			}
			if got := hex.EncodeToString(digest[:]); got != want {
				t.Fatalf("%s nonce %d: shared hasher %s != core block hash %s", mode, nonce, got, want)
			}

			stratumHash, err := calculateStratumBlockHash(&b, mode.String())
			if err != nil {
				t.Fatalf("%s: Stratum share hash: %v", mode, err)
			}
			if stratumHash != want {
				t.Fatalf("%s nonce %d: Stratum share hash %s != core block hash %s", mode, nonce, stratumHash, want)
			}
		}
	}
}
