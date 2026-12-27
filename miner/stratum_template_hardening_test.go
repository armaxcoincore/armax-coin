package main

import (
	"bufio"
	"fmt"
	"math"
	"math/big"
	"strings"
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
)

func TestMiner_FloatDifficultyToTargetEdgeCases(t *testing.T) {
	diffs := []float64{
		math.NaN(),
		math.Inf(1),
		math.Inf(-1),
		-10.5,
		0,
		0.0001,
		1,
		1e200,
	}
	for _, d := range diffs {
		tgt := floatDifficultyToTarget(d)
		if tgt == nil || tgt.Sign() <= 0 || tgt.Cmp(core.MaxTarget256) > 0 {
			t.Fatalf("floatDifficultyToTarget(%v) returned out-of-range target: %v", d, tgt)
		}
	}
}

func TestStratum_ParseNotifyValidation(t *testing.T) {
	validTargetHex := core.DifficultyToTarget(1).Text(16)
	overMaxHex := new(big.Int).Add(core.MaxTarget256, big.NewInt(1)).Text(16)

	invalidCases := []struct {
		name   string
		params []interface{}
	}{
		{"too_few_params", []interface{}{"j1", "prev", "mr", "armx1...", validTargetHex}},
		{"blank_prevhash", []interface{}{"j1", "   ", "mr", "armx1...", validTargetHex, "1700000000"}},
		{"invalid_hex_target", []interface{}{"j1", "prev", "mr", "armx1...", "zzzz", "1700000000"}},
		{"zero_target", []interface{}{"j1", "prev", "mr", "armx1...", "0", "1700000000"}},
		{"over_max_target", []interface{}{"j1", "prev", "mr", "armx1...", overMaxHex, "1700000000"}},
		{"negative_height", []interface{}{"j1", "prev", "mr", "armx1...", validTargetHex, "1700000000", true, float64(-1)}},
	}

	for _, tc := range invalidCases {
		if job, err := parseStratumNotify(tc.params); err == nil {
			t.Fatalf("parseStratumNotify(%s) expected error, got %+v", tc.name, job)
		}
	}

	job, err := parseStratumNotify([]interface{}{
		"job-42", "abc123prev", "mr456", "armx1pool", validTargetHex, "1700000000", true, float64(42), "armaxhash-v2",
	})
	if err != nil {
		t.Fatalf("parseStratumNotify valid failed: %v", err)
	}
	if job.JobID != "job-42" || job.Height != 42 || !job.CleanJobs {
		t.Fatalf("unexpected parsed stratum job: %+v", job)
	}
}

func TestMiner_ValidateBlockTemplate(t *testing.T) {
	core.LockNetworkForTesting(t)
	if err := core.SetNetwork("testnet"); err != nil {
		t.Fatal(err)
	}
	const (
		now     = int64(1_800_000_000)
		splitTo = 100 // last height of the treasury split in this test
		height  = 25_000
	)
	treasury, foreign := core.RegtestTreasuryAddress, core.GenesisMiner
	core.SetTreasuryAddress(treasury)
	core.SetTreasurySplitEndHeight(splitTo)

	// The template a current armcoind sends for a height without the treasury split.
	plain := func() *BlockTemplate {
		return &BlockTemplate{
			Height:            height,
			PreviousBlockHash: strings.Repeat("0a", 32),
			CurTime:           now,
			MinTime:           now - 60,
			MaxTime:           now + 15,
			CoinbaseValue:     60 * core.CoinUnit,
			Target:            fmt.Sprintf("%064x", core.DifficultyToTarget(1)),
			PoWAlgo:           "armaxhash-v2",
		}
	}
	split := func() *BlockTemplate {
		tmpl := plain()
		tmpl.Height, tmpl.PoWAlgo = splitTo, "sha256d"
		tmpl.TreasuryActive, tmpl.TreasuryAddress, tmpl.TreasuryValue = true, treasury, 12*core.CoinUnit
		return tmpl
	}

	cases := []struct {
		name    string
		base    func() *BlockTemplate
		change  func(*BlockTemplate)
		wantErr string // "" means valid
	}{
		{"current daemon", plain, func(*BlockTemplate) {}, ""},
		{"older daemon without maxtime and pow_algo", plain, func(b *BlockTemplate) { b.MaxTime, b.MinTime, b.PoWAlgo = 0, 0, "" }, ""},
		{"target without leading zeros", plain, func(b *BlockTemplate) { b.Target = strings.TrimLeft(b.Target, "0") }, ""},
		{"treasury split", split, func(*BlockTemplate) {}, ""},

		{"negative height", plain, func(b *BlockTemplate) { b.Height = -1 }, "height"},
		{"blank previous hash", plain, func(b *BlockTemplate) { b.PreviousBlockHash = "   " }, "previousblockhash"},
		{"short previous hash", plain, func(b *BlockTemplate) { b.PreviousBlockHash = "0000abc" }, "previousblockhash"},
		{"uppercase previous hash", plain, func(b *BlockTemplate) { b.PreviousBlockHash = strings.Repeat("0A", 32) }, "previousblockhash"},
		{"previous hash with a separator", plain, func(b *BlockTemplate) { b.PreviousBlockHash = strings.Repeat("0a", 31) + ":a" }, "previousblockhash"},
		{"no curtime", plain, func(b *BlockTemplate) { b.CurTime = 0 }, "curtime"},
		{"maxtime before curtime", plain, func(b *BlockTemplate) { b.MaxTime = now - 1 }, "maxtime"},
		{"maxtime before mintime", plain, func(b *BlockTemplate) { b.MinTime = now + 16 }, "maxtime"},
		{"negative coinbase value", plain, func(b *BlockTemplate) { b.CoinbaseValue = -1 }, "coinbase value"},
		{"coinbase value above the supply", plain, func(b *BlockTemplate) { b.CoinbaseValue = core.MaxSupply + 1 }, "coinbase value"},
		{"other pow algorithm", plain, func(b *BlockTemplate) { b.PoWAlgo = "sha256d" }, "pow_algo"},
		{"target is not hex", plain, func(b *BlockTemplate) { b.Target = "not-hex" }, "target"},
		{"zero target", plain, func(b *BlockTemplate) { b.Target = "0" }, "target"},
		{"target above 256 bits", plain, func(b *BlockTemplate) { b.Target = "1" + strings.Repeat("0", 64) }, "target"},
		{"negative target", plain, func(b *BlockTemplate) { b.Target = "-1" }, "target"},
		{"no target", plain, func(b *BlockTemplate) { b.Target, b.Difficulty = "", math.NaN() }, "target"},

		{"treasury after the split", plain, func(b *BlockTemplate) {
			b.TreasuryActive, b.TreasuryAddress, b.TreasuryValue = true, treasury, 12*core.CoinUnit
		}, "treasury_active"},
		{"split left out", split, func(b *BlockTemplate) { b.TreasuryActive = false }, "treasury_active"},
		{"foreign treasury address", split, func(b *BlockTemplate) { b.TreasuryAddress = foreign }, "treasury_address"},
		{"no treasury value", split, func(b *BlockTemplate) { b.TreasuryValue = 0 }, "treasury_value"},
		{"treasury value above the supply", split, func(b *BlockTemplate) { b.TreasuryValue = core.MaxSupply + 1 }, "treasury_value"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmpl := tc.base()
			tc.change(tmpl)
			target, err := validateMinedBlockTemplate(tmpl)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("target = %v, err = %v; want an error about %q", target, err, tc.wantErr)
				}
				return
			}
			if err != nil || target.Cmp(core.DifficultyToTarget(1)) != 0 {
				t.Fatalf("target = %v, err = %v; want the template target", target, err)
			}
		})
	}
	if _, err := validateMinedBlockTemplate(nil); err == nil {
		t.Fatal("nil template was accepted")
	}
}

func TestStratum_BoundedLineReadAndThreadClamp(t *testing.T) {
	okLine := strings.Repeat("a", 512) + "\n"
	got, err := readBoundedStratumLine(bufio.NewReader(strings.NewReader(okLine)), maxStratumLineBytes)
	if err != nil || got != okLine {
		t.Fatalf("expected valid bounded read, got len=%d err=%v", len(got), err)
	}

	oversized := strings.Repeat("b", maxStratumLineBytes+128) + "\n"
	if _, err := readBoundedStratumLine(bufio.NewReader(strings.NewReader(oversized)), maxStratumLineBytes); err == nil {
		t.Fatalf("expected error reading stratum line exceeding %d bytes", maxStratumLineBytes)
	}

	limit := core.MaxAllowedMiningThreads()
	threads, auto := GetOptimalCPUWorkerThreads(limit + 500)
	if auto {
		t.Fatalf("expected auto=false when explicit thread count was passed")
	}
	if threads < 1 || threads > limit {
		t.Fatalf("expected explicit threads to be clamped to [1, %d], got %d", limit, threads)
	}
}
