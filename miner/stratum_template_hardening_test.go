package main

import (
	"bufio"
	"fmt"
	"math"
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
	useTestnet(t)
	const jobID, prevHash, merkleRoot, address, target, ntime, clean, height, algo = 0, 1, 2, 3, 4, 5, 6, 7, 8
	hash := strings.Repeat("0a", 32)
	valid := func() []interface{} {
		return []interface{}{"job_42", hash, hash, core.TestnetGenesisMiner, fmt.Sprintf("%064x", core.DifficultyToTarget(1)), "671f8c00", false, 42.0, "armaxhash-v2"}
	}

	want := StratumJob{
		JobID: "job_42", PrevHash: hash, MerkleRoot: hash, PoolAddress: core.TestnetGenesisMiner,
		Target: fmt.Sprintf("%064x", core.DifficultyToTarget(1)), Timestamp: 0x671f8c00, Height: 42, PoWAlgo: "armaxhash-v2",
	}
	want.networkTarget, _ = bigIntToTargetBytes32(core.DifficultyToTarget(1))
	if job, err := parseStratumNotify(valid()); err != nil || *job != want {
		t.Fatalf("parseStratumNotify = %+v, %v; want %+v", job, err, want)
	}

	for _, tc := range []struct {
		name  string
		field int
		value interface{}
		want  string // part of the error; "" means that the value is accepted
	}{
		{"height as text", height, "42", ""},
		{"no clean flag", clean, nil, ""},
		{"no algorithm", algo, nil, ""},
		{"target without leading zeros", target, core.DifficultyToTarget(1).Text(16), "target"},
		{"uppercase target", target, strings.ToUpper(fmt.Sprintf("%064x", core.DifficultyToTarget(1))), "target"},
		{"all-zero 64-char target", target, strings.Repeat("0", 64), "target"},
		{"short 63-char target", target, strings.Repeat("f", 63), "target"},

		{"empty job ID", jobID, "", "job ID"},
		{"numeric job ID", jobID, 7.0, "job ID"},
		{"job ID with a line break", jobID, "job\n[2026] fake line", "job ID"},
		{"job ID with an escape sequence", jobID, "job\x1b[2J", "job ID"},
		{"job ID with a space", jobID, "job 42", "job ID"},
		{"job ID outside ASCII", jobID, "jöb", "job ID"},
		{"long job ID", jobID, strings.Repeat("j", maxStratumJobIDLength+1), "job ID"},

		{"blank previous hash", prevHash, "   ", "hashes"},
		{"short previous hash", prevHash, "0a", "hashes"},
		{"uppercase previous hash", prevHash, strings.ToUpper(hash), "hashes"},
		{"previous hash with a separator", prevHash, hash[:40] + ":" + hash[41:], "hashes"},
		{"merkle root with more fields", merkleRoot, hash + ":" + core.GenesisMiner, "hashes"},
		{"merkle root with a separator", merkleRoot, hash[:10] + ":" + hash[11:], "hashes"},
		{"no merkle root", merkleRoot, nil, "hashes"},

		{"empty address", address, "", "pool address"},
		{"address with a wrong checksum", address, core.TestnetGenesisMiner[:len(core.TestnetGenesisMiner)-1] + "q", "pool address"},
		{"address with a nonce", address, core.TestnetGenesisMiner + ":7", "pool address"},
		{"uppercase address", address, strings.ToUpper(core.TestnetGenesisMiner), "pool address"},

		{"target is not hex", target, "zzzz", "target"},
		{"target with a prefix", target, "0xffff", "target"},
		{"target with a sign", target, "+ffff", "target"},
		{"negative target", target, "-ffff", "target"},
		{"target with a space", target, " ffff", "target"},
		{"zero target", target, "0", "target"},
		{"target above 256 bits", target, "1" + strings.Repeat("0", 64), "target"},
		{"long target", target, "0" + strings.Repeat("f", 64), "target"},
		{"no target", target, nil, "target"},

		{"no ntime", ntime, "", "ntime"},
		{"ntime is not hex", ntime, "12:00", "ntime"},
		{"ntime as a number", ntime, 1730120704.0, "ntime"},
		{"zero ntime", ntime, "0", "ntime"},

		{"zero height", height, 0.0, "height"},
		{"negative height", height, -1.0, "height"},
		{"fractional height", height, 42.5, "height"},
		{"height above the int range", height, 1e300, "height"},
		{"height as other text", height, "42x", "height"},
		{"no height", height, nil, "height"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			params := valid()
			params[tc.field] = tc.value
			job, err := parseStratumNotify(params)
			if tc.want == "" && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("job = %+v, err = %v; want an error about %q", job, err, tc.want)
			}
			if err != nil && strings.ContainsFunc(err.Error(), func(r rune) bool { return r < ' ' || r == 0x7f }) {
				t.Fatalf("the error passes control characters on: %q", err)
			}
		})
	}
	if job, err := parseStratumNotify(valid()[:height]); err == nil {
		t.Fatalf("a message without a height was accepted: %+v", job)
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
