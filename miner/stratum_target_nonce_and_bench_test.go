package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/armaxcoincore/armax-coin/armaxhash"
	"github.com/armaxcoincore/armax-coin/core"
)

func TestStratumNonceWrap_StaysWithinPartitionAndBelow2Pow52(t *testing.T) {
	const limit = int64(1)<<52 - 1

	base := deriveSessionNonceBase("000fffff")
	if base != 0x000fffff<<32 {
		t.Fatalf("unexpected partition base: %#x", base)
	}

	start := stratumWorkerStartNonce(base, 0xfff, 3)
	if start&^stratumNonceLocalMask != base {
		t.Fatalf("start nonce %#x left partition %#x", start, base)
	}
	if start < 0 || start > limit {
		t.Fatalf("start nonce %#x out of safe [0, %#x] range", start, limit)
	}

	for _, step := range []int64{1, 4, 8} {
		cur := (int64(0x000fffff) << 32) | 0xfffffffe
		for i := 0; i < 6; i++ {
			next := nextStratumNonce(cur, step)
			if next&^stratumNonceLocalMask != base {
				t.Fatalf("step=%d iter=%d: nonce %#x left partition %#x", step, i, next, base)
			}
			if next < 0 || next > limit {
				t.Fatalf("step=%d iter=%d: nonce %#x exceeded 2^52-1 (%#x)", step, i, next, limit)
			}
			cur = next
		}
	}
}

func TestStratumHashJob_WrapsNonceAtPartitionBoundaryAndPropagatesErrors(t *testing.T) {
	useTestnet(t)

	const partition = int64(0x000fffff) << 32
	const limit = int64(1)<<52 - 1

	var allFF [32]byte
	for i := range allFF {
		allFF[i] = 0xff
	}

	s := &stratumSession{
		opts:   stratumOptions{threads: 4},
		blocks: make(chan stratumShare, 16),
		shares: make(chan stratumShare, 16),
	}
	s.target.Store(&shareTarget{bytes: allFF})

	job := &StratumJob{
		JobID:         "job_wrap",
		PrevHash:      strings.Repeat("0a", 32),
		MerkleRoot:    strings.Repeat("0b", 32),
		PoolAddress:   core.TestnetGenesisMiner,
		Target:        everyHash,
		Timestamp:     1730000000,
		Height:        3000,
		PoWAlgo:       "armaxhash-v2",
		networkTarget: allFF,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- s.hashJob(ctx, 0, job, 1, partition|0xfffffffd)
	}()

	var got []int64
	deadline := time.After(5 * time.Second)
	for len(got) < 4 {
		select {
		case sh := <-s.blocks:
			got = append(got, sh.nonce)
		case err := <-errCh:
			t.Fatalf("hashJob exited early: %v", err)
		case <-deadline:
			t.Fatalf("timed out waiting for wrapped stratum shares; got %v", got)
		}
	}
	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("hashJob returned unexpected error: %v", err)
	}

	want := []int64{
		partition | 0xfffffffd,
		partition | 0x00000001,
		partition | 0x00000005,
		partition | 0x00000009,
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("share[%d] nonce = %#x, want %#x (all=%v)", i, got[i], want[i], got)
		}
		if got[i] < 0 || got[i] > limit {
			t.Fatalf("share[%d] nonce = %#x exceeds 2^52-1", i, got[i])
		}
	}

	badJob := *job
	badJob.PoolAddress = strings.Repeat("a", armaxhash.MaxHeaderSize+1)
	if err := s.hashJob(context.Background(), 0, &badJob, 1, 0); err == nil {
		t.Fatal("expected hashJob to return NewHasher error for oversized header")
	}
}

func TestBenchmarkArmaxHashV2Worker_UsesV2JobHasherAndHandlesErrors(t *testing.T) {
	dummy := core.GetGenesisBlock()
	dummy.Index = 13052
	dummy.Timestamp = 1762668000
	dummy.Target = "00000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"

	prefix := buildHeaderPrefixBytes(&dummy)
	suffix := buildHeaderSuffixBytes(&dummy)

	count, err := benchmarkArmaxHashV2Worker(core.NetworkID(), prefix, suffix, 1, 25*time.Millisecond)
	if err != nil {
		t.Fatalf("benchmarkArmaxHashV2Worker failed: %v", err)
	}
	if count < 256 {
		t.Fatalf("expected at least 256 hashes, got %d", count)
	}

	oversizedPrefix := make([]byte, armaxhash.MaxHeaderSize+1)
	if _, err := benchmarkArmaxHashV2Worker(core.NetworkID(), oversizedPrefix, suffix, 1, 25*time.Millisecond); err == nil {
		t.Fatal("expected error for oversized prefix in benchmarkArmaxHashV2Worker")
	}
}
