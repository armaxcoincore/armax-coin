//go:build testhooks

package core

import (
	"encoding/json"
	"math"
	"math/big"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// TestBlockchainStateReadLocks_ConcurrentRebuildAndResolveFork exercises concurrent public
// GetBalance and GetAccountNonce reads alongside RebuildState and ResolveFork (which replace
// bc.State under bc.Lock), verifying both absence of data races and proper lock serialization.
func TestBlockchainStateReadLocks_ConcurrentRebuildAndResolveFork(t *testing.T) {
	LockNetworkForTesting(t)
	SetNetworkForTesting(true)
	t.Setenv("ARMX_DATA_DIR", t.TempDir())
	if err := SetNetwork("regtest"); err != nil {
		t.Fatalf("SetNetwork(regtest): %v", err)
	}
	target, ok := new(big.Int).SetString(RegtestProfile.PowLimitHex, 16)
	if !ok {
		t.Fatal("invalid regtest PowLimitHex")
	}
	SetTargetOverrideForTesting(target)
	t.Cleanup(func() { SetTargetOverrideForTesting(nil) })

	bc := NewBlockchain(1)
	defer bc.Close()

	minerA := newTestAccount(t, "minerA").Address
	minerB := newTestAccount(t, "minerB").Address

	mineOn := func(prev Block, miner string, extraTime int64) Block {
		cb := Transaction{
			Sender:    "SYSTEM",
			Recipient: miner,
			Amount:    InitialReward,
			Nonce:     int64(prev.Index + 1),
			Signature: "REWARD_SIG",
		}
		b := *NewBlock([]Transaction{cb}, prev.Hash, prev.Index+1, miner, target)
		b.Timestamp = prev.Timestamp + int64(TargetBlockTimeSeconds) + extraTime
		b.MerkleRoot = CalculateMerkleRootForNetwork(b.Transactions, RegtestProfile.NetworkID)
		for {
			h, err := b.CalculateHashWithError()
			if err != nil {
				t.Fatalf("CalculateHashWithError: %v", err)
			}
			if HashMeetsTarget(h, target) {
				b.Hash = h
				return b
			}
			b.Nonce++
		}
	}

	b1 := mineOn(bc.Chain[0], minerA, 0)
	if !bc.ValidateAndAddBlock(b1) {
		t.Fatal("failed to add block #1")
	}

	// Verify GetBalance/GetAccountNonce wait for an in-flight write lock rather than reading bc.State unlocked.
	bc.Lock.Lock()
	balDone := make(chan int64, 1)
	nonceDone := make(chan int64, 1)
	go func() { balDone <- bc.GetBalance(minerA) }()
	go func() { nonceDone <- bc.GetAccountNonce(minerA) }()
	select {
	case got := <-balDone:
		bc.Lock.Unlock()
		t.Fatalf("GetBalance returned %d while write lock was held", got)
	case got := <-nonceDone:
		bc.Lock.Unlock()
		t.Fatalf("GetAccountNonce returned %d while write lock was held", got)
	case <-time.After(60 * time.Millisecond):
	}
	// Locked variants must work while bc.Lock is already held.
	if got := bc.GetBalanceLocked(minerA); got != InitialReward {
		bc.Lock.Unlock()
		t.Fatalf("GetBalanceLocked = %d, want %d", got, InitialReward)
	}
	if got := bc.GetAccountNonceLocked(minerA); got != 0 {
		bc.Lock.Unlock()
		t.Fatalf("GetAccountNonceLocked = %d, want 0", got)
	}
	bc.Lock.Unlock()

	if got := <-balDone; got != InitialReward {
		t.Fatalf("GetBalance after unlock = %d, want %d", got, InitialReward)
	}
	if got := <-nonceDone; got != 0 {
		t.Fatalf("GetAccountNonce after unlock = %d, want 0", got)
	}

	// Hammer concurrent readers against RebuildState and ResolveFork under -race.
	var stop atomic.Bool
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				_ = bc.GetBalance(minerA)
				_ = bc.GetAccountNonce(minerA)
				_ = bc.GetBalance(minerB)
				_ = bc.GetAccountNonce(minerB)
			}
		}()
	}

	for i := 0; i < 6; i++ {
		if err := bc.RebuildState(); err != nil {
			stop.Store(true)
			wg.Wait()
			t.Fatalf("RebuildState iteration %d failed: %v", i, err)
		}
	}

	// Reorganize onto a heavier 2-block fork from Genesis while readers remain active.
	f1 := mineOn(bc.Chain[0], minerB, 1)
	f2 := mineOn(f1, minerB, 0)
	if err := bc.ResolveFork(0, []Block{f1, f2}); err != nil {
		stop.Store(true)
		wg.Wait()
		t.Fatalf("ResolveFork failed: %v", err)
	}

	stop.Store(true)
	wg.Wait()

	if got := bc.GetBalance(minerB); got != 2*InitialReward {
		t.Fatalf("minerB balance after fork = %d, want %d", got, 2*InitialReward)
	}
	if got := bc.GetBalance(minerA); got != 0 {
		t.Fatalf("orphaned minerA balance after fork = %d, want 0", got)
	}
}

// TestLoadBlockchainFromPath_RejectsCorruptTipHeightBeforeAlloc verifies that corrupt tip_height
// metadata (uint64 wrap, out-of-range, missing tip block, sparse high tip, or malformed length)
// fails cleanly without panicking or attempting giant slice preallocations.
func TestLoadBlockchainFromPath_RejectsCorruptTipHeightBeforeAlloc(t *testing.T) {
	LockNetworkForTesting(t)
	SetNetworkForTesting(true)
	if err := SetNetwork("regtest"); err != nil {
		t.Fatalf("SetNetwork(regtest): %v", err)
	}
	gen := GetGenesisBlock()
	genRaw, err := json.Marshal(gen)
	if err != nil {
		t.Fatalf("marshal genesis: %v", err)
	}

	cases := []struct {
		name           string
		tipBytes       []byte
		writeSparseTip uint64
	}{
		{
			name:     "max_uint64_wrap",
			tipBytes: uint64ToBytes(math.MaxUint64),
		},
		{
			name:     "above_max_supported_height",
			tipBytes: uint64ToBytes(maxStoredTipHeight + 1),
		},
		{
			name:     "large_missing_tip_block",
			tipBytes: uint64ToBytes(10_000_000),
		},
		{
			name:           "large_sparse_tip_missing_height_1",
			tipBytes:       uint64ToBytes(10_000_000),
			writeSparseTip: 10_000_000,
		},
		{
			name:     "malformed_short_tip_bytes",
			tipBytes: []byte{0x01, 0x02, 0x03},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dbPath := filepath.Join(t.TempDir(), DBFileName)
			db, err := bolt.Open(dbPath, 0600, &bolt.Options{Timeout: time.Second})
			if err != nil {
				t.Fatalf("bolt.Open: %v", err)
			}
			err = db.Update(func(tx *bolt.Tx) error {
				bktM, err := tx.CreateBucketIfNotExists(bktMeta)
				if err != nil {
					return err
				}
				if err := bktM.Put(keySchemaVersion, uint64ToBytes(CurrentSchemaVersion)); err != nil {
					return err
				}
				if err := bktM.Put(keyTipHeight, tc.tipBytes); err != nil {
					return err
				}
				bktB, err := tx.CreateBucketIfNotExists(bktBlocks)
				if err != nil {
					return err
				}
				if err := bktB.Put(uint64ToBytes(0), genRaw); err != nil {
					return err
				}
				if tc.writeSparseTip > 0 {
					if err := bktB.Put(uint64ToBytes(tc.writeSparseTip), genRaw); err != nil {
						return err
					}
				}
				return nil
			})
			_ = db.Close()
			if err != nil {
				t.Fatalf("seed corrupt db: %v", err)
			}

			bc, loaded, loadErr := loadBlockchainFromPath(dbPath)
			if bc != nil {
				bc.Close()
			}
			if loadErr == nil || loaded {
				t.Fatalf("expected loadBlockchainFromPath to reject %s, got loaded=%v err=%v", tc.name, loaded, loadErr)
			}
		})
	}
}
