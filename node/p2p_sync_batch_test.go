package node

import (
	"math/big"
	"testing"
)

// TestSyncBatchFull_ForkBatchGrowsUntilHeavier verifies the sync batch cut-off: extension batches
// stop at MaxSyncBatchBytes, while a fork batch keeps fetching past it until its chainwork exceeds
// the local blocks above the fork point, bounded by MaxForkSyncBatchBytes and the block count.
func TestSyncBatchFull_ForkBatchGrowsUntilHeavier(t *testing.T) {
	const maxBlocks = 1000
	light := big.NewInt(5)
	local := big.NewInt(10)
	heavier := big.NewInt(11)
	equal := big.NewInt(10)

	cases := []struct {
		name      string
		blocks    int
		bytes     int
		isFork    bool
		batchWork *big.Int
		suffix    *big.Int
		want      bool
	}{
		{"empty batch always fetches", 0, MaxForkSyncBatchBytes, true, light, local, false},
		{"extension below byte budget", 4, MaxSyncBatchBytes - 1, false, nil, nil, false},
		{"extension at byte budget", 4, MaxSyncBatchBytes, false, nil, nil, true},
		{"fork below byte budget", 4, MaxSyncBatchBytes - 1, true, light, local, false},
		{"lighter fork past byte budget keeps fetching", 5, MaxSyncBatchBytes + 1, true, light, local, false},
		{"equal-work fork keeps fetching", 5, MaxSyncBatchBytes + 1, true, equal, local, false},
		{"heavier fork past byte budget commits", 5, MaxSyncBatchBytes + 1, true, heavier, local, true},
		{"lighter fork stops at fork ceiling", 33, MaxForkSyncBatchBytes, true, light, local, true},
		{"block count bound applies to forks", maxBlocks, MaxSyncBatchBytes + 1, true, light, local, true},
		{"fork without suffix work falls back to byte budget", 5, MaxSyncBatchBytes, true, light, nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := syncBatchFull(tc.blocks, maxBlocks, tc.bytes, tc.isFork, tc.batchWork, tc.suffix)
			if got != tc.want {
				t.Fatalf("syncBatchFull(blocks=%d, bytes=%d, fork=%v) = %v, want %v", tc.blocks, tc.bytes, tc.isFork, got, tc.want)
			}
		})
	}
}
