package core

import (
	"encoding/json"
	"fmt"
	"testing"
)

// TestStoreCompression_DefaultOn checks that compression is on unless the environment explicitly
// turns it off with ARMX_STORE_COMPRESSION=0.
func TestStoreCompression_DefaultOn(t *testing.T) {
	for _, tc := range []struct {
		env  string
		want bool
	}{
		{"", true},
		{"1", true},
		{"true", true},
		{"0", false},
	} {
		if got := storeCompressionDefault(tc.env); got != tc.want {
			t.Errorf("storeCompressionDefault(%q) = %v, want %v", tc.env, got, tc.want)
		}
	}
}

// TestEncodeRecord_UndoUsesStrongerLevel checks that undo records, structured JSON full of
// repeated field names, are stored smaller by encodeStateRecord than by the block encoder, and
// that both forms still decode to the original record.
func TestEncodeRecord_UndoUsesStrongerLevel(t *testing.T) {
	defer SetStoreCompression(StoreCompressionEnabled())
	SetStoreCompression(true)

	undo := BlockUndoRecord{Height: 25_000, PrevAccs: map[string]AccountState{}}
	for i := 0; i < 40; i++ {
		acc := AccountState{Balance: int64(1_000_000_000 + i*7919), Nonce: int64(i)}
		for h := 0; h < 30; h++ {
			acc.Immature = append(acc.Immature, ImmatureReward{Amount: InitialReward, Height: 24_900 + h})
		}
		undo.PrevAccs[fmt.Sprintf("armx1q%058d", i)] = acc
	}
	raw, err := json.Marshal(undo)
	if err != nil {
		t.Fatal(err)
	}

	state, block := encodeStateRecord(raw), encodeRecord(raw)
	if len(state) >= len(block) {
		t.Fatalf("undo record: state encoder %d B, block encoder %d B; want the state encoder smaller", len(state), len(block))
	}
	for name, enc := range map[string][]byte{"state": state, "block": block} {
		var back BlockUndoRecord
		if err := unmarshalRecord(enc, &back); err != nil {
			t.Fatalf("%s encoding does not decode: %v", name, err)
		}
		if back.Height != undo.Height || len(back.PrevAccs) != len(undo.PrevAccs) {
			t.Fatalf("%s encoding lost data", name)
		}
	}
	t.Logf("undo record: plain %d B, block levels %d B, state levels %d B", len(raw), len(block), len(state))
}
