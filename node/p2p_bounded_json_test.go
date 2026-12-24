package node

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
)

// denseArray returns a JSON array of n copies of elem.
func denseArray(elem string, n int) []byte {
	var b bytes.Buffer
	b.Grow(n*(len(elem)+1) + 2)
	b.WriteByte('[')
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(elem)
	}
	b.WriteByte(']')
	return b.Bytes()
}

// heapGrowth runs fn and returns the bytes it allocated on the heap.
func heapGrowth(fn func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// assertHeapGrowthBelow fails when grown exceeds limit. Under -race the check only
// logs: the race runtime adds allocations to every decode call, so the counts no
// longer reflect what the code under test retains.
func assertHeapGrowthBelow(t *testing.T, grown, limit uint64, what string) {
	t.Helper()
	if raceDetectorEnabled {
		t.Logf("%s allocated %d bytes (ceiling %d not enforced under -race)", what, grown, limit)
		return
	}
	if grown > limit {
		t.Fatalf("%s allocated %d bytes; limit %d", what, grown, limit)
	}
}

func TestCheckJSONArrayLimits(t *testing.T) {
	tests := []struct {
		name    string
		data    string
		limits  []int
		wantErr bool
	}{
		{"empty array", `[]`, []int{0}, false},
		{"at limit", `[1,2,3]`, []int{3}, false},
		{"over limit", `[1,2,3,4]`, []int{3}, true},
		{"objects counted once", `[{"a":1,"b":2},{"c":[]}]`, []int{2, 0}, false},
		{"nested at limit", `[{"t":[{},{}]},{"t":[{}]}]`, []int{2, 2}, false},
		{"nested over limit", `[{"t":[{},{},{}]}]`, []int{2, 2}, true},
		{"array deeper than limits", `[[[]]]`, []int{5, 5}, true},
		{"object root", `{"locators":["a","b"]}`, []int{2}, false},
		{"object root over limit", `{"locators":["a","b","c"]}`, []int{2}, true},
		{"brackets inside strings ignored", `["[,,,]","\"],[",""]`, []int{3}, false},
		{"escaped backslash ends string", `["a\\",["x"]]`, []int{2, 1}, false},
		{"scalar root", `"[[[["`, nil, false},
		{"unbalanced closer", `]`, []int{1}, true},
		{"nesting depth capped", strings.Repeat(`{"a":`, maxBoundedJSONDepth+1), nil, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := checkJSONArrayLimits([]byte(tc.data), tc.limits...)
			if (err != nil) != tc.wantErr {
				t.Fatalf("checkJSONArrayLimits(%s, %v) = %v, wantErr %v", tc.data, tc.limits, err, tc.wantErr)
			}
		})
	}
}

func TestCheckJSONArrayLimitsDoesNotAllocate(t *testing.T) {
	data := denseArray("{}", 100000)
	// AllocsPerRun counts the allocations of the whole process, so goroutines that earlier tests
	// left behind can add to a single measurement. An allocating function never measures zero.
	var allocs float64
	for range 20 {
		allocs = testing.AllocsPerRun(5, func() {
			_ = checkJSONArrayLimits(data, len(data), 1)
		})
		if allocs == 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if allocs != 0 {
		t.Fatalf("checkJSONArrayLimits allocated %.0f times per run; want 0", allocs)
	}
}

func TestDecodeJSONArrayPrefix(t *testing.T) {
	got, err := decodeJSONArrayPrefix[string]([]byte(`["a","b","c","d"]`), 2)
	if err != nil || len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("prefix decode = %v, %v; want [a b]", got, err)
	}
	got, err = decodeJSONArrayPrefix[string]([]byte(`["a"]`), 5)
	if err != nil || len(got) != 1 {
		t.Fatalf("short decode = %v, %v; want [a]", got, err)
	}
	got, err = decodeJSONArrayPrefix[string]([]byte(`null`), 5)
	if err != nil || got != nil {
		t.Fatalf("null decode = %v, %v; want nil slice", got, err)
	}
	for _, bad := range []string{`{"a":1}`, `"x"`, `["a",`, `[1]`, ``} {
		if _, err := decodeJSONArrayPrefix[string]([]byte(bad), 5); err == nil {
			t.Fatalf("decodeJSONArrayPrefix(%q) accepted malformed input", bad)
		}
	}
}

func TestDecodeForkpointRequestKeepsLeadingLocators(t *testing.T) {
	locators := make([]string, 200)
	for i := range locators {
		locators[i] = strings.Repeat("0", 60) + fmt.Sprintf("%04x", i)
	}
	wire, err := json.Marshal(ForkpointRequest{Locators: locators})
	if err != nil {
		t.Fatal(err)
	}
	req, err := decodeForkpointRequest(wire)
	if err != nil || len(req.Locators) != maxForkpointLocators {
		t.Fatalf("decoded %d locators, err %v; want %d", len(req.Locators), err, maxForkpointLocators)
	}
	for i, loc := range req.Locators {
		if loc != locators[i] {
			t.Fatalf("locator %d = %q; want %q", i, loc, locators[i])
		}
	}

	// Field matching stays case-insensitive and unknown fields are skipped, as with
	// json.Unmarshal.
	req, err = decodeForkpointRequest([]byte(`{"extra":[1,{"a":[]}],"Locators":["aa","bb"],"more":null}`))
	if err != nil || len(req.Locators) != 2 || req.Locators[1] != "bb" {
		t.Fatalf("mixed-field request = %+v, %v", req, err)
	}
	for _, bad := range []string{`["aa"]`, `{"locators":"aa"}`, `{"locators":["aa"`, `{"locators":[1]}`} {
		if _, err := decodeForkpointRequest([]byte(bad)); err == nil {
			t.Fatalf("decodeForkpointRequest(%q) accepted malformed input", bad)
		}
	}
}

func TestDecodeForkpointRequestDenseLocatorsBoundedMemory(t *testing.T) {
	payload := []byte(`{"locators":` + string(denseArray(`""`, 2_000_000)) + `}`)
	var req ForkpointRequest
	var err error
	grown := heapGrowth(func() {
		req, err = decodeForkpointRequest(payload)
	})
	if err != nil || len(req.Locators) != maxForkpointLocators {
		t.Fatalf("decoded %d locators, err %v; want %d", len(req.Locators), err, maxForkpointLocators)
	}
	// Skipped entries are read one at a time and dropped; collecting all 2M strings
	// would retain 32 MB of string headers alone.
	assertHeapGrowthBelow(t, grown, 8<<20, "decoding a dense locator list")
}

func TestMempoolResponseDecodeStopsAtCap(t *testing.T) {
	data := denseArray(`{"sender":"x"}`, 500000)
	var txs []core.Transaction
	var err error
	grown := heapGrowth(func() {
		txs, err = decodeJSONArrayPrefix[core.Transaction](data, maxMempoolResponseTxs)
	})
	if err != nil || len(txs) != maxMempoolResponseTxs {
		t.Fatalf("decoded %d txs, err %v; want %d", len(txs), err, maxMempoolResponseTxs)
	}
	// The decoder buffers part of the input; decoding all 500k entries would need
	// about 80 MB for the structs alone.
	assertHeapGrowthBelow(t, grown, 4<<20, "decoding a capped mempool response")
}

func TestDecodeBoundedBlockTransactionLimit(t *testing.T) {
	makeBlock := func(n int) []byte {
		return []byte(`{"index":5,"transactions":` + string(denseArray("{}", n)) + `}`)
	}
	block, err := decodeBoundedBlock(makeBlock(core.MaxBlockTransactions))
	if err != nil || block.Index != 5 || len(block.Transactions) != core.MaxBlockTransactions {
		t.Fatalf("block at the transaction limit: index=%d txs=%d err=%v", block.Index, len(block.Transactions), err)
	}
	if _, err := decodeBoundedBlock(makeBlock(core.MaxBlockTransactions + 1)); !errors.Is(err, errJSONArrayTooLong) {
		t.Fatalf("block over the transaction limit: err=%v; want errJSONArrayTooLong", err)
	}
}

func TestDecodeBlockRangeResponseLimits(t *testing.T) {
	wire, err := json.Marshal(BlockRangeResponse{FromIndex: 1, ToIndex: SyncChunkSize, Blocks: sampleBlocks(SyncChunkSize, false)})
	if err != nil {
		t.Fatal(err)
	}
	br, err := decodeBlockRangeResponse(wire)
	if err != nil || len(br.Blocks) != SyncChunkSize {
		t.Fatalf("full chunk: blocks=%d err=%v", len(br.Blocks), err)
	}

	oversized := []byte(`{"from_index":1,"to_index":1,"blocks":` + string(denseArray("{}", SyncChunkSize+1)) + `}`)
	if _, err := decodeBlockRangeResponse(oversized); !errors.Is(err, errJSONArrayTooLong) {
		t.Fatalf("oversized chunk: err=%v; want errJSONArrayTooLong", err)
	}
}

func TestDenseBlockPayloadRejectedWithBoundedMemory(t *testing.T) {
	// One block element with millions of empty transactions: about 6 MB on the
	// wire, which would decode into well over 300 MB of transaction structs.
	payload := []byte(`{"index":1,"transactions":` + string(denseArray("{}", 2_000_000)) + `}`)
	var err error
	start := time.Now()
	grown := heapGrowth(func() {
		_, err = decodeBoundedBlock(payload)
	})
	if !errors.Is(err, errJSONArrayTooLong) {
		t.Fatalf("dense block payload: err=%v; want errJSONArrayTooLong", err)
	}
	assertHeapGrowthBelow(t, grown, 1<<20, "rejecting a dense block payload")
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("rejecting a dense block payload took %v", d)
	}
}

func deflateBase64(t *testing.T, plain []byte) string {
	t.Helper()
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func TestDenseCompressedBlockRangeRejectedWithBoundedMemory(t *testing.T) {
	// Just under the inflate cap: a dense array of empty blocks that compresses to
	// a few kilobytes but would decode into gigabytes of block structs.
	n := (maxInflatedRangeBytes - 2) / 3
	plain := denseArray("{}", n)
	if len(plain) > maxInflatedRangeBytes {
		t.Fatalf("test payload %d bytes exceeds inflate cap", len(plain))
	}
	resp := BlockRangeResponse{FromIndex: 1, ToIndex: 1, Enc: encDeflate, Z: deflateBase64(t, plain)}
	plain = nil

	var err error
	grown := heapGrowth(func() {
		err = resp.expandBlocks()
	})
	if !errors.Is(err, errJSONArrayTooLong) {
		t.Fatalf("dense compressed range: err=%v; want errJSONArrayTooLong", err)
	}
	// Inflating to the cap costs up to ~2x the cap while io.ReadAll grows its buffer;
	// decoding the elements would cost about 1.5 GiB more.
	assertHeapGrowthBelow(t, grown, 4*maxInflatedRangeBytes, "rejecting a dense compressed range")
}

func TestExpandSyncBlockRangeUsesSharedInflateSlots(t *testing.T) {
	p := &PeerServer{}
	blocks := sampleBlocks(5, false)
	z := compressBlocks(blocks)
	if z == "" {
		t.Fatal("expected sample blocks to compress")
	}

	br := BlockRangeResponse{FromIndex: 1, ToIndex: 5, Enc: encDeflate, Z: z}
	if err := p.expandSyncBlockRange(&br); err != nil || len(br.Blocks) != 5 {
		t.Fatalf("expand with free slots: blocks=%d err=%v", len(br.Blocks), err)
	}

	// Occupy every decompression slot: a sync fetch must back off instead of
	// inflating beside the PUSH_BLOCKS handlers already holding them.
	var releases []func()
	for i := 0; i < maxConcurrentPushDecompress; i++ {
		rel, ok := p.acquirePushDecompressSlot(time.Time{}, nil)
		if !ok {
			t.Fatalf("could not take decompression slot %d", i)
		}
		releases = append(releases, rel)
	}
	br = BlockRangeResponse{FromIndex: 1, ToIndex: 5, Enc: encDeflate, Z: z}
	if err := p.expandSyncBlockRange(&br); err == nil {
		t.Fatal("expandSyncBlockRange inflated while every decompression slot was taken")
	}
	for _, rel := range releases {
		rel()
	}

	plainResp := BlockRangeResponse{FromIndex: 1, ToIndex: 5, Blocks: blocks}
	if err := p.expandSyncBlockRange(&plainResp); err != nil || len(plainResp.Blocks) != 5 {
		t.Fatalf("plain response changed: blocks=%d err=%v", len(plainResp.Blocks), err)
	}
}
