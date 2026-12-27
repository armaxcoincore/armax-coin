//go:build testhooks

package node

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
)

func chainResponseBlocks(n int) []core.Block {
	blocks := make([]core.Block, n)
	for i := range blocks {
		blocks[i] = core.Block{
			Index:        i,
			Hash:         fmt.Sprintf("%064x", i),
			Miner:        "a<b>&c", // characters that JSON escapes for HTML
			Transactions: []core.Transaction{{Sender: "SYSTEM", Signature: strings.Repeat("ab", 500)}},
		}
	}
	return blocks
}

// TestWriteChainPage_KeepsResponseFormat verifies that a page written block by block is identical to
// the encoding of the whole envelope, which existing clients parse.
func TestWriteChainPage_KeepsResponseFormat(t *testing.T) {
	for _, n := range []int{0, 1, 3} {
		blocks := chainResponseBlocks(n)
		var want bytes.Buffer
		if err := json.NewEncoder(&want).Encode(map[string]interface{}{
			"total_blocks": 77, "page": 2, "limit": 25, "total_pages": 4, "blocks": blocks,
		}); err != nil {
			t.Fatal(err)
		}
		var got bytes.Buffer
		if err := writeChainPage(&got, chainPage{blocks: blocks, totalBlocks: 77, page: 2, limit: 25, totalPages: 4}, 1<<20); err != nil {
			t.Fatalf("%d blocks: %v", n, err)
		}
		if got.String() != want.String() {
			t.Errorf("%d blocks:\n got %s\nwant %s", n, got.String(), want.String())
		}
	}
}

// TestWriteChainPage_ReportsTruncation verifies that a page over the byte limit ends early and says
// so, so that a client can tell it from a complete page, and that one block is always returned.
func TestWriteChainPage_ReportsTruncation(t *testing.T) {
	blocks := chainResponseBlocks(5)
	for _, tc := range []struct {
		maxBytes, want int
	}{
		{maxBytes: blocks[0].Size()*2 + 10, want: 2},
		{maxBytes: 1, want: 1},
		{maxBytes: 1 << 20, want: 5},
	} {
		var out bytes.Buffer
		if err := writeChainPage(&out, chainPage{blocks: blocks, totalBlocks: 5, page: 1, limit: 5, totalPages: 1}, tc.maxBytes); err != nil {
			t.Fatal(err)
		}
		var page struct {
			Blocks    []core.Block `json:"blocks"`
			Truncated bool         `json:"truncated"`
		}
		if err := json.Unmarshal(out.Bytes(), &page); err != nil {
			t.Fatalf("limit %d: %v", tc.maxBytes, err)
		}
		if len(page.Blocks) != tc.want || page.Truncated != (tc.want < len(blocks)) {
			t.Errorf("limit %d: %d blocks, truncated %v; want %d blocks", tc.maxBytes, len(page.Blocks), page.Truncated, tc.want)
		}

		newest := newestBlocksWithin(blocks, tc.maxBytes)
		if len(newest) != tc.want || newest[len(newest)-1].Index != 4 {
			t.Errorf("limit %d: newestBlocksWithin returned %d blocks ending at #%d; want %d ending at #4",
				tc.maxBytes, len(newest), newest[len(newest)-1].Index, tc.want)
		}
	}
}

// TestRPCChain_LargePagesAreBounded verifies that /chain bounds the size of its responses in every
// form, and that the omitted blocks can be read with a smaller limit.
func TestRPCChain_LargePagesAreBounded(t *testing.T) {
	t.Setenv("ARMX_DATA_DIR", t.TempDir())
	bc, err := core.NewBlockchainWithStoragePath(1, filepath.Join(t.TempDir(), "chain.db"))
	if err != nil {
		t.Fatalf("init blockchain: %v", err)
	}
	t.Cleanup(func() { _ = bc.Close() })
	// 25 blocks of about 4 MB; they share one string, so the chain itself stays small.
	signature := strings.Repeat("ab", 2_000_000)
	bc.Lock.Lock()
	for i := 1; i <= 25; i++ {
		bc.Chain = append(bc.Chain, core.Block{
			Index: i, Hash: fmt.Sprintf("%064x", i), Miner: "bigminer",
			Transactions: []core.Transaction{{Sender: "SYSTEM", Signature: signature}},
		})
	}
	bc.Lock.Unlock()
	handler := NewRPCHandler(bc, nil, nil, nil)
	get := func(url string) []byte {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, url, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status %d", url, w.Code)
		}
		if w.Body.Len() > maxChainResponseBytes+4096 {
			t.Fatalf("%s: response of %d bytes exceeds the limit", url, w.Body.Len())
		}
		return w.Body.Bytes()
	}
	type header struct {
		Index int `json:"index"`
	}
	for _, url := range []string{"/chain?limit=50", "/chain?q=bigminer"} {
		var page struct {
			Blocks    []header `json:"blocks"`
			Truncated bool     `json:"truncated"`
		}
		if err := json.Unmarshal(get(url), &page); err != nil {
			t.Fatalf("%s: %v", url, err)
		}
		if !page.Truncated || len(page.Blocks) != 16 || page.Blocks[0].Index != 25 {
			t.Fatalf("%s: truncated %v with %d blocks", url, page.Truncated, len(page.Blocks))
		}
	}
	var plain []header
	if err := json.Unmarshal(get("/chain"), &plain); err != nil {
		t.Fatalf("/chain: %v", err)
	}
	if len(plain) != 16 || plain[len(plain)-1].Index != 25 {
		t.Fatalf("/chain returned %d blocks; want the newest 16", len(plain))
	}

	var next struct {
		Blocks    []header `json:"blocks"`
		Truncated bool     `json:"truncated"`
	}
	if err := json.Unmarshal(get("/chain?limit=8&page=3"), &next); err != nil {
		t.Fatalf("smaller page: %v", err)
	}
	if next.Truncated || len(next.Blocks) != 8 || next.Blocks[0].Index != 9 {
		t.Fatalf("smaller page: truncated %v, %d blocks from #%d; want 8 from #9", next.Truncated, len(next.Blocks), next.Blocks[0].Index)
	}
}
