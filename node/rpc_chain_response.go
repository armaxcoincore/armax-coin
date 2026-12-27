package node

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/armaxcoincore/armax-coin/core"
)

// maxChainResponseBytes bounds the block JSON in one /chain response. Fifty full blocks are about
// 200 MB of JSON, which any client could request without credentials.
const maxChainResponseBytes = 64 << 20

// chainPage is the envelope of a paginated or searched /chain response.
type chainPage struct {
	blocks      []core.Block
	totalBlocks int
	page        int
	limit       int
	totalPages  int
}

// writeChainPage writes p as JSON with at most maxBytes of blocks (see writeBlockArray). If blocks
// had to be left out, the envelope also carries "truncated": true, and the client has to repeat the
// request with a smaller limit to get them.
func writeChainPage(w io.Writer, p chainPage, maxBytes int) error {
	if _, err := io.WriteString(w, `{"blocks":`); err != nil {
		return err
	}
	truncated, err := writeBlockArray(w, p.blocks, maxBytes)
	if err != nil {
		return err
	}
	suffix := ""
	if truncated {
		suffix = `,"truncated":true`
	}
	_, err = fmt.Fprintf(w, `,"limit":%d,"page":%d,"total_blocks":%d,"total_pages":%d%s}`+"\n",
		p.limit, p.page, p.totalBlocks, p.totalPages, suffix)
	return err
}

// writeBlockArray writes blocks as a JSON array and stops before the block that would exceed
// maxBytes, reporting that it did. The first block is always written. Blocks are encoded one at a
// time, so a slow client or many parallel requests cost the memory of single blocks, not of pages.
func writeBlockArray(w io.Writer, blocks []core.Block, maxBytes int) (truncated bool, err error) {
	written := 0
	separator := "["
	for i := range blocks {
		data, err := json.Marshal(&blocks[i])
		if err != nil {
			return false, err
		}
		if i > 0 && written+len(data) > maxBytes {
			truncated = true
			break
		}
		written += len(data)
		if _, err := io.WriteString(w, separator); err != nil {
			return false, err
		}
		if _, err := w.Write(data); err != nil {
			return false, err
		}
		separator = ","
	}
	end := "]"
	if len(blocks) == 0 {
		end = "[]"
	}
	_, err = io.WriteString(w, end)
	return truncated, err
}

// newestBlocksWithin returns the longest suffix of blocks, at least the last one, whose JSON fits
// maxBytes. The plain array form of /chain ends at the tip and has no field to report a cut, so it
// gives up its oldest blocks.
func newestBlocksWithin(blocks []core.Block, maxBytes int) []core.Block {
	size := 0
	for i := len(blocks) - 1; i >= 0; i-- {
		size += blocks[i].Size()
		if size > maxBytes && i < len(blocks)-1 {
			return blocks[i+1:]
		}
	}
	return blocks
}
