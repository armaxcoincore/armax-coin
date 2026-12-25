package node

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
)

const (
	encDeflate = "deflate"
	// maxInflatedRangeBytes bounds decompressed block-range payloads (zip-bomb guard).
	maxInflatedRangeBytes = 32 << 20
	// minCompressSavings: compressed (base64) form must be at least 10% smaller to be used.
	minCompressSavingsDiv = 10
)

// p2pCompressionEnabled controls whether this node asks peers for compressed block ranges.
// Set ARMX_P2P_COMPRESSION=0 to disable; serving compressed ranges always works when asked.
func p2pCompressionEnabled() bool {
	return os.Getenv("ARMX_P2P_COMPRESSION") != "0"
}

func acceptsDeflate(accept []string) bool {
	for _, a := range accept {
		if a == encDeflate {
			return true
		}
	}
	return false
}

// compressBlocks returns base64(DEFLATE(JSON(blocks))), or "" if compression is not worthwhile.
// HuffmanOnly is tried as well because hex hashes and signatures give LZ77 no matches.
func compressBlocks(blocks []core.Block) string {
	plain, err := json.Marshal(blocks)
	if err != nil {
		return ""
	}
	var best []byte
	for _, level := range []int{flate.BestSpeed, flate.HuffmanOnly} {
		var buf bytes.Buffer
		w, err := flate.NewWriter(&buf, level)
		if err != nil {
			continue
		}
		if _, err := w.Write(plain); err != nil {
			continue
		}
		if err := w.Close(); err != nil {
			continue
		}
		if best == nil || buf.Len() < len(best) {
			best = buf.Bytes()
		}
	}
	if best == nil {
		return ""
	}
	z := base64.StdEncoding.EncodeToString(best)
	if len(z) >= len(plain)-len(plain)/minCompressSavingsDiv {
		return ""
	}
	return z
}

// maxConcurrentRangeCompress bounds how many block ranges are compressed at the same time. Every
// GET_BLOCK_RANGE costs two deflate passes over up to 2 MB of blocks, whoever asks.
const maxConcurrentRangeCompress = 2

// compressRange is compressBlocks limited to maxConcurrentRangeCompress calls at a time. It returns
// "" when no slot is free in time, so the caller answers with the uncompressed blocks instead of
// keeping an honest syncing peer waiting.
func (p *PeerServer) compressRange(blocks []core.Block, deadline time.Time, quitCh <-chan struct{}) string {
	p.pushDecompressMu.Lock()
	if p.rangeCompressSem == nil {
		p.rangeCompressSem = make(chan struct{}, maxConcurrentRangeCompress)
	}
	sem := p.rangeCompressSem
	p.pushDecompressMu.Unlock()

	release, ok := acquireSlot(sem, deadline, quitCh)
	if !ok {
		return ""
	}
	defer release()
	return compressBlocks(blocks)
}

// syncInflateWait bounds how long a sync fetch waits for an inflate slot and lease.
const syncInflateWait = 15 * time.Second

// expandSyncBlockRange inflates a compressed sync response under the same
// process-wide decompression slot and large-payload lease that PUSH_BLOCKS uses, so
// concurrent sync fetches cannot inflate past the shared memory ceiling.
func (p *PeerServer) expandSyncBlockRange(r *BlockRangeResponse) error {
	if r.Z == "" && r.Enc == "" {
		return nil
	}
	deadline := time.Now().Add(syncInflateWait)
	quitCh := p.activeCycleQuitChan()
	decompRel, ok := p.acquirePushDecompressSlot(deadline, quitCh)
	if !ok {
		return errors.New("no free block range decompression slot")
	}
	defer decompRel()
	inflateRel, ok := p.acquireLargePayloadLease(MaxIncomingPacketSize, deadline, quitCh)
	if !ok {
		return errors.New("large payload budget exhausted")
	}
	defer inflateRel()
	return r.expandBlocks()
}

// expandBlocks fills r.Blocks from a compressed response; plain responses are left untouched.
func (r *BlockRangeResponse) expandBlocks() error {
	if r.Z == "" && r.Enc == "" {
		return nil
	}
	if r.Enc != encDeflate {
		return fmt.Errorf("unsupported block range encoding %q", r.Enc)
	}
	raw, err := base64.StdEncoding.DecodeString(r.Z)
	if err != nil {
		return fmt.Errorf("invalid compressed block range: %w", err)
	}
	fr := flate.NewReader(bytes.NewReader(raw))
	defer fr.Close()
	plain, err := io.ReadAll(io.LimitReader(fr, maxInflatedRangeBytes+1))
	if err != nil {
		return fmt.Errorf("inflate block range: %w", err)
	}
	if len(plain) > maxInflatedRangeBytes {
		return fmt.Errorf("compressed block range exceeds %d bytes inflated", maxInflatedRangeBytes)
	}
	blocks, err := decodeBoundedBlocks(plain)
	if err != nil {
		return fmt.Errorf("decode compressed block range: %w", err)
	}
	r.Blocks, r.Enc, r.Z = blocks, "", ""
	return nil
}
