package node

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"

	"github.com/armaxcoincore/armax-coin/core"
)

const (
	// maxMempoolResponseTxs caps the transactions taken from one MEMPOOL_RESPONSE.
	maxMempoolResponseTxs = 100
	// maxForkpointLocators caps the GET_FORKPOINT locators that are evaluated;
	// GenerateBlockLocators emits about 10+log2(height) entries.
	maxForkpointLocators = 64
	// maxRangeAcceptEncodings caps the Accept list of a GET_BLOCK_RANGE request.
	maxRangeAcceptEncodings = 8
	// maxBoundedJSONDepth caps container nesting seen by checkJSONArrayLimits. Every
	// P2P payload decoded here nests at most three levels deep.
	maxBoundedJSONDepth = 16
)

// errJSONArrayTooLong reports a P2P payload whose arrays exceed the element bounds
// allowed for its message type; it is detected before the payload is decoded.
var errJSONArrayTooLong = errors.New("p2p payload array exceeds element limit")

// checkJSONArrayLimits verifies, without allocating, that each JSON array in data
// holds no more elements than allowed for its array-nesting level: limits[0] bounds
// arrays not nested in another array, limits[1] arrays nested in one array, and so
// on. Arrays nested deeper than len(limits) are rejected.
//
// Decoding into Go slices costs far more memory per element than the element's
// wire form (an empty object "{}" becomes a full struct), so element counts must be
// bounded before json.Unmarshal runs. The scan only tracks structure; syntax errors
// are left to the decoder that runs afterwards.
func checkJSONArrayLimits(data []byte, limits ...int) error {
	type frame struct {
		isArray bool
		inElem  bool
		elems   int
		limit   int
	}
	var stack [maxBoundedJSONDepth]frame
	depth, arrayDepth := 0, 0
	inString, escaped := false, false

	for _, c := range data {
		if inString {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		switch c {
		case ' ', '\t', '\n', '\r':
			continue
		}
		if depth > 0 {
			top := &stack[depth-1]
			if top.isArray && !top.inElem && c != ']' && c != ',' {
				top.inElem = true
				top.elems++
				if top.elems > top.limit {
					return errJSONArrayTooLong
				}
			}
		}
		switch c {
		case '"':
			inString = true
		case '[', '{':
			if depth == maxBoundedJSONDepth {
				return errJSONArrayTooLong
			}
			f := frame{isArray: c == '['}
			if f.isArray {
				if arrayDepth >= len(limits) {
					return errJSONArrayTooLong
				}
				f.limit = limits[arrayDepth]
				arrayDepth++
			}
			stack[depth] = f
			depth++
		case ']', '}':
			if depth == 0 {
				return errors.New("p2p payload has unbalanced brackets")
			}
			if stack[depth-1].isArray {
				arrayDepth--
			}
			depth--
		case ',':
			if depth > 0 && stack[depth-1].isArray {
				stack[depth-1].inElem = false
			}
		}
	}
	return nil
}

// decodeJSONArrayPrefix decodes at most maxElems leading elements of a JSON array
// and ignores the rest, so a long array never allocates beyond the bound. JSON null
// yields a nil slice, as json.Unmarshal does. T must not contain slices or maps: each
// element is decoded whole, so only flat element types keep the bound meaningful.
func decodeJSONArrayPrefix[T any](data []byte, maxElems int) ([]T, error) {
	return decodeArrayPrefixFrom[T](json.NewDecoder(bytes.NewReader(data)), maxElems, false)
}

// discardJSON consumes one JSON value without keeping it. encoding/json still
// checks the value's syntax but, unlike json.RawMessage, copies nothing.
type discardJSON struct{}

// UnmarshalJSON accepts and drops any value.
func (*discardJSON) UnmarshalJSON([]byte) error { return nil }

// decodeArrayPrefixFrom reads the next JSON value from dec as an array, keeping at
// most maxElems elements. With skipRest the remaining elements are consumed one at a
// time and dropped, so dec can continue with the enclosing value; otherwise decoding
// stops at the cap.
func decodeArrayPrefixFrom[T any](dec *json.Decoder, maxElems int, skipRest bool) ([]T, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if tok == nil {
		return nil, nil
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return nil, errors.New("p2p payload is not a JSON array")
	}
	out := make([]T, 0, min(maxElems, 16))
	for dec.More() {
		if len(out) >= maxElems {
			if !skipRest {
				return out, nil
			}
			var skip discardJSON
			if err := dec.Decode(&skip); err != nil {
				return nil, err
			}
			continue
		}
		var v T
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	return out, nil
}

// decodeForkpointRequest decodes a GET_FORKPOINT payload, keeping only the first
// maxForkpointLocators locators [T6]. Longer lists stay accepted (and truncated) for
// compatibility, but the extra entries are never collected into the slice.
func decodeForkpointRequest(data []byte) (ForkpointRequest, error) {
	var req ForkpointRequest
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return req, err
	}
	if tok == nil {
		return req, nil
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return req, errors.New("p2p payload is not a JSON object")
	}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return req, err
		}
		// encoding/json matches field names case-insensitively; keep that behavior.
		if key, _ := keyTok.(string); strings.EqualFold(key, "locators") {
			if req.Locators, err = decodeArrayPrefixFrom[string](dec, maxForkpointLocators, true); err != nil {
				return req, err
			}
			continue
		}
		var skip discardJSON
		if err := dec.Decode(&skip); err != nil {
			return req, err
		}
	}
	_, err = dec.Token()
	return req, err
}

// decodeBoundedBlock decodes a single block payload, refusing more than
// MaxBlockTransactions transactions before any are allocated.
func decodeBoundedBlock(data []byte) (core.Block, error) {
	var block core.Block
	if err := checkJSONArrayLimits(data, core.MaxBlockTransactions); err != nil {
		return block, err
	}
	err := json.Unmarshal(data, &block)
	return block, err
}

// decodeBoundedBlocks decodes a JSON array of at most SyncChunkSize blocks, each
// carrying at most MaxBlockTransactions transactions.
func decodeBoundedBlocks(data []byte) ([]core.Block, error) {
	if err := checkJSONArrayLimits(data, SyncChunkSize, core.MaxBlockTransactions); err != nil {
		return nil, err
	}
	var blocks []core.Block
	err := json.Unmarshal(data, &blocks)
	return blocks, err
}

// decodeBlockRangeResponse decodes a PUSH_BLOCKS or BLOCK_RANGE_RESPONSE payload
// with the same bounds as decodeBoundedBlocks for its plain Blocks field.
func decodeBlockRangeResponse(data []byte) (BlockRangeResponse, error) {
	var br BlockRangeResponse
	if err := checkJSONArrayLimits(data, SyncChunkSize, core.MaxBlockTransactions); err != nil {
		return br, err
	}
	err := json.Unmarshal(data, &br)
	return br, err
}
