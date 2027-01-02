// Package powjob holds the proof-of-work hashing shared by the node's built-in miner
// (core.MineBlockContext) and armminer's solo and Stratum loops: choosing the hash function,
// building the canonical header around the nonce, and hashing nonces with per-worker buffers.
// Keeping it in one place stops the three loops from drifting apart on header layout or digest.
//
// The nonce loops themselves stay with their callers, because each one checks a different set of
// conditions (chain tip, job version, Stratum job, time window) before it submits a solution.
package powjob

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/armaxcoincore/armax-coin/armaxhash"
)

// Mode selects the proof-of-work hash function for a block.
type Mode uint8

const (
	// SHA256d is the double SHA-256 header hash used before ArmaxHash activation.
	SHA256d Mode = iota
	// ArmaxHashV1 is the memory-hard Argon2id-based hash.
	ArmaxHashV1
	// ArmaxHashV2 is the domain-separated chained BLAKE2b hash.
	ArmaxHashV2
)

// WorkerNonceSpan is the size of the contiguous nonce range given to each mining worker, so that
// workers started from one random base never search overlapping nonces.
const WorkerNonceSpan int64 = 1 << 36

// String returns the algorithm identifier used in templates and Stratum jobs.
func (m Mode) String() string {
	switch m {
	case ArmaxHashV2:
		return "armaxhash-v2"
	case ArmaxHashV1:
		return "armaxhash"
	default:
		return "sha256d"
	}
}

// ModeForActivation returns the mode for a height given whether ArmaxHash v2 and v1 are active
// there; v2 takes precedence. Callers pass the consensus activation checks for the height.
func ModeForActivation(v2Active, v1Active bool) Mode {
	if v2Active {
		return ArmaxHashV2
	}
	if v1Active {
		return ArmaxHashV1
	}
	return SHA256d
}

// ParseAlgo maps an explicit algorithm identifier ("armaxhash-v2", "armaxhash", "sha256d"; case
// and surrounding spaces ignored) to a mode. ok is false for anything else, including "".
func ParseAlgo(name string) (mode Mode, ok bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "armaxhash-v2":
		return ArmaxHashV2, true
	case "armaxhash":
		return ArmaxHashV1, true
	case "sha256d":
		return SHA256d, true
	}
	return SHA256d, false
}

// ValidateHeaderPrefix verifies that prefix matches the canonical pre-nonce layout
// "Index:Timestamp:PrevHash:MerkleRoot:Miner:" (5 colons, ending with ':').
func ValidateHeaderPrefix(prefix []byte) error {
	if len(prefix) == 0 || prefix[len(prefix)-1] != ':' || bytes.Count(prefix, []byte{':'}) != 5 {
		return errors.New("powjob: invalid header prefix delimiters")
	}
	return nil
}

// ValidateHeaderSuffix verifies that suffix matches the canonical post-nonce layout
// ":Target" (1 colon, starting with ':').
func ValidateHeaderSuffix(suffix []byte) error {
	if len(suffix) == 0 || suffix[0] != ':' || bytes.Count(suffix, []byte{':'}) != 1 {
		return errors.New("powjob: invalid header suffix delimiters")
	}
	return nil
}

// HeaderPrefixChecked builds the canonical header prefix and rejects ':' in any string field.
func HeaderPrefixChecked(index int, timestamp int64, prevHash, merkleRoot, miner string) ([]byte, error) {
	if strings.ContainsRune(prevHash, ':') || strings.ContainsRune(merkleRoot, ':') || strings.ContainsRune(miner, ':') {
		return nil, errors.New("powjob: header prefix field contains ':' delimiter")
	}
	return HeaderPrefix(index, timestamp, prevHash, merkleRoot, miner), nil
}

// HeaderSuffixChecked builds the canonical header suffix and rejects ':' in targetHex.
func HeaderSuffixChecked(targetHex string) ([]byte, error) {
	if strings.ContainsRune(targetHex, ':') {
		return nil, errors.New("powjob: header suffix target contains ':' delimiter")
	}
	return HeaderSuffix(targetHex), nil
}

// HeaderPrefix returns the canonical header bytes before the nonce:
// "Index:Timestamp:PrevHash:MerkleRoot:Miner:".
func HeaderPrefix(index int, timestamp int64, prevHash, merkleRoot, miner string) []byte {
	return []byte(fmt.Sprintf("%d:%d:%s:%s:%s:", index, timestamp, prevHash, merkleRoot, miner))
}

// HeaderSuffix returns the canonical header bytes after the nonce: ":" followed by the 64-digit
// hex target.
func HeaderSuffix(targetHex string) []byte {
	return []byte(":" + targetHex)
}

// AppendHeader writes prefix, the decimal nonce and suffix into dst[:0] and returns it, which
// together form the canonical header core.Block.HeaderBytes produces.
func AppendHeader(dst, prefix []byte, nonce int64, suffix []byte) []byte {
	dst = dst[:0]
	dst = append(dst, prefix...)
	dst = strconv.AppendInt(dst, nonce, 10)
	dst = append(dst, suffix...)
	return dst
}

// Digest hashes a complete canonical header with the mode's hash function.
func Digest(header []byte, networkID string, mode Mode) ([32]byte, error) {
	switch mode {
	case ArmaxHashV2:
		return armaxhash.HashV2(header, networkID)
	case ArmaxHashV1:
		return armaxhash.Hash(header, networkID)
	default:
		h1 := sha256.Sum256(header)
		return sha256.Sum256(h1[:]), nil
	}
}

// Hasher hashes successive nonces of one job. ArmaxHash v2 reuses its precomputed prefix state;
// the other modes reuse one header buffer. A Hasher is not safe for concurrent use: give each
// worker its own.
type Hasher struct {
	mode      Mode
	networkID string
	prefix    []byte
	suffix    []byte
	buf       []byte
	v2        *armaxhash.V2JobHasher
}

// NewHasher prepares a hasher for the header around the nonce. prefix and suffix are copied.
func NewHasher(networkID string, mode Mode, prefix, suffix []byte) (*Hasher, error) {
	if err := ValidateHeaderPrefix(prefix); err != nil {
		return nil, err
	}
	if err := ValidateHeaderSuffix(suffix); err != nil {
		return nil, err
	}
	h := &Hasher{
		mode:      mode,
		networkID: networkID,
		prefix:    append([]byte(nil), prefix...),
		suffix:    append([]byte(nil), suffix...),
	}
	if mode == ArmaxHashV2 {
		v2, err := armaxhash.NewV2JobHasher(networkID, h.prefix, h.suffix)
		if err != nil {
			return nil, err
		}
		h.v2 = v2
		return h, nil
	}
	h.buf = make([]byte, 0, len(h.prefix)+32+len(h.suffix))
	return h, nil
}

// Mode returns the hash function this hasher uses.
func (h *Hasher) Mode() Mode {
	if h == nil {
		return SHA256d
	}
	return h.mode
}

// UpdatePrefix replaces the header bytes before the nonce, as when a worker refreshes its
// timestamp. prefix is copied.
func (h *Hasher) UpdatePrefix(prefix []byte) error {
	if h == nil {
		return errors.New("powjob: nil hasher")
	}
	if err := ValidateHeaderPrefix(prefix); err != nil {
		return err
	}
	if h.mode == ArmaxHashV2 {
		if h.v2 == nil {
			return errors.New("powjob: uninitialized v2 hasher")
		}
		if err := h.v2.UpdatePrefix(prefix); err != nil {
			return err
		}
	}
	h.prefix = append(h.prefix[:0], prefix...)
	return nil
}

// HashNonce returns the proof-of-work digest of the job header with nonce.
func (h *Hasher) HashNonce(nonce int64) ([32]byte, error) {
	if h == nil {
		return [32]byte{}, errors.New("powjob: nil hasher")
	}
	if h.mode == ArmaxHashV2 {
		if h.v2 == nil {
			return [32]byte{}, errors.New("powjob: uninitialized v2 hasher")
		}
		return h.v2.HashNonce(nonce), nil
	}
	h.buf = AppendHeader(h.buf, h.prefix, nonce, h.suffix)
	return Digest(h.buf, h.networkID, h.mode)
}
