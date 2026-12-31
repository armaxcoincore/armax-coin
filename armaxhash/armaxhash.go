// Package armaxhash implements the ArmaxHash v1 (Argon2id + BLAKE2b) and
// ArmaxHash v2 (domain-separated chained BLAKE2b) proof-of-work digests.
//
// IMPORTANT: This is a candidate consensus implementation, not a claim of
// independent cryptographic audit or mainnet readiness. Every node and miner
// must use exactly the same header serialization, parameters, and target byte
// order. Changing any of these requires a coordinated consensus upgrade.
package armaxhash

import (
	"bytes"
	"crypto/subtle"
	"encoding"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"strconv"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/blake2b"
)

const (
	// Version is the default ArmaxHash algorithm version.
	Version byte = 1

	// VersionV1 is the memory-hard ArmaxHash v1 consensus algorithm version (Argon2id 2 MB).
	VersionV1 byte = 1

	// VersionV2 is the stream-fast ArmaxHash v2 consensus algorithm version (BLAKE2b Chained).
	VersionV2 byte = 2

	OutputSize = 32
	SaltSize   = 16

	// Fixed consensus parameters for this candidate version.
	// These values must not be changed after deployment without a consensus upgrade.
	MemoryKiB uint32 = 2048 // 2 MiB
	TimeCost  uint32 = 2
	Threads   uint8  = 1

	// Header serialization should be much smaller than this. This is a defensive
	// bound against accidental/untrusted oversized inputs, not a block-size rule.
	MaxHeaderSize = 1 << 20 // 1 MiB
)

var (
	ErrEmptyHeader         = errors.New("armaxhash: empty block header")
	ErrHeaderTooLarge      = errors.New("armaxhash: block header exceeds maximum size")
	ErrInvalidNet          = errors.New("armaxhash: invalid network ID (must be 1..255 bytes)")
	ErrInvalidVer          = errors.New("armaxhash: unsupported algorithm version")
	ErrInvalidHash         = errors.New("armaxhash: hash must be exactly 32 bytes")
	ErrInvalidTgt          = errors.New("armaxhash: target must be exactly 32 bytes")
	ErrUninitializedHasher = errors.New("armaxhash: job hasher is nil or uninitialized")
)

// maxDigest is the fail-closed 256-bit ceiling returned by V2JobHasher.HashNonce
// when invoked on a nil or uninitialized receiver so it never meets any PoW target.
var maxDigest = [OutputSize]byte{
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
}

// Context preserves the API used by the earlier arena implementation.
// It has no mutable state: each call delegates to the audited Argon2id
// implementation in golang.org/x/crypto. Concurrent calls are safe.
type Context struct{}

// NewContext creates a stateless ArmaxHash context.
func NewContext() *Context { return &Context{} }

// Hash computes an ArmaxHash v1 digest. header must be the canonical serialized
// block header, including the nonce. networkID is part of domain separation.
func Hash(header []byte, networkID string) ([OutputSize]byte, error) {
	return HashVersion(header, networkID, VersionV1)
}

// HashV2 computes an ArmaxHash v2 digest using high-throughput chained BLAKE2b.
// Construction:
//  1. D1 = BLAKE2b-512("ARMX-POW-V2\x00" || VersionV2 || len(networkID) || networkID || header)
//  2. Digest = BLAKE2b-256(D1)
func HashV2(header []byte, networkID string) ([OutputSize]byte, error) {
	return NewContext().HashV2(header, networkID)
}

// HashVersion computes the digest for an explicitly requested algorithm version.
// Consensus validation must reject versions not explicitly supported.
func HashVersion(header []byte, networkID string, version byte) ([OutputSize]byte, error) {
	return NewContext().HashVersion(header, networkID, version)
}

// Hash computes an ArmaxHash v1 digest.
func (ctx *Context) Hash(header []byte, networkID string) ([OutputSize]byte, error) {
	return ctx.HashVersion(header, networkID, VersionV1)
}

// HashV2 computes ArmaxHash v2 using domain-separated BLAKE2b-512 followed by BLAKE2b-256.
func (ctx *Context) HashV2(header []byte, networkID string) ([OutputSize]byte, error) {
	var result [OutputSize]byte

	if len(header) == 0 {
		return result, ErrEmptyHeader
	}
	if len(header) > MaxHeaderSize {
		return result, ErrHeaderTooLarge
	}
	if len(networkID) == 0 || len(networkID) > 255 {
		return result, ErrInvalidNet
	}

	const domainV2 = "ARMX-POW-V2\x00"
	netLen := len(networkID)

	needed := len(domainV2) + 2 + netLen + len(header)
	var stackBuf [512]byte
	var input []byte
	if needed <= len(stackBuf) {
		input = stackBuf[:0]
	} else {
		input = make([]byte, 0, needed)
	}
	input = append(input, domainV2...)
	input = append(input, VersionV2, byte(netLen))
	input = append(input, networkID...)
	input = append(input, header...)

	d1 := blake2b.Sum512(input)
	d2 := blake2b.Sum256(d1[:])
	copy(result[:], d2[:])
	return result, nil
}

// HashVersion computes ArmaxHash using BLAKE2b-512 domain-separated input,
// Argon2id v1.3, and BLAKE2b-256 finalization for v1, or Stream-Fast for v2.
func (ctx *Context) HashVersion(
	header []byte,
	networkID string,
	version byte,
) ([OutputSize]byte, error) {
	if version == VersionV2 {
		return ctx.HashV2(header, networkID)
	}
	if version != VersionV1 {
		return [OutputSize]byte{}, ErrInvalidVer
	}

	var result [OutputSize]byte

	if len(header) == 0 {
		return result, ErrEmptyHeader
	}
	if len(header) > MaxHeaderSize {
		return result, ErrHeaderTooLarge
	}
	if len(networkID) == 0 || len(networkID) > 255 {
		return result, ErrInvalidNet
	}

	prehash, salt := derivePrehashAndSalt(header, networkID, version)

	argonDigest := argon2.IDKey(
		prehash,
		salt,
		TimeCost,
		MemoryKiB,
		Threads,
		OutputSize,
	)

	var finalInput [OutputSize * 2]byte
	copy(finalInput[:OutputSize], prehash)
	copy(finalInput[OutputSize:], argonDigest)

	final := blake2b.Sum256(finalInput[:])
	copy(result[:], final[:])
	return result, nil
}

// derivePrehashAndSalt binds both the Argon2id password and salt to the network,
// algorithm version, and complete header.
func derivePrehashAndSalt(
	header []byte,
	networkID string,
	version byte,
) (prehash []byte, salt []byte) {
	const domain = "ARMX-POW\x00"

	netLen := len(networkID)
	if netLen > 255 {
		netLen = 255
	}

	needed := len(domain) + 2 + netLen + len(header)
	var stackBuf [512]byte
	var input []byte
	if needed <= len(stackBuf) {
		input = stackBuf[:0]
	} else {
		input = make([]byte, 0, needed)
	}
	input = append(input, domain...)
	input = append(input, version, byte(netLen))
	input = append(input, networkID[:netLen]...)
	input = append(input, header...)

	digest := blake2b.Sum512(input)
	return digest[:OutputSize], digest[OutputSize : OutputSize+SaltSize]
}

// MeetsTarget returns true if hash <= target when both are interpreted as
// unsigned big-endian 256-bit integers. Confirm that this byte order matches
// the existing ARMAXcoin consensus implementation before integration.
func MeetsTarget(hash, target []byte) (bool, error) {
	if len(hash) != OutputSize {
		return false, ErrInvalidHash
	}
	if len(target) != OutputSize {
		return false, ErrInvalidTgt
	}
	return bytes.Compare(hash, target) <= 0, nil
}

// BigIntToTarget converts a *big.Int target to a padded 32-byte big-endian slice.
// If target is nil, negative, or exceeds 256 bits (2^256-1), an error is returned.
func BigIntToTarget(target *big.Int) ([OutputSize]byte, error) {
	var out [OutputSize]byte
	if target == nil {
		return out, errors.New("armaxhash: target is nil")
	}
	if target.Sign() < 0 {
		return out, errors.New("armaxhash: target cannot be negative")
	}
	b := target.Bytes()
	if len(b) > OutputSize {
		return out, errors.New("armaxhash: target exceeds 256 bits")
	}
	copy(out[OutputSize-len(b):], b)
	return out, nil
}

// MeetsBigIntTarget verifies whether a 32-byte hash satisfies a *big.Int target ceiling.
// This bridges smoothly with core consensus target types without truncation bugs.
func MeetsBigIntTarget(hash []byte, target *big.Int) (bool, error) {
	tgtBytes, err := BigIntToTarget(target)
	if err != nil {
		return false, err
	}
	return MeetsTarget(hash, tgtBytes[:])
}

// EqualDigest compares two 32-byte digests in constant time.
func EqualDigest(a, b []byte) bool {
	if len(a) != OutputSize || len(b) != OutputSize {
		return false
	}
	return subtle.ConstantTimeCompare(a, b) == 1
}

// String returns the lowercase hexadecimal representation of a digest.
func String(digest [OutputSize]byte) string {
	return fmt.Sprintf("%x", digest[:])
}

// noCopy may be embedded into structs which must not be copied after first use
// so go vet's copylocks analyzer catches accidental value copies.
type noCopy struct{}

func (*noCopy) Lock()   {}
func (*noCopy) Unlock() {}

// V2JobHasher pre-computes the BLAKE2b-512 midstate over the invariant ArmaxHash v2
// domain prefix and block header prefix once per mining job/worker using golang.org/x/crypto/blake2b
// (retaining platform SIMD acceleration) so tight PoW loops avoid re-compressing Block 0
// (and any additional complete prefix blocks) on every nonce.
// Create one *V2JobHasher per worker goroutine (instances are not safe for concurrent use).
// Produces digests 100% bit-identical to HashV2.
type V2JobHasher struct {
	_                 noCopy
	staticEnd         int
	staticBuf         [272]byte // "ARMX-POW-V2\x00" (12) + ver (1) + len (1) + max networkID (255) = 269
	suffix            []byte
	stage1            hash.Hash
	stage1Marshaler   encoding.BinaryMarshaler
	stage1Unmarshaler encoding.BinaryUnmarshaler
	midstate          []byte
	tailInline        [128]byte // fits 20B max int64 nonce + 65B canonical suffix = 85B
	tailBuf           []byte
	d1Buf             [blake2b.Size]byte
}

// maxNonceDigits is the longest decimal int64, "-9223372036854775808".
const maxNonceDigits = 20

// NewV2JobHasher initializes a reusable midstate-backed ArmaxHash v2 hasher for a job
// whose serialized header matches prefixBytes + strconv.AppendInt(nonce) + suffixBytes.
// The prefix and suffix leave room for the longest nonce, so every header the job
// hasher can produce is also accepted by HashV2.
func NewV2JobHasher(networkID string, prefixBytes, suffixBytes []byte) (*V2JobHasher, error) {
	if len(networkID) == 0 || len(networkID) > 255 {
		return nil, ErrInvalidNet
	}
	if len(prefixBytes)+len(suffixBytes) > MaxHeaderSize-maxNonceDigits {
		return nil, ErrHeaderTooLarge
	}
	const domainV2 = "ARMX-POW-V2\x00"

	stage1, err := blake2b.New512(nil)
	if err != nil {
		return nil, fmt.Errorf("armaxhash: init blake2b-512: %w", err)
	}
	marshaler, okM := stage1.(encoding.BinaryMarshaler)
	unmarshaler, okU := stage1.(encoding.BinaryUnmarshaler)
	if !okM || !okU {
		return nil, errors.New("armaxhash: blake2b-512 hash does not support binary state marshaling")
	}

	h := &V2JobHasher{
		suffix:            append([]byte(nil), suffixBytes...),
		stage1:            stage1,
		stage1Marshaler:   marshaler,
		stage1Unmarshaler: unmarshaler,
	}

	static := h.staticBuf[:0]
	static = append(static, domainV2...)
	static = append(static, VersionV2, byte(len(networkID)))
	static = append(static, networkID...)
	h.staticEnd = len(static)

	tailCap := maxNonceDigits + len(h.suffix)
	if tailCap <= len(h.tailInline) {
		h.tailBuf = h.tailInline[:0]
	} else {
		h.tailBuf = make([]byte, 0, tailCap)
	}

	if err := h.rebuildMidstate(prefixBytes); err != nil {
		return nil, err
	}
	return h, nil
}

// rebuildMidstate feeds staticBuf[:staticEnd] || prefixBytes into BLAKE2b-512 and snapshots the
// resulting midstate. For canonical headers (233..245 bytes before the nonce), Block 0 (bytes 0..127)
// is compressed once here rather than on every HashNonce call.
func (h *V2JobHasher) rebuildMidstate(prefixBytes []byte) error {
	h.stage1.Reset()
	_, _ = h.stage1.Write(h.staticBuf[:h.staticEnd])
	if len(prefixBytes) > 0 {
		_, _ = h.stage1.Write(prefixBytes)
	}
	ms, err := h.stage1Marshaler.MarshalBinary()
	if err != nil {
		return fmt.Errorf("armaxhash: marshal blake2b midstate: %w", err)
	}
	h.midstate = ms
	return nil
}

// UpdatePrefix refreshes the header prefix (before the nonce) and recomputes the Stage-1 midstate.
func (h *V2JobHasher) UpdatePrefix(prefixBytes []byte) error {
	if h == nil || h.staticEnd == 0 || h.stage1 == nil || h.stage1Marshaler == nil || h.stage1Unmarshaler == nil {
		return ErrUninitializedHasher
	}
	if len(prefixBytes)+len(h.suffix) > MaxHeaderSize-maxNonceDigits {
		return ErrHeaderTooLarge
	}
	return h.rebuildMidstate(prefixBytes)
}

// HashNonce evaluates the ArmaxHash v2 32-byte digest for the prepared header and nonce.
// If h is nil or uninitialized, HashNonce fails closed by returning the maximum 256-bit digest
// (all 0xff bytes) so it never satisfies any proof-of-work target and never hashes without
// domain separation.
func (h *V2JobHasher) HashNonce(nonce int64) [OutputSize]byte {
	if h == nil || h.staticEnd == 0 || h.stage1 == nil || h.stage1Unmarshaler == nil || len(h.midstate) == 0 {
		return maxDigest
	}
	if err := h.stage1Unmarshaler.UnmarshalBinary(h.midstate); err != nil {
		return maxDigest
	}
	tail := strconv.AppendInt(h.tailBuf[:0], nonce, 10)
	tail = append(tail, h.suffix...)
	_, _ = h.stage1.Write(tail)
	d1 := h.stage1.Sum(h.d1Buf[:0])
	return blake2b.Sum256(d1)
}
