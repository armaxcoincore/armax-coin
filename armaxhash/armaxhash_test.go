package armaxhash

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/blake2b"
)

func TestValidation(t *testing.T) {
	header := []byte("armax-genesis-block-header-00000001")
	netID := "armax-mainnet-1"

	if _, err := Hash(nil, netID); !errors.Is(err, ErrEmptyHeader) {
		t.Fatalf("nil header: expected ErrEmptyHeader, got %v", err)
	}
	if _, err := Hash([]byte{}, netID); !errors.Is(err, ErrEmptyHeader) {
		t.Fatalf("empty header: expected ErrEmptyHeader, got %v", err)
	}
	if _, err := Hash(header, ""); !errors.Is(err, ErrInvalidNet) {
		t.Fatalf("empty network ID: expected ErrInvalidNet, got %v", err)
	}
	if _, err := Hash(header, strings.Repeat("a", 256)); !errors.Is(err, ErrInvalidNet) {
		t.Fatalf("long network ID: expected ErrInvalidNet, got %v", err)
	}
	if _, err := HashVersion(header, netID, 0); !errors.Is(err, ErrInvalidVer) {
		t.Fatalf("version 0: expected ErrInvalidVer, got %v", err)
	}
	if _, err := HashVersion(header, netID, VersionV2+1); !errors.Is(err, ErrInvalidVer) {
		t.Fatalf("unsupported version: expected ErrInvalidVer, got %v", err)
	}
	if _, err := Hash(bytes.Repeat([]byte{0}, MaxHeaderSize+1), netID); !errors.Is(err, ErrHeaderTooLarge) {
		t.Fatalf("oversized header: expected ErrHeaderTooLarge, got %v", err)
	}
}

func TestHashDeterministic(t *testing.T) {
	header := []byte("block-header-height-100-nonce-1")
	a, err := Hash(header, "armax-mainnet")
	if err != nil {
		t.Fatal(err)
	}
	b, err := Hash(header, "armax-mainnet")
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatalf("same input produced different digests: %x != %x", a, b)
	}
}

func TestContextMatchesPackageHash(t *testing.T) {
	header := []byte("context-api-compatibility-header")
	want, err := Hash(header, "armax-mainnet")
	if err != nil {
		t.Fatal(err)
	}
	got, err := NewContext().Hash(header, "armax-mainnet")
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("Context.Hash differs from Hash: %x != %x", got, want)
	}
}

func TestDomainSeparation(t *testing.T) {
	header := []byte("same-header-on-different-networks")
	a, err := Hash(header, "armax-mainnet")
	if err != nil {
		t.Fatal(err)
	}
	b, err := Hash(header, "armax-testnet")
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("different network IDs produced identical digests")
	}
}

func TestHeaderSensitivity(t *testing.T) {
	a, err := Hash([]byte("header-nonce-1"), "armax-mainnet")
	if err != nil {
		t.Fatal(err)
	}
	b, err := Hash([]byte("header-nonce-2"), "armax-mainnet")
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("different headers produced identical digests")
	}
}

func TestDynamicSaltAndPrehashBindHeader(t *testing.T) {
	preA, saltA := derivePrehashAndSalt([]byte("header-nonce-1"), "armax-mainnet", Version)
	preB, saltB := derivePrehashAndSalt([]byte("header-nonce-2"), "armax-mainnet", Version)
	if bytes.Equal(preA, preB) {
		t.Fatal("prehash did not change with header")
	}
	if bytes.Equal(saltA, saltB) {
		t.Fatal("salt did not change with header")
	}
	if len(preA) != OutputSize || len(saltA) != SaltSize {
		t.Fatalf("unexpected prehash/salt lengths: %d/%d", len(preA), len(saltA))
	}
}

func TestArgon2idMatchesLibraryConstruction(t *testing.T) {
	header := []byte("argon2-cross-check-header")
	netID := "armax-testnet"
	prehash, salt := derivePrehashAndSalt(header, netID, Version)

	argonDigest := argon2.IDKey(prehash, salt, TimeCost, MemoryKiB, Threads, OutputSize)
	var finalInput [OutputSize * 2]byte
	copy(finalInput[:OutputSize], prehash)
	copy(finalInput[OutputSize:], argonDigest)
	want := blake2b.Sum256(finalInput[:])

	got, err := Hash(header, netID)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("digest does not match standard Argon2id construction: got %x want %x", got, want)
	}
}

func TestConsensusVector(t *testing.T) {
	header := []byte("armax-stdlib-parity-verification-header-999")
	netID := "armax-mainnet"
	got, err := Hash(header, netID)
	if err != nil {
		t.Fatal(err)
	}
	const expectedHex = "a6449126c335ddb0e9919a3bf4c8a025e5a25b205f08f7d8fed9bae41d423cf4"
	if hex.EncodeToString(got[:]) != expectedHex {
		t.Fatalf("consensus vector mismatch: got %x want %s", got, expectedHex)
	}
}

func TestMeetsTarget(t *testing.T) {
	var hash, target [OutputSize]byte
	for i := 2; i < OutputSize; i++ {
		target[i] = 0xff
	}

	copy(hash[:], target[:])
	hash[2] = 0x7f
	ok, err := MeetsTarget(hash[:], target[:])
	if err != nil || !ok {
		t.Fatalf("hash below target should pass: ok=%v err=%v", ok, err)
	}

	copy(hash[:], target[:])
	ok, err = MeetsTarget(hash[:], target[:])
	if err != nil || !ok {
		t.Fatalf("hash equal to target should pass: ok=%v err=%v", ok, err)
	}

	copy(hash[:], target[:])
	hash[1] = 1
	ok, err = MeetsTarget(hash[:], target[:])
	if err != nil || ok {
		t.Fatalf("hash above target should fail: ok=%v err=%v", ok, err)
	}

	if _, err := MeetsTarget(hash[:31], target[:]); !errors.Is(err, ErrInvalidHash) {
		t.Fatalf("expected ErrInvalidHash, got %v", err)
	}
	if _, err := MeetsTarget(hash[:], target[:31]); !errors.Is(err, ErrInvalidTgt) {
		t.Fatalf("expected ErrInvalidTgt, got %v", err)
	}
}

func TestEqualDigest(t *testing.T) {
	a := bytes.Repeat([]byte{0x42}, OutputSize)
	b := bytes.Repeat([]byte{0x42}, OutputSize)
	if !EqualDigest(a, b) {
		t.Fatal("equal digests should compare equal")
	}
	b[0] ^= 1
	if EqualDigest(a, b) {
		t.Fatal("different digests should not compare equal")
	}
	if EqualDigest(a[:31], b) {
		t.Fatal("wrong-sized digest must not compare equal")
	}
}

func TestMeetsBigIntTarget(t *testing.T) {
	// Nil target
	if _, err := MeetsBigIntTarget(make([]byte, 32), nil); err == nil {
		t.Fatal("expected error for nil target")
	}

	// Negative target
	neg := big.NewInt(-1)
	if _, err := MeetsBigIntTarget(make([]byte, 32), neg); err == nil {
		t.Fatal("expected error for negative target")
	}

	// Oversized target (> 256 bits)
	over := new(big.Int).Lsh(big.NewInt(1), 256)
	if _, err := MeetsBigIntTarget(make([]byte, 32), over); err == nil {
		t.Fatal("expected error for target > 256 bits")
	}

	// Target with leading zeros (e.g. 0x0000ffff... or small integer)
	smallTarget := big.NewInt(1000)
	tgtBytes, err := BigIntToTarget(smallTarget)
	if err != nil {
		t.Fatal(err)
	}
	if len(tgtBytes) != OutputSize {
		t.Fatalf("expected 32 bytes, got %d", len(tgtBytes))
	}
	if tgtBytes[31] != byte(1000&0xff) || tgtBytes[30] != byte(1000>>8) {
		t.Fatalf("unexpected big int conversion bytes: %x", tgtBytes)
	}

	// Hash equal to 500 should pass target 1000
	var hash500 [OutputSize]byte
	hash500[31] = byte(500 & 0xff)
	hash500[30] = byte(500 >> 8)
	ok, err := MeetsBigIntTarget(hash500[:], smallTarget)
	if err != nil || !ok {
		t.Fatalf("hash 500 should meet target 1000: ok=%v err=%v", ok, err)
	}

	// Hash equal to 1500 should fail target 1000
	var hash1500 [OutputSize]byte
	hash1500[31] = byte(1500 & 0xff)
	hash1500[30] = byte(1500 >> 8)
	ok, err = MeetsBigIntTarget(hash1500[:], smallTarget)
	if err != nil || ok {
		t.Fatalf("hash 1500 should not meet target 1000: ok=%v err=%v", ok, err)
	}
}

func TestConcurrentHashing(t *testing.T) {
	const goroutines = 8
	const iterations = 5
	var wg sync.WaitGroup
	wg.Add(goroutines)

	for g := 0; g < goroutines; g++ {
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				hdr := []byte(fmt.Sprintf("concurrent-test-block-%d-%d", id, i))
				digest, err := Hash(hdr, "armax-mainnet")
				if err != nil {
					t.Errorf("goroutine %d iteration %d failed: %v", id, i, err)
					return
				}
				if digest == [OutputSize]byte{} {
					t.Errorf("goroutine %d iteration %d returned zero digest", id, i)
				}
			}
		}(g)
	}

	wg.Wait()
}

func BenchmarkHashSingleCore(b *testing.B) {
	header := make([]byte, 80)
	copy(header, []byte("armax-benchmark-block-header-data"))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		binary.LittleEndian.PutUint64(header[72:], uint64(i))
		if _, err := Hash(header, "armax-mainnet"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkHashParallel(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		header := make([]byte, 80)
		copy(header, []byte("armax-benchmark-parallel-header"))
		var counter uint64
		for pb.Next() {
			counter++
			binary.LittleEndian.PutUint64(header[72:], counter)
			if _, err := Hash(header, "armax-mainnet"); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func TestHashV2Deterministic(t *testing.T) {
	header := []byte("armax-v2-test-block-header-data-12345")
	h1, err := HashV2(header, "ARMX-TESTNET-1")
	if err != nil {
		t.Fatalf("HashV2 failed: %v", err)
	}
	h2, err := HashV2(header, "ARMX-TESTNET-1")
	if err != nil {
		t.Fatalf("HashV2 repeat failed: %v", err)
	}
	if h1 != h2 {
		t.Fatalf("HashV2 non-deterministic: %x != %x", h1, h2)
	}

	// Domain separation test: different network ID must produce different hash
	hMain, err := HashV2(header, "ARMX-MAINNET-1")
	if err != nil {
		t.Fatalf("HashV2 mainnet failed: %v", err)
	}
	if h1 == hMain {
		t.Fatalf("HashV2 domain separation failed between testnet and mainnet")
	}

	// Verify HashVersion with VersionV2 matches HashV2
	hVer, err := HashVersion(header, "ARMX-TESTNET-1", VersionV2)
	if err != nil {
		t.Fatalf("HashVersion(VersionV2) failed: %v", err)
	}
	if h1 != hVer {
		t.Fatalf("HashVersion mismatch: %x != %x", h1, hVer)
	}
}

// BenchmarkHashV2Parallel is a synthetic 80-byte microbenchmark (108-byte total Stage 1 preimage,
// spanning 1 Stage-1 BLAKE2b block + 1 Stage-2 BLAKE2b block). For realistic production block-header
// benchmarks (3 Stage-1 blocks + 1 Stage-2 block with ASCII nonce formatting), see
// BenchmarkHashV2CanonicalSingleCore and BenchmarkHashV2CanonicalParallel below.
func BenchmarkHashV2Parallel(b *testing.B) {
	b.ReportAllocs()
	b.SetBytes(80)
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		header := make([]byte, 80)
		copy(header, []byte("armax-benchmark-v2-parallel-header"))
		var counter uint64
		for pb.Next() {
			counter++
			binary.LittleEndian.PutUint64(header[72:], counter)
			if _, err := HashV2(header, "ARMX-TESTNET-1"); err != nil {
				b.Fatal(err)
			}
		}
	})
}

const (
	benchCanonicalIndex      = 13052
	benchCanonicalTimestamp  = int64(1762668000)
	benchCanonicalPrevHash   = "0000000dc84202e63a340a2439625fbf9cea5cb7b84119f93d52cff39f63a68b"
	benchCanonicalMerkleRoot = "808a4007681dd123133bfe106b101d251ff0d2d023f600384394673bfc03768d"
	benchCanonicalMiner      = "armx1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqplwcdd"
	benchCanonicalTarget     = "00000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	benchCanonicalNetID      = "ARMX-TESTNET-1"
)

// BenchmarkHashV2CanonicalSingleCore measures single-threaded ArmaxHash v2 throughput
// using the exact production canonical header serialization ("Index:Timestamp:PrevHash:MerkleRoot:Miner:Nonce:Target",
// ~285 bytes header / ~313 bytes total Stage-1 input across 3 Stage-1 + 1 Stage-2 BLAKE2b compression blocks).
func BenchmarkHashV2CanonicalSingleCore(b *testing.B) {
	prefixBytes := []byte(fmt.Sprintf("%d:%d:%s:%s:%s:",
		benchCanonicalIndex, benchCanonicalTimestamp, benchCanonicalPrevHash, benchCanonicalMerkleRoot, benchCanonicalMiner))
	suffixBytes := []byte(":" + benchCanonicalTarget)

	const startNonce = int64(10000000)
	refHeader := []byte(fmt.Sprintf("%d:%d:%s:%s:%s:%d:%s",
		benchCanonicalIndex, benchCanonicalTimestamp, benchCanonicalPrevHash, benchCanonicalMerkleRoot, benchCanonicalMiner, startNonce, benchCanonicalTarget))

	buf := make([]byte, 0, len(prefixBytes)+32+len(suffixBytes))
	buf = append(buf, prefixBytes...)
	buf = strconv.AppendInt(buf, startNonce, 10)
	buf = append(buf, suffixBytes...)
	if !bytes.Equal(buf, refHeader) {
		b.Fatalf("canonical header mismatch: got %q, want %q", string(buf), string(refHeader))
	}
	refDigest, err := HashV2(refHeader, benchCanonicalNetID)
	if err != nil {
		b.Fatalf("HashV2 reference failed: %v", err)
	}
	gotDigest, err := HashV2(buf, benchCanonicalNetID)
	if err != nil || gotDigest != refDigest {
		b.Fatalf("HashV2 digest mismatch on canonical header")
	}

	b.ReportAllocs()
	b.SetBytes(int64(len(refHeader)))
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		nonce := startNonce + int64(i)
		buf = buf[:0]
		buf = append(buf, prefixBytes...)
		buf = strconv.AppendInt(buf, nonce, 10)
		buf = append(buf, suffixBytes...)
		if _, err := HashV2(buf, benchCanonicalNetID); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkHashV2CanonicalParallel measures multi-threaded ArmaxHash v2 throughput
// on the full production canonical block-header workload.
func BenchmarkHashV2CanonicalParallel(b *testing.B) {
	prefixBytes := []byte(fmt.Sprintf("%d:%d:%s:%s:%s:",
		benchCanonicalIndex, benchCanonicalTimestamp, benchCanonicalPrevHash, benchCanonicalMerkleRoot, benchCanonicalMiner))
	suffixBytes := []byte(":" + benchCanonicalTarget)

	const startNonce = int64(10000000)
	refHeader := []byte(fmt.Sprintf("%d:%d:%s:%s:%s:%d:%s",
		benchCanonicalIndex, benchCanonicalTimestamp, benchCanonicalPrevHash, benchCanonicalMerkleRoot, benchCanonicalMiner, startNonce, benchCanonicalTarget))

	b.ReportAllocs()
	b.SetBytes(int64(len(refHeader)))
	b.ResetTimer()

	var workerSeq int64
	b.RunParallel(func(pb *testing.PB) {
		wid := atomic.AddInt64(&workerSeq, 1)
		nonce := startNonce + wid*1_000_000_000
		buf := make([]byte, 0, len(prefixBytes)+32+len(suffixBytes))
		for pb.Next() {
			nonce++
			buf = buf[:0]
			buf = append(buf, prefixBytes...)
			buf = strconv.AppendInt(buf, nonce, 10)
			buf = append(buf, suffixBytes...)
			if _, err := HashV2(buf, benchCanonicalNetID); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func TestMultiGoldenVectors(t *testing.T) {
	tests := []struct {
		name        string
		header      []byte
		netID       string
		expectedHex string
	}{
		{
			name:        "Standard Consensus Vector 999",
			header:      []byte("armax-stdlib-parity-verification-header-999"),
			netID:       "armax-mainnet",
			expectedHex: "a6449126c335ddb0e9919a3bf4c8a025e5a25b205f08f7d8fed9bae41d423cf4",
		},
		{
			name:        "Mainnet Canonical Header 1",
			header:      []byte("1:1710000100:0000000dc84202e63a340a2439625fbf9cea5cb7b84119f93d52cff39f63a68b:808a4007681dd123133bfe106b101d251ff0d2d023f600384394673bfc03768d:armx1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqplwcdd:12345:0000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
			netID:       "ARMX-MAINNET-1",
			expectedHex: "67a90bb986f7a6e1bf32c4f178956aea138aef97a55654364caef74d33151355",
		},
		{
			name:        "Testnet Canonical Header 1",
			header:      []byte("1:1710000100:0000000dc84202e63a340a2439625fbf9cea5cb7b84119f93d52cff39f63a68b:808a4007681dd123133bfe106b101d251ff0d2d023f600384394673bfc03768d:armx1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqplwcdd:12345:0000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
			netID:       "ARMX-TESTNET-1",
			expectedHex: "53db64a3ae40c2ca99a4ba88c6eaa16a59b00bcee67ab8938282ec5038b50b85",
		},
		{
			name:        "Regtest Canonical Header 1",
			header:      []byte("1:1710000100:0000000dc84202e63a340a2439625fbf9cea5cb7b84119f93d52cff39f63a68b:808a4007681dd123133bfe106b101d251ff0d2d023f600384394673bfc03768d:armx1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqplwcdd:12345:0000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
			netID:       "ARMX-REGTEST-1",
			expectedHex: "f4dd187e00eb9e199b08dfaeaf0402bec6cf3c6ecbb0d36275abcbfb464222f3",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Hash(tc.header, tc.netID)
			if err != nil {
				t.Fatalf("unexpected hash error: %v", err)
			}
			gotHex := hex.EncodeToString(got[:])
			if tc.expectedHex == "" {
				t.Logf("Computed vector for %s: %s", tc.name, gotHex)
			} else if gotHex != tc.expectedHex {
				t.Fatalf("vector mismatch:\n got:  %s\n want: %s", gotHex, tc.expectedHex)
			}
		})
	}
}

func TestDifferentialTargetComparison(t *testing.T) {
	// Differential testing comparing big.Int comparison vs bytes.Compare
	targets := []*big.Int{
		big.NewInt(0),
		big.NewInt(1),
		big.NewInt(0xffff),
		new(big.Int).Lsh(big.NewInt(1), 128),
		new(big.Int).Lsh(big.NewInt(1), 240),
		new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1)),
	}

	for i, tgt := range targets {
		tgtBytes, err := BigIntToTarget(tgt)
		if err != nil {
			t.Fatalf("target %d BigIntToTarget failed: %v", i, err)
		}

		// Generate 5 test hashes
		for h := 0; h < 5; h++ {
			header := []byte(fmt.Sprintf("diff-target-header-%d-%d", i, h))
			digest, err := Hash(header, "armax-testnet")
			if err != nil {
				t.Fatal(err)
			}

			// Reference comparison: new(big.Int).SetBytes(digest[:]).Cmp(tgt) <= 0
			hashNum := new(big.Int).SetBytes(digest[:])
			refMeets := hashNum.Cmp(tgt) <= 0

			// Candidate comparison: MeetsTarget
			candMeets, err := MeetsTarget(digest[:], tgtBytes[:])
			if err != nil {
				t.Fatalf("MeetsTarget error: %v", err)
			}

			// Candidate comparison: MeetsBigIntTarget
			bigMeets, err := MeetsBigIntTarget(digest[:], tgt)
			if err != nil {
				t.Fatalf("MeetsBigIntTarget error: %v", err)
			}

			if refMeets != candMeets {
				t.Fatalf("differential mismatch between big.Int and MeetsTarget for target %d hash %d: ref=%v cand=%v", i, h, refMeets, candMeets)
			}
			if refMeets != bigMeets {
				t.Fatalf("differential mismatch between big.Int and MeetsBigIntTarget for target %d hash %d: ref=%v big=%v", i, h, refMeets, bigMeets)
			}
		}
	}
}

func TestV2JobHasherBitIdentical(t *testing.T) {
	prefix1 := []byte(fmt.Sprintf("%d:%d:%s:%s:%s:",
		benchCanonicalIndex, benchCanonicalTimestamp, benchCanonicalPrevHash, benchCanonicalMerkleRoot, benchCanonicalMiner))
	prefix2 := []byte(fmt.Sprintf("%d:%d:%s:%s:%s:",
		benchCanonicalIndex+1, benchCanonicalTimestamp+120, benchCanonicalPrevHash, benchCanonicalMerkleRoot, benchCanonicalMiner))
	suffix := []byte(":" + benchCanonicalTarget)

	for _, netID := range []string{"ARMX-TESTNET-1", "ARMX-MAINNET-1", "ARMX-REGTEST-1"} {
		jh, err := NewV2JobHasher(netID, prefix1, suffix)
		if err != nil {
			t.Fatalf("NewV2JobHasher(%s) failed: %v", netID, err)
		}
		for _, nonce := range []int64{0, 1, 7, 12345, -1, 1<<36 + 999999, (1 << 50) + 42} {
			hdr := append(append([]byte(nil), prefix1...), strconv.AppendInt(nil, nonce, 10)...)
			hdr = append(hdr, suffix...)
			want, err := HashV2(hdr, netID)
			if err != nil {
				t.Fatalf("HashV2 failed: %v", err)
			}
			if got := jh.HashNonce(nonce); got != want {
				t.Fatalf("V2JobHasher mismatch net=%s nonce=%d:\n got:  %x\n want: %x", netID, nonce, got, want)
			}
		}
		if err := jh.UpdatePrefix(prefix2); err != nil {
			t.Fatalf("UpdatePrefix failed: %v", err)
		}
		for _, nonce := range []int64{0, 42, 1<<36 + 123} {
			hdr := append(append([]byte(nil), prefix2...), strconv.AppendInt(nil, nonce, 10)...)
			hdr = append(hdr, suffix...)
			want, err := HashV2(hdr, netID)
			if err != nil {
				t.Fatalf("HashV2 after UpdatePrefix failed: %v", err)
			}
			if got := jh.HashNonce(nonce); got != want {
				t.Fatalf("V2JobHasher mismatch after UpdatePrefix net=%s nonce=%d:\n got:  %x\n want: %x", netID, nonce, got, want)
			}
		}
	}
	if _, err := NewV2JobHasher("", prefix1, suffix); err == nil {
		t.Fatalf("expected error for empty networkID")
	}
	if _, err := NewV2JobHasher("ARMX-TESTNET-1", make([]byte, MaxHeaderSize+1), nil); err == nil {
		t.Fatalf("expected error for oversized header")
	}
}

func BenchmarkV2JobHasherCanonicalSingleCore(b *testing.B) {
	prefixBytes := []byte(fmt.Sprintf("%d:%d:%s:%s:%s:",
		benchCanonicalIndex, benchCanonicalTimestamp, benchCanonicalPrevHash, benchCanonicalMerkleRoot, benchCanonicalMiner))
	suffixBytes := []byte(":" + benchCanonicalTarget)

	jh, err := NewV2JobHasher(benchCanonicalNetID, prefixBytes, suffixBytes)
	if err != nil {
		b.Fatal(err)
	}
	const startNonce = int64(10000000)

	b.ReportAllocs()
	b.SetBytes(int64(len(prefixBytes) + 8 + len(suffixBytes)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = jh.HashNonce(startNonce + int64(i))
	}
}

func BenchmarkV2JobHasherCanonicalParallel(b *testing.B) {
	prefixBytes := []byte(fmt.Sprintf("%d:%d:%s:%s:%s:",
		benchCanonicalIndex, benchCanonicalTimestamp, benchCanonicalPrevHash, benchCanonicalMerkleRoot, benchCanonicalMiner))
	suffixBytes := []byte(":" + benchCanonicalTarget)

	b.ReportAllocs()
	b.SetBytes(int64(len(prefixBytes) + 8 + len(suffixBytes)))
	b.ResetTimer()

	var workerSeq int64
	b.RunParallel(func(pb *testing.PB) {
		wid := atomic.AddInt64(&workerSeq, 1)
		nonce := int64(10000000) + wid*(1<<36)
		jh, err := NewV2JobHasher(benchCanonicalNetID, prefixBytes, suffixBytes)
		if err != nil {
			b.Fatal(err)
		}
		for pb.Next() {
			nonce++
			_ = jh.HashNonce(nonce)
		}
	})
}

const testNetID = "ARMX-TESTNET-1"

// canonicalTestHeader is the seven-field canonical header used by the v1
// golden vectors, so v1 and v2 are pinned on the same bytes.
var canonicalTestHeader = []byte("1:1710000100:0000000dc84202e63a340a2439625fbf9cea5cb7b84119f93d52cff39f63a68b:808a4007681dd123133bfe106b101d251ff0d2d023f600384394673bfc03768d:armx1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqplwcdd:12345:0000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")

// referenceHashV1 rebuilds ArmaxHash v1 from the documented byte layout with
// literal parameters. A change to the package constants, domain string, or
// field order makes the package disagree with this reference.
func referenceHashV1(header []byte, networkID string) [OutputSize]byte {
	in := []byte("ARMX-POW\x00")
	in = append(in, 1, byte(len(networkID)))
	in = append(in, networkID...)
	in = append(in, header...)
	d := blake2b.Sum512(in)
	prehash, salt := d[:32], d[32:48]
	argonDigest := argon2.IDKey(prehash, salt, 2, 2048, 1, 32)
	final := make([]byte, 0, 64)
	final = append(final, prehash...)
	final = append(final, argonDigest...)
	return blake2b.Sum256(final)
}

// referenceHashV2 rebuilds ArmaxHash v2 from the documented byte layout.
func referenceHashV2(header []byte, networkID string) [OutputSize]byte {
	in := []byte("ARMX-POW-V2\x00")
	in = append(in, 2, byte(len(networkID)))
	in = append(in, networkID...)
	in = append(in, header...)
	d1 := blake2b.Sum512(in)
	return blake2b.Sum256(d1[:])
}

// patternHeader returns n deterministic, non-repeating-looking bytes.
func patternHeader(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + 3)
	}
	return b
}

type versionHasher struct {
	name string
	hash func(header []byte, networkID string) ([OutputSize]byte, error)
	ref  func(header []byte, networkID string) [OutputSize]byte
}

var bothVersions = []versionHasher{
	{name: "v1", hash: Hash, ref: referenceHashV1},
	{name: "v2", hash: HashV2, ref: referenceHashV2},
}

func TestHashV2KnownAnswerVectors(t *testing.T) {
	// Expected digests were computed outside Go with Python's hashlib BLAKE2b
	// from the documented v2 layout, not with this package.
	benchHeader := []byte(fmt.Sprintf("%d:%d:%s:%s:%s:%d:%s",
		benchCanonicalIndex, benchCanonicalTimestamp, benchCanonicalPrevHash,
		benchCanonicalMerkleRoot, benchCanonicalMiner, 10000000, benchCanonicalTarget))

	tests := []struct {
		name   string
		header []byte
		netID  string
		want   string
	}{
		{"mainnet canonical header", canonicalTestHeader, "ARMX-MAINNET-1", "741d7d6a214407277615cc209886ec61dcccedccc90410e5e35d2f362cf53217"},
		{"testnet canonical header", canonicalTestHeader, "ARMX-TESTNET-1", "f4636eb5181bfe10ed0df22f0eef45a1a1bba2cd28a5603e248007e537c7e2be"},
		{"regtest canonical header", canonicalTestHeader, "ARMX-REGTEST-1", "31c0bc23f9d898c526f30c0fa4b024178bcfce7177caa8c39efa0a8f3bb2d187"},
		{"testnet height 13052 header", benchHeader, "ARMX-TESTNET-1", "ca6c38f1d6ff8b94017b0ffdc7e025d1f14c89d5c5cb3036768228797bbde9f0"},
		{"short header", []byte("armax-v2-test-block-header-data-12345"), "ARMX-TESTNET-1", "66294568be9532cec371e711fd7ae3333d6923dd79cceaa167bdbebbc1e4cdfc"},
		{"single zero byte", []byte{0x00}, "ARMX-TESTNET-1", "305398f88a1ffdcc81ddde20a04613c85aefc73ed6888c583e3fa68b42fc80fa"},
		{"640-byte header past the stack buffer", bytes.Repeat([]byte("0123456789abcdef"), 40), "ARMX-TESTNET-1", "753ebfee79d7338b8903aab7eb9425eabc584c4f83069eb312fe6b21d24542cf"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := HashV2(tc.header, tc.netID)
			if err != nil {
				t.Fatalf("HashV2: %v", err)
			}
			if gotHex := hex.EncodeToString(got[:]); gotHex != tc.want {
				t.Fatalf("vector mismatch:\n got:  %s\n want: %s", gotHex, tc.want)
			}
			viaVersion, err := HashVersion(tc.header, tc.netID, VersionV2)
			if err != nil || viaVersion != got {
				t.Fatalf("HashVersion(VersionV2) = %x, %v; want %x", viaVersion, err, got)
			}
		})
	}
}

// TestSharedVectorFile checks testdata/vectors.json, the vector file shared
// with scripts/armaxhash_reference.py and other implementations.
func TestSharedVectorFile(t *testing.T) {
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			Name      string `json:"name"`
			Version   byte   `json:"version"`
			NetworkID string `json:"network_id"`
			HeaderHex string `json:"header_hex"`
			DigestHex string `json:"digest_hex"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("parse vectors.json: %v", err)
	}

	perVersion := map[byte]int{}
	for _, v := range file.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			header, err := hex.DecodeString(v.HeaderHex)
			if err != nil {
				t.Fatalf("header_hex: %v", err)
			}
			got, err := HashVersion(header, v.NetworkID, v.Version)
			if err != nil {
				t.Fatalf("HashVersion: %v", err)
			}
			if String(got) != v.DigestHex {
				t.Fatalf("vector mismatch:\n got:  %s\n want: %s", String(got), v.DigestHex)
			}
		})
		perVersion[v.Version]++
	}
	if perVersion[VersionV1] == 0 || perVersion[VersionV2] == 0 {
		t.Fatalf("vectors.json must cover both versions, got %v", perVersion)
	}
}

func TestHashV2DoesNotAllocate(t *testing.T) {
	// Mining calls these once per nonce; an allocation here costs hash rate.
	header := []byte(fmt.Sprintf("%d:%d:%s:%s:%s:%d:%s",
		benchCanonicalIndex, benchCanonicalTimestamp, benchCanonicalPrevHash,
		benchCanonicalMerkleRoot, benchCanonicalMiner, 10000000, benchCanonicalTarget))
	if allocs := testing.AllocsPerRun(100, func() {
		_, _ = HashV2(header, benchCanonicalNetID)
	}); allocs != 0 {
		t.Fatalf("HashV2 on a canonical header: %.1f allocs/op, want 0", allocs)
	}

	prefix := []byte(fmt.Sprintf("%d:%d:%s:%s:%s:",
		benchCanonicalIndex, benchCanonicalTimestamp, benchCanonicalPrevHash,
		benchCanonicalMerkleRoot, benchCanonicalMiner))
	jh, err := NewV2JobHasher(benchCanonicalNetID, prefix, []byte(":"+benchCanonicalTarget))
	if err != nil {
		t.Fatal(err)
	}
	nonce := int64(10000000)
	if allocs := testing.AllocsPerRun(100, func() {
		nonce++
		_ = jh.HashNonce(nonce)
	}); allocs != 0 {
		t.Fatalf("V2JobHasher.HashNonce: %.1f allocs/op, want 0", allocs)
	}
}

func TestHashVersionsProduceDistinctDigests(t *testing.T) {
	header := []byte("same-header-for-both-algorithm-versions")
	v1, err := HashVersion(header, testNetID, VersionV1)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := HashVersion(header, testNetID, VersionV2)
	if err != nil {
		t.Fatal(err)
	}
	if v1 == v2 {
		t.Fatal("v1 and v2 produced the same digest for the same input")
	}
}

func TestNetworkIDLengthPrefixPreventsAmbiguity(t *testing.T) {
	// Both pairs concatenate to the same bytes; only the network ID length
	// byte keeps them apart.
	netA, headerA := "ARMX-TESTNET-1", []byte("Xblock-header")
	netB, headerB := "ARMX-TESTNET-1X", []byte("block-header")
	if netA+string(headerA) != netB+string(headerB) {
		t.Fatal("test inputs must concatenate to the same bytes")
	}
	for _, v := range bothVersions {
		t.Run(v.name, func(t *testing.T) {
			a, err := v.hash(headerA, netA)
			if err != nil {
				t.Fatal(err)
			}
			b, err := v.hash(headerB, netB)
			if err != nil {
				t.Fatal(err)
			}
			if a == b {
				t.Fatal("network ID / header boundary is ambiguous")
			}
		})
	}
}

func TestHashInputLengthBoundaries(t *testing.T) {
	// Lengths cover BLAKE2b block edges (64/128), the 512-byte stack buffer
	// edge (v2 overhead with a 14-byte network ID is 28 bytes, so 484/485;
	// v1 overhead is 25 bytes, so 487/488), and the 1 MiB header limit.
	lengths := []int{1, 31, 32, 63, 64, 65, 127, 128, 483, 484, 485, 486, 487, 488, 489,
		511, 512, 513, 1 << 10, 64 << 10, MaxHeaderSize}
	for _, n := range lengths {
		header := patternHeader(n)
		for _, v := range bothVersions {
			t.Run(fmt.Sprintf("%s/%dB", v.name, n), func(t *testing.T) {
				got, err := v.hash(header, testNetID)
				if err != nil {
					t.Fatalf("hash of %d bytes: %v", n, err)
				}
				if want := v.ref(header, testNetID); got != want {
					t.Fatalf("digest differs from reference construction:\n got:  %x\n want: %x", got, want)
				}
			})
		}
	}
}

func TestHashRejectsInvalidInputsV2(t *testing.T) {
	header := []byte("valid-header")
	tests := []struct {
		name    string
		header  []byte
		netID   string
		wantErr error
	}{
		{"nil header", nil, testNetID, ErrEmptyHeader},
		{"empty header", []byte{}, testNetID, ErrEmptyHeader},
		{"header over limit", make([]byte, MaxHeaderSize+1), testNetID, ErrHeaderTooLarge},
		{"empty network ID", header, "", ErrInvalidNet},
		{"256-byte network ID", header, strings.Repeat("n", 256), ErrInvalidNet},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := HashV2(tc.header, tc.netID)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("HashV2 error = %v, want %v", err, tc.wantErr)
			}
			if got != ([OutputSize]byte{}) {
				t.Fatalf("HashV2 returned a non-zero digest on error: %x", got)
			}
			if _, err := HashVersion(tc.header, tc.netID, VersionV2); !errors.Is(err, tc.wantErr) {
				t.Fatalf("HashVersion(VersionV2) error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestNetworkIDMaxLengthAccepted(t *testing.T) {
	netID := strings.Repeat("n", 255)
	header := []byte("header-with-longest-network-id")
	for _, v := range bothVersions {
		t.Run(v.name, func(t *testing.T) {
			got, err := v.hash(header, netID)
			if err != nil {
				t.Fatalf("255-byte network ID rejected: %v", err)
			}
			if want := v.ref(header, netID); got != want {
				t.Fatalf("digest differs from reference: got %x want %x", got, want)
			}
		})
	}

	prefix, suffix := []byte("prefix:"), []byte(":suffix")
	jh, err := NewV2JobHasher(netID, prefix, suffix)
	if err != nil {
		t.Fatalf("NewV2JobHasher with 255-byte network ID: %v", err)
	}
	want, err := HashV2([]byte("prefix:7:suffix"), netID)
	if err != nil {
		t.Fatal(err)
	}
	if got := jh.HashNonce(7); got != want {
		t.Fatalf("V2JobHasher differs from HashV2: got %x want %x", got, want)
	}
}

func TestFirstAndLastByteMutationChangesDigest(t *testing.T) {
	base := patternHeader(128)
	first := append([]byte(nil), base...)
	first[0] ^= 0x01
	last := append([]byte(nil), base...)
	last[len(last)-1] ^= 0x01

	for _, v := range bothVersions {
		t.Run(v.name, func(t *testing.T) {
			seen := make(map[[OutputSize]byte]string)
			for _, in := range []struct {
				name   string
				header []byte
			}{{"base", base}, {"first byte flipped", first}, {"last byte flipped", last}} {
				d, err := v.hash(in.header, testNetID)
				if err != nil {
					t.Fatal(err)
				}
				if prev, ok := seen[d]; ok {
					t.Fatalf("%q and %q produced the same digest", prev, in.name)
				}
				seen[d] = in.name
			}
		})
	}
}

func TestSingleBitFlipChangesDigest(t *testing.T) {
	base := patternHeader(64)

	// v2 is cheap: flip every bit of the header.
	baseV2, err := HashV2(base, testNetID)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[[OutputSize]byte]int{baseV2: -1}
	for bit := 0; bit < len(base)*8; bit++ {
		h := append([]byte(nil), base...)
		h[bit/8] ^= 1 << (bit % 8)
		d, err := HashV2(h, testNetID)
		if err != nil {
			t.Fatal(err)
		}
		if prev, ok := seen[d]; ok {
			t.Fatalf("v2: flipping bit %d collides with bit %d", bit, prev)
		}
		seen[d] = bit
	}

	// v1 runs Argon2id per call, so sample bits at byte and block edges.
	baseV1, err := Hash(base, testNetID)
	if err != nil {
		t.Fatal(err)
	}
	for _, bit := range []int{0, 7, 8, 255, 256, 511} {
		h := append([]byte(nil), base...)
		h[bit/8] ^= 1 << (bit % 8)
		d, err := Hash(h, testNetID)
		if err != nil {
			t.Fatal(err)
		}
		if d == baseV1 {
			t.Fatalf("v1: flipping bit %d did not change the digest", bit)
		}
	}
}

func TestDigestStringIsLowercaseHex(t *testing.T) {
	d, err := HashV2(canonicalTestHeader, testNetID)
	if err != nil {
		t.Fatal(err)
	}
	const want = "f4636eb5181bfe10ed0df22f0eef45a1a1bba2cd28a5603e248007e537c7e2be"
	if got := String(d); got != want {
		t.Fatalf("String = %s, want %s", got, want)
	}

	var ones [OutputSize]byte
	for i := range ones {
		ones[i] = 0xff
	}
	for _, digest := range [][OutputSize]byte{{}, ones, d} {
		s := String(digest)
		if len(s) != 2*OutputSize {
			t.Fatalf("String length = %d, want %d", len(s), 2*OutputSize)
		}
		if s != strings.ToLower(s) {
			t.Fatalf("String is not lowercase: %s", s)
		}
		raw, err := hex.DecodeString(s)
		if err != nil || !bytes.Equal(raw, digest[:]) {
			t.Fatalf("String does not round-trip: %s (%v)", s, err)
		}
	}
}

func TestConcurrentHashingMatchesSerial(t *testing.T) {
	const headers = 12
	const workers = 4
	prefix, suffix := []byte("job-prefix:"), []byte(":job-suffix")

	inputs := make([][]byte, headers)
	serialV1 := make([][OutputSize]byte, headers)
	serialV2 := make([][OutputSize]byte, headers)
	serialJob := make([][OutputSize]byte, headers)
	for i := range inputs {
		inputs[i] = []byte(fmt.Sprintf("concurrent-serial-header-%d", i))
		var err error
		if serialV1[i], err = Hash(inputs[i], testNetID); err != nil {
			t.Fatal(err)
		}
		if serialV2[i], err = HashV2(inputs[i], testNetID); err != nil {
			t.Fatal(err)
		}
		jobHeader := append(append(append([]byte(nil), prefix...), strconv.Itoa(i)...), suffix...)
		if serialJob[i], err = HashV2(jobHeader, testNetID); err != nil {
			t.Fatal(err)
		}
	}

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			jh, err := NewV2JobHasher(testNetID, prefix, suffix)
			if err != nil {
				t.Errorf("worker %d: NewV2JobHasher: %v", w, err)
				return
			}
			for k := 0; k < headers; k++ {
				i := (k + w) % headers // workers start at different headers
				if d, err := Hash(inputs[i], testNetID); err != nil || d != serialV1[i] {
					t.Errorf("worker %d header %d: v1 = %x, %v; want %x", w, i, d, err, serialV1[i])
				}
				if d, err := HashV2(inputs[i], testNetID); err != nil || d != serialV2[i] {
					t.Errorf("worker %d header %d: v2 = %x, %v; want %x", w, i, d, err, serialV2[i])
				}
				if d := jh.HashNonce(int64(i)); d != serialJob[i] {
					t.Errorf("worker %d nonce %d: job hasher = %x; want %x", w, i, d, serialJob[i])
				}
			}
		}(w)
	}
	wg.Wait()
}

func TestHashDoesNotWriteCallerBuffer(t *testing.T) {
	// The header shares its backing array with spare capacity; an append
	// inside the hasher must not write into it.
	backing := bytes.Repeat([]byte{0xaa}, 128)
	header := backing[:64:128]
	for i := range header {
		header[i] = byte(i)
	}
	snapshot := append([]byte(nil), backing...)

	for _, v := range bothVersions {
		got, err := v.hash(header, testNetID)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(backing, snapshot) {
			t.Fatalf("%s modified the caller's buffer", v.name)
		}
		if want := v.ref(append([]byte(nil), header...), testNetID); got != want {
			t.Fatalf("%s digest differs for a shared buffer: got %x want %x", v.name, got, want)
		}
	}

	prefix, suffix := []byte("prefix:"), []byte(":suffix")
	jh, err := NewV2JobHasher(testNetID, prefix, suffix)
	if err != nil {
		t.Fatal(err)
	}
	prefix[0], suffix[0] = 'X', 'X'
	want, err := HashV2([]byte("prefix:9:suffix"), testNetID)
	if err != nil {
		t.Fatal(err)
	}
	if got := jh.HashNonce(9); got != want {
		t.Fatal("V2JobHasher kept a reference to the caller's prefix or suffix")
	}
}

func TestV2JobHasherNonceExtremes(t *testing.T) {
	suffix := []byte(":" + benchCanonicalTarget)
	nonces := []int64{math.MinInt64, math.MinInt64 + 1, -1, 0, 1, math.MaxInt64 - 1, math.MaxInt64}

	// Prefix sizes move the hasher from its 768-byte inline buffer to a heap
	// buffer (above a 651-byte prefix here: 28 + prefix + 24 + 65 > 768), grow
	// the heap buffer, then shrink the prefix while the heap buffer is reused.
	prefixSizes := []int{40, 600, 651, 652, 2000, 40}

	jh, err := NewV2JobHasher(testNetID, patternHeader(prefixSizes[0]), suffix)
	if err != nil {
		t.Fatal(err)
	}
	for step, size := range prefixSizes {
		prefix := patternHeader(size)
		if step > 0 {
			if err := jh.UpdatePrefix(prefix); err != nil {
				t.Fatalf("UpdatePrefix(%d bytes): %v", size, err)
			}
		}
		for _, nonce := range nonces {
			header := append(append(append([]byte(nil), prefix...), strconv.FormatInt(nonce, 10)...), suffix...)
			want, err := HashV2(header, testNetID)
			if err != nil {
				t.Fatal(err)
			}
			if got := jh.HashNonce(nonce); got != want {
				t.Fatalf("prefix %d bytes, nonce %d: got %x want %x", size, nonce, got, want)
			}
		}
	}
}

func TestV2JobHasherLeavesRoomForLongestNonce(t *testing.T) {
	// "-9223372036854775808" is 20 bytes; prefix+suffix may use the rest.
	limit := MaxHeaderSize - len(strconv.FormatInt(math.MinInt64, 10))
	suffix := []byte(":suffix")

	jh, err := NewV2JobHasher(testNetID, make([]byte, limit-len(suffix)), suffix)
	if err != nil {
		t.Fatalf("prefix+suffix of %d bytes rejected: %v", limit, err)
	}
	header := append(append(make([]byte, limit-len(suffix)), strconv.FormatInt(math.MinInt64, 10)...), suffix...)
	if len(header) != MaxHeaderSize {
		t.Fatalf("test header is %d bytes, want %d", len(header), MaxHeaderSize)
	}
	want, err := HashV2(header, testNetID)
	if err != nil {
		t.Fatalf("HashV2 rejected the longest job header: %v", err)
	}
	if got := jh.HashNonce(math.MinInt64); got != want {
		t.Fatalf("job hasher = %x, HashV2 = %x", got, want)
	}

	if _, err := NewV2JobHasher(testNetID, make([]byte, limit-len(suffix)+1), suffix); !errors.Is(err, ErrHeaderTooLarge) {
		t.Fatalf("NewV2JobHasher one byte over: error = %v, want ErrHeaderTooLarge", err)
	}
	if err := jh.UpdatePrefix(make([]byte, limit-len(suffix)+1)); !errors.Is(err, ErrHeaderTooLarge) {
		t.Fatalf("UpdatePrefix one byte over: error = %v, want ErrHeaderTooLarge", err)
	}
}

func TestV2JobHasher_MidstatePrecompressesBlock0AndBoundaries(t *testing.T) {
	prefix := []byte(fmt.Sprintf("%d:%d:%s:%s:%s:",
		benchCanonicalIndex, benchCanonicalTimestamp, benchCanonicalPrevHash,
		benchCanonicalMerkleRoot, benchCanonicalMiner))
	suffix := []byte(":" + benchCanonicalTarget)

	jh, err := NewV2JobHasher(benchCanonicalNetID, prefix, suffix)
	if err != nil {
		t.Fatalf("NewV2JobHasher: %v", err)
	}
	if len(jh.midstate) < 75 || string(jh.midstate[:3]) != "b2b" {
		t.Fatalf("unexpected marshaled midstate length/header: len=%d", len(jh.midstate))
	}
	// Bytes 67..75 of x/crypto/blake2b's MarshalBinary hold the big-endian uint64 counter c[0].
	// Canonical prefix (28B domain+net + 211B header prefix = 239B) must have Block 0 (128B) pre-compressed.
	if gotCompressed := binary.BigEndian.Uint64(jh.midstate[67:75]); gotCompressed != blake2b.BlockSize {
		t.Fatalf("canonical header midstate compressed %d bytes, want %d (Block 0)", gotCompressed, blake2b.BlockSize)
	}

	// Updating to a 600-byte prefix (628B total) must pre-compress 4 full blocks (512B).
	if err := jh.UpdatePrefix(patternHeader(600)); err != nil {
		t.Fatalf("UpdatePrefix(600): %v", err)
	}
	if gotCompressed := binary.BigEndian.Uint64(jh.midstate[67:75]); gotCompressed != 4*blake2b.BlockSize {
		t.Fatalf("600B prefix midstate compressed %d bytes, want %d", gotCompressed, 4*blake2b.BlockSize)
	}

	// Exhaustive block-boundary check around 128B and 256B with both inline and heap tail buffers.
	staticLen := len("ARMX-POW-V2\x00") + 2 + len(testNetID) // 28 bytes
	totalPrefixLens := []int{28, 29, 127, 128, 129, 255, 256, 257, 384, 385}
	suffixes := [][]byte{nil, suffix, patternHeader(200)}
	nonces := []int64{math.MinInt64, -1, 0, 1, 9, 1234567890, math.MaxInt64}

	for _, suf := range suffixes {
		for _, totalLen := range totalPrefixLens {
			pLen := totalLen - staticLen
			p := patternHeader(pLen)
			h, err := NewV2JobHasher(testNetID, p, suf)
			if err != nil {
				t.Fatalf("NewV2JobHasher(pLen=%d, sufLen=%d): %v", pLen, len(suf), err)
			}
			for _, nonce := range nonces {
				hdr := append(append(append([]byte(nil), p...), strconv.FormatInt(nonce, 10)...), suf...)
				want, err := HashV2(hdr, testNetID)
				if err != nil {
					t.Fatalf("HashV2(pLen=%d, sufLen=%d, nonce=%d): %v", pLen, len(suf), nonce, err)
				}
				if got := h.HashNonce(nonce); got != want {
					t.Fatalf("mismatch pLen=%d sufLen=%d nonce=%d: got %x want %x", pLen, len(suf), nonce, got, want)
				}
			}
		}
	}
}

func TestV2JobHasher_NilAndZeroValueFailClosed(t *testing.T) {
	var nilJH *V2JobHasher
	if err := nilJH.UpdatePrefix([]byte("prefix:")); !errors.Is(err, ErrUninitializedHasher) {
		t.Fatalf("nil UpdatePrefix error = %v, want ErrUninitializedHasher", err)
	}
	if got := nilJH.HashNonce(42); got != maxDigest {
		t.Fatalf("nil HashNonce = %x, want maxDigest (%x)", got, maxDigest)
	}

	var zeroJH V2JobHasher
	if err := zeroJH.UpdatePrefix([]byte("prefix:")); !errors.Is(err, ErrUninitializedHasher) {
		t.Fatalf("zero-value UpdatePrefix error = %v, want ErrUninitializedHasher", err)
	}
	gotZero := zeroJH.HashNonce(42)
	if gotZero != maxDigest {
		t.Fatalf("zero-value HashNonce = %x, want maxDigest (%x)", gotZero, maxDigest)
	}

	// Verify maxDigest never meets a realistic PoW ceiling.
	powLimit := bytes.Repeat([]byte{0x0f}, OutputSize)
	if ok, err := MeetsTarget(gotZero[:], powLimit); err != nil || ok {
		t.Fatalf("maxDigest must not meet PoW target: ok=%v err=%v", ok, err)
	}

	// Failed UpdatePrefix must preserve the previous valid midstate.
	prefix := []byte("valid-prefix:")
	suffix := []byte(":valid-suffix")
	jh, err := NewV2JobHasher(testNetID, prefix, suffix)
	if err != nil {
		t.Fatal(err)
	}
	before := jh.HashNonce(7)
	if err := jh.UpdatePrefix(make([]byte, MaxHeaderSize)); !errors.Is(err, ErrHeaderTooLarge) {
		t.Fatalf("oversized UpdatePrefix error = %v, want ErrHeaderTooLarge", err)
	}
	if after := jh.HashNonce(7); after != before {
		t.Fatalf("failed UpdatePrefix corrupted midstate: before=%x after=%x", before, after)
	}
}

func TestV2JobHasher_ConcurrentWorkersHeapBuffers(t *testing.T) {
	const workers = 4
	prefix := patternHeader(900)
	updatedPrefix := patternHeader(1024)
	suffix := patternHeader(200)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			jh, err := NewV2JobHasher(testNetID, prefix, suffix)
			if err != nil {
				t.Errorf("worker %d NewV2JobHasher: %v", id, err)
				return
			}
			for step, p := range [][]byte{prefix, updatedPrefix} {
				if step > 0 {
					if err := jh.UpdatePrefix(p); err != nil {
						t.Errorf("worker %d UpdatePrefix: %v", id, err)
						return
					}
				}
				nonce := int64(id)*1000 + int64(step)
				hdr := append(append(append([]byte(nil), p...), strconv.FormatInt(nonce, 10)...), suffix...)
				want, err := HashV2(hdr, testNetID)
				if err != nil {
					t.Errorf("worker %d HashV2: %v", id, err)
					return
				}
				if got := jh.HashNonce(nonce); got != want {
					t.Errorf("worker %d step %d mismatch: got %x want %x", id, step, got, want)
				}
			}
		}(w)
	}
	wg.Wait()
}

func FuzzHashV2MatchesReference(f *testing.F) {
	f.Add([]byte("header"), testNetID)
	f.Add([]byte{}, testNetID)
	f.Add([]byte{0x00}, "")
	f.Add(patternHeader(485), "ARMX-MAINNET-1")
	f.Add(bytes.Repeat([]byte{0xff}, 600), strings.Repeat("n", 255))
	f.Add(canonicalTestHeader, strings.Repeat("n", 256))
	f.Fuzz(func(t *testing.T, header []byte, netID string) {
		got, err := HashV2(header, netID)
		valid := len(header) > 0 && len(header) <= MaxHeaderSize && len(netID) > 0 && len(netID) <= 255
		if !valid {
			if err == nil {
				t.Fatalf("invalid input accepted: header %d bytes, network ID %d bytes", len(header), len(netID))
			}
			return
		}
		if err != nil {
			t.Fatalf("valid input rejected: %v", err)
		}
		if want := referenceHashV2(header, netID); got != want {
			t.Fatalf("digest differs from reference: got %x want %x", got, want)
		}
	})
}

func FuzzHashVersionNoPanic(f *testing.F) {
	for _, version := range []byte{0, VersionV1, VersionV2, 3, 255} {
		f.Add([]byte("header"), testNetID, version)
	}
	f.Add([]byte{}, "", VersionV1)
	f.Fuzz(func(t *testing.T, header []byte, netID string, version byte) {
		_, err := HashVersion(header, netID, version)
		if version != VersionV1 && version != VersionV2 && !errors.Is(err, ErrInvalidVer) {
			t.Fatalf("version %d: error = %v, want ErrInvalidVer", version, err)
		}
	})
}

func FuzzV2JobHasherMatchesHashV2(f *testing.F) {
	f.Add(testNetID, []byte("prefix:"), []byte(":suffix"), int64(0))
	f.Add("ARMX-MAINNET-1", patternHeader(800), []byte{}, int64(math.MinInt64))
	f.Add(strings.Repeat("n", 255), []byte{}, patternHeader(100), int64(math.MaxInt64))
	f.Fuzz(func(t *testing.T, netID string, prefix, suffix []byte, nonce int64) {
		jh, err := NewV2JobHasher(netID, prefix, suffix)
		if err != nil {
			return
		}
		header := append(append(append([]byte(nil), prefix...), strconv.FormatInt(nonce, 10)...), suffix...)
		want, err := HashV2(header, netID)
		if err != nil {
			t.Fatalf("job hasher accepted a header that HashV2 rejects (%d bytes): %v", len(header), err)
		}
		if got := jh.HashNonce(nonce); got != want {
			t.Fatalf("job hasher = %x, HashV2 = %x", got, want)
		}
	})
}
