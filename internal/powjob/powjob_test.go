package powjob

import (
	"bytes"
	"strings"
	"testing"
)

const testNetID = "ARMX-TESTNET-1"

// TestHasher_MatchesDigestOfFullHeader checks that the per-worker hasher, including after a
// prefix refresh, yields the same digest as hashing the assembled header for every mode.
func TestHasher_MatchesDigestOfFullHeader(t *testing.T) {
	target := strings.Repeat("0f", 32)
	prefix := HeaderPrefix(2600, 1_760_000_000, strings.Repeat("ab", 32), strings.Repeat("cd", 32), "armx1qexampleminer")
	suffix := HeaderSuffix(target)
	refreshed := HeaderPrefix(2600, 1_760_000_042, strings.Repeat("ab", 32), strings.Repeat("cd", 32), "armx1qexampleminer")

	for _, mode := range []Mode{SHA256d, ArmaxHashV1, ArmaxHashV2} {
		h, err := NewHasher(testNetID, mode, prefix, suffix)
		if err != nil {
			t.Fatalf("%s: NewHasher: %v", mode, err)
		}
		for _, p := range [][]byte{prefix, refreshed} {
			if err := h.UpdatePrefix(p); err != nil {
				t.Fatalf("%s: UpdatePrefix: %v", mode, err)
			}
			for _, nonce := range []int64{0, 7, 1 << 36, 1<<52 - 1} {
				got, err := h.HashNonce(nonce)
				if err != nil {
					t.Fatalf("%s: HashNonce(%d): %v", mode, nonce, err)
				}
				want, err := Digest(AppendHeader(nil, p, nonce, suffix), testNetID, mode)
				if err != nil {
					t.Fatalf("%s: Digest: %v", mode, err)
				}
				if got != want {
					t.Fatalf("%s nonce %d: hasher %x != digest %x", mode, nonce, got, want)
				}
			}
		}
	}
}

// TestHasher_CopiesCallerBuffers checks that later changes to the caller's prefix or suffix slices
// do not leak into a running job.
func TestHasher_CopiesCallerBuffers(t *testing.T) {
	prefix := HeaderPrefix(10, 1_700_000_000, "p", "m", "miner")
	suffix := HeaderSuffix(strings.Repeat("ff", 32))
	for _, mode := range []Mode{SHA256d, ArmaxHashV2} {
		p, s := bytes.Clone(prefix), bytes.Clone(suffix)
		h, err := NewHasher(testNetID, mode, p, s)
		if err != nil {
			t.Fatalf("%s: NewHasher: %v", mode, err)
		}
		before, _ := h.HashNonce(5)
		p[0], s[1] = 'X', 'X'
		after, _ := h.HashNonce(5)
		if before != after {
			t.Fatalf("%s: hasher observed a change to the caller's buffers", mode)
		}
	}
}

func TestModeSelection(t *testing.T) {
	cases := []struct {
		v2, v1 bool
		want   Mode
	}{
		{true, true, ArmaxHashV2}, {true, false, ArmaxHashV2}, {false, true, ArmaxHashV1}, {false, false, SHA256d},
	}
	for _, c := range cases {
		if got := ModeForActivation(c.v2, c.v1); got != c.want {
			t.Errorf("ModeForActivation(%v, %v) = %s, want %s", c.v2, c.v1, got, c.want)
		}
	}
	for name, want := range map[string]Mode{"armaxhash-v2": ArmaxHashV2, " ArmaxHash ": ArmaxHashV1, "SHA256D": SHA256d} {
		if got, ok := ParseAlgo(name); !ok || got != want {
			t.Errorf("ParseAlgo(%q) = %s, %v; want %s", name, got, ok, want)
		}
		if got, _ := ParseAlgo(name); got.String() != strings.ToLower(strings.TrimSpace(name)) {
			t.Errorf("Mode(%q).String() = %q", name, got.String())
		}
	}
	if _, ok := ParseAlgo(""); ok {
		t.Error(`ParseAlgo("") reported an explicit algorithm`)
	}
}
