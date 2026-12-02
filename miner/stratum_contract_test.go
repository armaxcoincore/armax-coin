package main

import (
	"strings"
	"testing"
)

// TestDeriveSessionNonceBase_PartitionsStayDisjointAndSafe verifies the Stratum nonce layout:
// each conforming extraNonce1 selects its own partition in bits 32..51, the fallback for a
// missing value never touches the job-sequence or worker bits, and every base stays below 2^52.
func TestDeriveSessionNonceBase_PartitionsStayDisjointAndSafe(t *testing.T) {
	const lowBits = int64(1)<<stratumNonceEn1Shift - 1
	const limit = int64(1) << 52

	tests := []struct {
		en1  string
		want int64
	}{
		{"00000000", 0},
		{"00000001", 1 << 32},
		{"0x2a", 0x2a << 32},
		{"000fffff", 0xfffff << 32},
		{"00100000", 0}, // 2^20: outside the contract, only the low 20 bits are used
	}
	for _, tc := range tests {
		if got := deriveSessionNonceBase(tc.en1); got != tc.want {
			t.Errorf("deriveSessionNonceBase(%q) = %#x, want %#x", tc.en1, got, tc.want)
		}
	}

	// Two conforming values never share a partition.
	if deriveSessionNonceBase("00000001") == deriveSessionNonceBase("00000002") {
		t.Fatal("distinct extraNonce1 values mapped to the same partition")
	}

	for _, en1 := range []string{"", "not-hex", "1234567890"} {
		for i := 0; i < 64; i++ {
			got := deriveSessionNonceBase(en1)
			if got&lowBits != 0 || got < 0 || got >= limit {
				t.Fatalf("fallback base %#x for %q overlaps the job/worker bits or leaves the safe range", got, en1)
			}
		}
	}
}

// TestStratumExtraNonce1Warning verifies that only values outside the pool contract warn.
func TestStratumExtraNonce1Warning(t *testing.T) {
	for _, ok := range []string{"00000000", "0001abcd", "0x000fffff"} {
		if w := stratumExtraNonce1Warning(ok); w != "" {
			t.Errorf("unexpected warning for conforming %q: %s", ok, w)
		}
	}
	for _, bad := range []string{"", "zz", "00100000", "ffffffff"} {
		if w := stratumExtraNonce1Warning(bad); w == "" {
			t.Errorf("expected a warning for %q", bad)
		}
	}
	if w := stratumExtraNonce1Warning("ffffffff"); !strings.Contains(w, "below 0x100000") {
		t.Errorf("warning should state the contract bound: %s", w)
	}
}

// TestParseStratumNTime_HexOnly verifies ntime is read as hex seconds (optional 0x) and that a
// value that is not hex is rejected instead of being guessed.
func TestParseStratumNTime_HexOnly(t *testing.T) {
	tests := []struct {
		in   string
		want int64
		ok   bool
	}{
		{"671f8c00", 0x671f8c00, true},
		{"0x671F8C00", 0x671f8c00, true},
		{" 671f8c00 ", 0x671f8c00, true},
		{"1764300000", 0x1764300000, true}, // decimal-looking text is read as hex, by contract
		{"", 0, false},
		{"0", 0, false},
		{"-5", 0, false},
		{"12:00", 0, false},
		{"0x", 0, false},
	}
	for _, tc := range tests {
		got, ok := parseStratumNTime(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("parseStratumNTime(%q) = (%#x, %v), want (%#x, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

// TestStratumTransportWarning verifies plaintext endpoints always warn, more strongly when a
// non-default password would be sent, and TLS endpoints never warn.
func TestStratumTransportWarning(t *testing.T) {
	tcp := stratumTCPPrefix() + "pool.example.com:3333"
	if w := stratumTransportWarning(tcp, "s3cret-pass"); !strings.Contains(w, "WARNING") || !strings.Contains(w, "password is sent unencrypted") {
		t.Errorf("plaintext with a real password: %q", w)
	}
	for _, pass := range []string{"", "x"} {
		if w := stratumTransportWarning("pool.example.com:3333", pass); !strings.Contains(w, "Notice") || strings.Contains(w, "password is sent") {
			t.Errorf("plaintext with default password %q: %q", pass, w)
		}
	}
	for _, tlsEP := range []string{"stratum+ssl://pool.example.com:3443", "STRATUM+TLS://pool.example.com:3443", "ssl://pool.example.com:3443"} {
		if w := stratumTransportWarning(tlsEP, "s3cret-pass"); w != "" {
			t.Errorf("TLS endpoint %q should not warn: %q", tlsEP, w)
		}
	}
}
