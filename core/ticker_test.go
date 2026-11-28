package core

import (
	"strings"
	"testing"
)

func TestTickerForNetworkID(t *testing.T) {
	cases := []struct {
		netID string
		want  string
	}{
		{MainnetProfile.NetworkID, "ARMX"},
		{TestnetProfile.NetworkID, "tARMX"},
		{RegtestProfile.NetworkID, "tARMX"},
		{SoakProfile.NetworkID, "tARMX"},
		{"", "tARMX"},
		{"mainnet", "ARMX"},
		{" armx-mainnet-1 ", "ARMX"},
		{"testnet", "tARMX"},
		{"ARMX-UNKNOWN-9", "tARMX"},
	}
	for _, c := range cases {
		if got := TickerForNetworkID(c.netID); got != c.want {
			t.Errorf("TickerForNetworkID(%q) = %q, want %q", c.netID, got, c.want)
		}
	}
}

// TestNetworkBadgeForNetworkID verifies the send-confirmation badge for every network, including
// aliases, and that an unknown network is never shown as a known one.
func TestNetworkBadgeForNetworkID(t *testing.T) {
	cases := []struct {
		netID string
		want  string
	}{
		{MainnetProfile.NetworkID, "MAINNET"},
		{TestnetProfile.NetworkID, "TESTNET"},
		{RegtestProfile.NetworkID, "REGTEST"},
		{SoakProfile.NetworkID, "SOAK"},
		{"testnet", "TESTNET"},
		{"", "UNKNOWN"},
		{"ARMX-UNKNOWN-9", "UNKNOWN"},
	}
	for _, c := range cases {
		if got := NetworkBadgeForNetworkID(c.netID); got != c.want {
			t.Errorf("NetworkBadgeForNetworkID(%q) = %q, want %q", c.netID, got, c.want)
		}
	}
}

// TestFormatAmountWithTicker verifies amounts are formatted exactly, without float rounding, and
// carry the ticker of the given network.
func TestFormatAmountWithTicker(t *testing.T) {
	cases := []struct {
		armoids int64
		netID   string
		want    string
	}{
		{250_000_000, TestnetProfile.NetworkID, "2.50000000 tARMX"},
		{11_000, MainnetProfile.NetworkID, "0.00011000 ARMX"},
		{MaxSupply, MainnetProfile.NetworkID, "126000000.00000000 ARMX"},
		{123_456_789, RegtestProfile.NetworkID, "1.23456789 tARMX"},
	}
	for _, c := range cases {
		if got := FormatAmountWithTicker(c.armoids, c.netID); got != c.want {
			t.Errorf("FormatAmountWithTicker(%d, %q) = %q, want %q", c.armoids, c.netID, got, c.want)
		}
	}
}

// Ticker is display-only: it must not change the consensus network identity.
func TestTickerDoesNotChangeConsensusIdentity(t *testing.T) {
	if TestnetProfile.NetworkID != "ARMX-TESTNET-1" {
		t.Fatalf("testnet network ID changed: %s", TestnetProfile.NetworkID)
	}
	if MainnetProfile.NetworkID != "ARMX-MAINNET-1" {
		t.Fatalf("mainnet network ID changed: %s", MainnetProfile.NetworkID)
	}
	if Bech32HRP != "armx" {
		t.Fatalf("address HRP changed: %s", Bech32HRP)
	}
}

// Mainnet cannot be selected yet (SetNetwork rejects it), so mainnet mapping is
// covered by TestTickerForNetworkID; this test checks the active-profile path.
func TestActiveTickerFollowsSelectedNetwork(t *testing.T) {
	if err := SetNetwork("testnet"); err != nil && !strings.Contains(err.Error(), "already initialized") {
		t.Fatal(err)
	}
	if got := ActiveTicker(); got != "tARMX" {
		t.Fatalf("testnet ticker = %q, want tARMX", got)
	}
	if line := NetworkWarningLine(); !strings.Contains(line, "ALPHA TESTNET") {
		t.Fatalf("testnet warning line = %q", line)
	}
}
