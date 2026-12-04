package core

import "strings"

// Display tickers. These are presentation-only labels and are never hashed or
// signed, so changing them does not affect consensus, addresses, or genesis.
const (
	MainnetTicker = "ARMX"
	TestnetTicker = "tARMX"
)

// TickerForNetworkID returns the display ticker for a network ID or alias.
// Only the mainnet network uses ARMX; every other network uses tARMX so that
// test coins are never mistaken for mainnet coins. Aliases resolve the same way
// as NetworkBadgeForNetworkID, so a badge and its ticker always agree.
func TickerForNetworkID(netID string) string {
	if p, ok := ProfileForNetworkID(netID); ok && p.NetworkID == MainnetProfile.NetworkID {
		return MainnetTicker
	}
	return TestnetTicker
}

// ActiveTicker returns the display ticker for the currently selected network profile.
func ActiveTicker() string {
	return TickerForNetworkID(GetActiveNetwork().NetworkID)
}

// NetworkBadgeForNetworkID returns the upper-case network label (MAINNET, TESTNET, REGTEST,
// SOAK) shown next to amounts in send confirmations, so a user can tell at a glance which
// network a payment goes to. An unknown network ID is labeled UNKNOWN rather than guessed.
func NetworkBadgeForNetworkID(netID string) string {
	if p, ok := ProfileForNetworkID(netID); ok && p.Name != "" {
		return strings.ToUpper(p.Name)
	}
	return "UNKNOWN"
}

// ActiveNetworkBadge returns the network badge for the currently selected network profile.
func ActiveNetworkBadge() string {
	return NetworkBadgeForNetworkID(GetActiveNetwork().NetworkID)
}

// FormatAmountWithTicker formats an Armoid amount as an exact 8-decimal value followed by the
// ticker of netID, for example "2.50000000 tARMX".
func FormatAmountWithTicker(armoids int64, netID string) string {
	return FormatArmxDecimal(armoids) + " " + TickerForNetworkID(netID)
}

// NetworkWarningLine returns the banner warning that matches the active network.
func NetworkWarningLine() string {
	if ActiveTicker() == MainnetTicker {
		return "WARNING  ARMAXCOIN MAINNET - transactions use real economic value. Verify addresses and amounts."
	}
	return "WARNING  ARMAX ALPHA TESTNET - experimental testnet; no current market value (planned mainnet migration terms TBA)"
}
