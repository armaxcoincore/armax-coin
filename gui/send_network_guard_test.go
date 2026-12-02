package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
	"github.com/armaxcoincore/armax-coin/wallet"
)

// TestHandleSend_RejectsCrossNetworkRecipient verifies the GUI refuses a recipient of another
// network (here a Mainnet ax1... address while running on Testnet) before contacting the node or
// signing, and names the network in the error.
func TestHandleSend_RejectsCrossNetworkRecipient(t *testing.T) {
	recip, err := wallet.NewWallet()
	if err != nil {
		t.Fatalf("NewWallet: %v", err)
	}
	defer recip.Zeroize()

	payloadHex, err := core.AddressToHex(recip.Address)
	if err != nil {
		t.Fatalf("AddressToHex: %v", err)
	}
	raw, _ := hex.DecodeString(payloadHex)
	mainnetAddr, err := core.Bech32Encode(core.MainnetAddressHRP, raw)
	if err != nil {
		t.Fatalf("Bech32Encode: %v", err)
	}

	body, _ := json.Marshal(map[string]string{"to": mainnetAddr, "amount": "1.0"})
	req := httptest.NewRequest(http.MethodPost, "/api/send", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	handleSend(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected HTTP 400 for cross-network recipient, got %d (%q)", rec.Code, rec.Body.String())
	}
	msg := rec.Body.String()
	if !strings.Contains(msg, "Rejected before signing") || !strings.Contains(msg, "ARMX-MAINNET-1") {
		t.Fatalf("expected network-specific rejection, got %q", msg)
	}
}

// TestWebUI_SendConfirmationShowsNetworkAndTicker verifies that the send flow asks for a
// confirmation naming the network and ticker before anything is signed or broadcast, and that the
// send-form badge is colored per network.
func TestWebUI_SendConfirmationShowsNetworkAndTicker(t *testing.T) {
	start := strings.Index(webUIHTML, "async function submitSendTransaction()")
	if start < 0 {
		t.Fatal("submitSendTransaction not found")
	}
	body := webUIHTML[start:]
	if end := strings.Index(body[1:], "\nasync function "); end > 0 {
		body = body[:end+1]
	}
	confirmAt := strings.Index(body, "window.confirm(sendConfirmationText(to, amount, fee))")
	sendAt := strings.Index(body, "fetch('/api/send'")
	if confirmAt < 0 || sendAt < 0 || confirmAt > sendAt {
		t.Fatalf("send confirmation must run before /api/send (confirm at %d, fetch at %d)", confirmAt, sendAt)
	}

	fnStart := strings.Index(webUIHTML, "function sendConfirmationText(")
	if fnStart < 0 {
		t.Fatal("sendConfirmationText not found")
	}
	fn := webUIHTML[fnStart:]
	fn = fn[:strings.Index(fn, "\n}\n")]
	for _, want := range []string{"ACTIVE_NETWORK_LABEL", "currentTicker", "'MAINNET'", "real economic value"} {
		if !strings.Contains(fn, want) {
			t.Fatalf("sendConfirmationText does not reference %s", want)
		}
	}

	if !strings.Contains(webUIHTML, "async function bootstrapApplication() {\n  applySendNetworkBadge();") {
		t.Fatal("bootstrapApplication must color the send network badge on start")
	}
	if !strings.Contains(webUIHTML, "ACTIVE_NETWORK_LABEL === 'MAINNET' ? 'danger' : 'warn'") {
		t.Fatal("send network badge must use a distinct style for Mainnet")
	}
}

// TestWebUI_AmountsUseIntegerArithmetic verifies that the UI formats and sums amounts with
// integer (BigInt) Armoid arithmetic, not floating-point division, so balances near MaxSupply and
// sums such as 0.1 + 0.2 are shown exactly.
func TestWebUI_AmountsUseIntegerArithmetic(t *testing.T) {
	jsFunc := func(name string) string {
		t.Helper()
		start := strings.Index(webUIHTML, "function "+name+"(")
		if start < 0 {
			t.Fatalf("%s not found", name)
		}
		body := webUIHTML[start:]
		return body[:strings.Index(body, "\n}\n")]
	}
	for _, name := range []string{"armoidsToDecimal", "parseArmxToArmoids", "formatArmx", "formatNum", "setSendMax", "updateSendPreview"} {
		body := jsFunc(name)
		for _, banned := range []string{"parseFloat(", "/ 1e8", "/ 100000000)", ".toFixed("} {
			if strings.Contains(body, banned) {
				t.Fatalf("%s still uses floating-point amount math (%q)", name, banned)
			}
		}
	}
	if !strings.Contains(jsFunc("armoidsToDecimal"), "100000000n") || !strings.Contains(jsFunc("parseArmxToArmoids"), `\d{1,8}`) {
		t.Fatal("amount helpers must use BigInt Armoids and accept at most 8 decimals")
	}
}

// TestWebUI_AddressPrefixPlaceholders verifies the served UI no longer hardcodes the Testnet prefix
// and that every placeholder token is substituted by the page handler.
func TestWebUI_AddressPrefixPlaceholders(t *testing.T) {
	if strings.Contains(webUIHTML, `placeholder="armx1...`) {
		t.Fatalf("web UI still hardcodes the armx1 address placeholder")
	}
	for _, token := range []string{"{{ADDR_PREFIX}}", "{{NETWORK_LABEL}}"} {
		if !strings.Contains(webUIHTML, token) {
			t.Fatalf("web UI is missing %s", token)
		}
	}
}
