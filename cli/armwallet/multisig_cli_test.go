//go:build testhooks

package main

import (
	"bytes"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
	"github.com/armaxcoincore/armax-coin/core/pqsig"
	"github.com/armaxcoincore/armax-coin/wallet"
)

const multisigCLIPass = "DisposableMultisigCLI#2026"

func runMultisigForTest(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := runMultisig(args, multisigEnv{
		stdout:     &out,
		stderr:     &errOut,
		stdin:      strings.NewReader(stdin),
		passphrase: func() (string, error) { return multisigCLIPass, nil },
	})
	return code, out.String(), errOut.String()
}

// TestMultisigCLI_AirGappedFlow drives pubkey -> create -> propose -> sign x2 -> combine ->
// broadcast on Regtest, and checks the broadcast refuses a daemon that does not report the
// active network.
func TestMultisigCLI_AirGappedFlow(t *testing.T) {
	core.LockNetworkForTesting(t)
	core.SetNetworkForTesting(true)
	t.Cleanup(func() { core.SetNetworkForTesting(false) })
	t.Cleanup(func() { _ = core.SetNetwork("testnet") })
	if err := core.SetNetwork("regtest"); err != nil {
		t.Fatalf("SetNetwork(regtest): %v", err)
	}
	dir := t.TempDir()
	net := []string{"-network", "regtest"}
	with := func(sub string, extra ...string) []string {
		return append(append([]string{sub}, net...), extra...)
	}

	var pubArgs []string
	keystores := make([]string, 3)
	for i := range keystores {
		w := wallet.MustNewWallet()
		keystores[i] = filepath.Join(dir, "cosigner"+string(rune('1'+i))+".json")
		if err := wallet.EncryptAndSaveKeystore(w, multisigCLIPass, keystores[i]); err != nil {
			t.Fatalf("EncryptAndSaveKeystore: %v", err)
		}
		w.Zeroize()
		code, out, errOut := runMultisigForTest(t, "", with("pubkey", "-wallet", keystores[i])...)
		if code != 0 {
			t.Fatalf("pubkey exit %d: %s", code, errOut)
		}
		pubArgs = append(pubArgs, "-pubkey", strings.TrimSpace(out))
	}

	descPath := filepath.Join(dir, "treasury.descriptor.json")
	if code, _, errOut := runMultisigForTest(t, "", with("create", append([]string{"-m", "2", "-out", descPath}, pubArgs...)...)...); code != 0 {
		t.Fatalf("create exit %d: %s", code, errOut)
	}
	if code, _, _ := runMultisigForTest(t, "", with("create", append([]string{"-m", "1", "-out", filepath.Join(dir, "x.json")}, pubArgs...)...)...); code == 0 {
		t.Fatalf("1-of-3 descriptor accepted")
	}

	recipient := wallet.MustNewWallet()
	defer recipient.Zeroize()
	spendPath := filepath.Join(dir, "spend.json")
	if code, out, errOut := runMultisigForTest(t, "", with("propose", "-descriptor", descPath, "-to", recipient.Address, "-amount", "2.5", "-nonce", "1", "-out", spendPath)...); code != 0 {
		t.Fatalf("propose exit %d: %s", code, errOut)
	} else if !strings.Contains(out, "(REGTEST)") || !strings.Contains(out, "amount=2.50000000 tARMX") {
		t.Fatalf("proposed spend summary lacks the network badge or ticker: %s", out)
	}

	signed1 := filepath.Join(dir, "spend.s1.json")
	signed3 := filepath.Join(dir, "spend.s3.json")
	if code, _, _ := runMultisigForTest(t, "no\n", with("sign", "-in", spendPath, "-wallet", keystores[0], "-out", signed1)...); code == 0 {
		t.Fatalf("sign proceeded without confirmation")
	}
	if code, out, errOut := runMultisigForTest(t, "sign\n", with("sign", "-in", spendPath, "-wallet", keystores[0], "-out", signed1)...); code != 0 || !strings.Contains(out, "REGTEST") {
		t.Fatalf("sign 1 exit %d: %s / %s", code, out, errOut)
	}
	if code, _, errOut := runMultisigForTest(t, "", with("sign", "-in", spendPath, "-wallet", keystores[2], "-out", signed3, "-yes")...); code != 0 {
		t.Fatalf("sign 3 exit %d: %s", code, errOut)
	}

	finalPath := filepath.Join(dir, "final.json")
	if code, _, _ := runMultisigForTest(t, "", with("combine", "-in", signed1, "-out", finalPath)...); code == 0 {
		t.Fatalf("combine succeeded with one share")
	}
	if code, _, errOut := runMultisigForTest(t, "", with("combine", "-in", signed1, "-in", signed3, "-out", finalPath)...); code != 0 {
		t.Fatalf("combine exit %d: %s", code, errOut)
	}

	var posted atomic.Int32
	daemon := func(reportNetwork bool) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if reportNetwork {
				w.Header().Set("X-Network-ID", core.NetworkID())
			}
			if r.Method == http.MethodPost && r.URL.Path == "/tx/new" {
				body, _ := io.ReadAll(r.Body)
				if strings.Contains(string(body), `"sig_alg":2`) {
					posted.Add(1)
				}
			}
			_, _ = w.Write([]byte(`{}`))
		}))
	}

	silent := daemon(false)
	defer silent.Close()
	if code, _, errOut := runMultisigForTest(t, "", with("broadcast", "-in", finalPath, "-daemon", silent.URL)...); code == 0 || !strings.Contains(errOut, "X-Network-ID") {
		t.Fatalf("broadcast to a daemon without X-Network-ID: exit %d %s", code, errOut)
	}
	if posted.Load() != 0 {
		t.Fatalf("transaction posted to a daemon that did not report its network")
	}

	// RPC credentials are never sent over cleartext http:// to a non-loopback daemon; the
	// refusal happens before any connection is attempted.
	if code, _, errOut := runMultisigForTest(t, "", with("broadcast", "-in", finalPath, "-daemon", "http://203.0.113.9:19333", "-rpcuser", "u", "-rpcpassword", "p")...); code == 0 || !strings.Contains(errOut, "refusing to send RPC credentials") {
		t.Fatalf("broadcast with credentials to a cleartext remote daemon: exit %d %s", code, errOut)
	}

	good := daemon(true)
	defer good.Close()
	if code, out, errOut := runMultisigForTest(t, "", with("broadcast", "-in", finalPath, "-daemon", good.URL)...); code != 0 {
		t.Fatalf("broadcast exit %d: %s", code, errOut)
	} else if !strings.Contains(out, "on REGTEST: 2.50000000 tARMX to "+recipient.Address) {
		t.Fatalf("broadcast summary lacks the network badge or ticker: %s", out)
	}
	if posted.Load() != 1 {
		t.Fatalf("expected one multisig transaction posted, got %d", posted.Load())
	}

	// The same files are refused on another network before signing.
	if code, _, errOut := runMultisigForTest(t, "", "sign", "-network", "testnet", "-in", spendPath, "-wallet", keystores[1], "-out", filepath.Join(dir, "x.json"), "-yes"); code == 0 || !strings.Contains(errOut, "belongs to network ARMX-REGTEST-1") {
		t.Fatalf("regtest spend file signed on testnet: exit %d %s", code, errOut)
	}
}

// TestMultisigCLI_SignValidationDescriptorAndHardening checks that armwallet multisig validates
// spend files before printing Summary()/prompt, enforces -descriptor matching, rejects non-positive
// -fee on propose, handles poisoned shares in combine, warns on -rpcpassword, and rejects trailing JSON.
func TestMultisigCLI_SignValidationDescriptorAndHardening(t *testing.T) {
	core.LockNetworkForTesting(t)
	core.SetNetworkForTesting(true)
	t.Cleanup(func() { core.SetNetworkForTesting(false) })
	t.Cleanup(func() { _ = core.SetNetwork("testnet") })
	if err := core.SetNetwork("regtest"); err != nil {
		t.Fatalf("SetNetwork(regtest): %v", err)
	}

	dir := t.TempDir()
	net := []string{"-network", "regtest"}
	with := func(sub string, extra ...string) []string {
		return append(append([]string{sub}, net...), extra...)
	}

	keystores := make([]string, 4)
	pubHexes := make([]string, 4)
	for i := range keystores {
		w := wallet.MustNewWallet()
		keystores[i] = filepath.Join(dir, "cosigner"+string(rune('1'+i))+".json")
		if err := wallet.EncryptAndSaveKeystore(w, multisigCLIPass, keystores[i]); err != nil {
			t.Fatalf("EncryptAndSaveKeystore: %v", err)
		}
		w.Zeroize()
		code, out, errOut := runMultisigForTest(t, "", with("pubkey", "-wallet", keystores[i])...)
		if code != 0 {
			t.Fatalf("pubkey exit %d: %s", code, errOut)
		}
		pubHexes[i] = strings.TrimSpace(out)
	}

	descAPath := filepath.Join(dir, "descA.json")
	descBPath := filepath.Join(dir, "descB.json")
	code, createOut, errOut := runMultisigForTest(t, "", with("create", "-m", "2", "-out", descAPath,
		"-pubkey", pubHexes[0], "-pubkey", pubHexes[1], "-pubkey", pubHexes[2])...)
	if code != 0 {
		t.Fatalf("create A exit %d: %s", code, errOut)
	}
	if code, _, errOut := runMultisigForTest(t, "", with("create", "-m", "2", "-out", descBPath,
		"-pubkey", pubHexes[0], "-pubkey", pubHexes[1], "-pubkey", pubHexes[3])...); code != 0 {
		t.Fatalf("create B exit %d: %s", code, errOut)
	}

	var dfA wallet.MultisigDescriptorFile
	if err := wallet.ReadMultisigJSON(descAPath, &dfA); err != nil {
		t.Fatalf("ReadMultisigJSON descA: %v", err)
	}
	fpA, err := dfA.Fingerprint()
	if err != nil {
		t.Fatalf("Fingerprint A: %v", err)
	}
	if !strings.Contains(createOut, "desc="+fpA[:16]) {
		t.Fatalf("create output missing descriptor fingerprint: %s", createOut)
	}

	recipient := wallet.MustNewWallet()
	defer recipient.Zeroize()

	// Explicit -fee <= 0 is rejected by propose.
	for _, badFee := range []string{"0", "0.00000000", "-1"} {
		if code, _, _ := runMultisigForTest(t, "", with("propose", "-descriptor", descAPath,
			"-to", recipient.Address, "-amount", "1.0", "-fee", badFee, "-nonce", "1", "-out", filepath.Join(dir, "badfee.json"))...); code == 0 {
			t.Fatalf("propose accepted -fee %s", badFee)
		}
	}

	spendPath := filepath.Join(dir, "spend.json")
	code, proposeOut, errOut := runMultisigForTest(t, "", with("propose", "-descriptor", descAPath,
		"-to", recipient.Address, "-amount", "1.5", "-nonce", "1", "-out", spendPath)...)
	if code != 0 {
		t.Fatalf("propose exit %d: %s", code, errOut)
	}
	if !strings.Contains(proposeOut, "quorum=2-of-3") || !strings.Contains(proposeOut, "desc="+fpA[:16]) {
		t.Fatalf("propose summary missing quorum or descriptor fingerprint: %s", proposeOut)
	}

	// Craft tampered spend files (HTLC type, uppercase SenderPub, self-transfer) with matching tx_hash.
	var baseSpend wallet.MultisigSpendFile
	if err := wallet.ReadMultisigJSON(spendPath, &baseSpend); err != nil {
		t.Fatalf("ReadMultisigJSON spend: %v", err)
	}
	tamperCases := []struct {
		name   string
		mutate func(*wallet.MultisigSpendFile)
	}{
		{"htlc", func(s *wallet.MultisigSpendFile) { s.Tx.Type = "HTLC_LOCK" }},
		{"uppercase_pub", func(s *wallet.MultisigSpendFile) { s.Tx.SenderPub = strings.ToUpper(s.Tx.SenderPub) }},
		{"self_transfer", func(s *wallet.MultisigSpendFile) { s.Tx.Recipient = s.Tx.Sender }},
	}
	for _, tc := range tamperCases {
		bad := baseSpend
		tc.mutate(&bad)
		bad.TxHash = bad.Tx.HashHex()
		p := filepath.Join(dir, "tampered_"+tc.name+".json")
		if err := wallet.WriteMultisigJSON(p, &bad); err != nil {
			t.Fatalf("WriteMultisigJSON %s: %v", tc.name, err)
		}
		code, out, _ := runMultisigForTest(t, "sign\n", with("sign", "-in", p, "-wallet", keystores[0], "-out", filepath.Join(dir, "out_"+tc.name+".json"))...)
		if code == 0 {
			t.Fatalf("sign accepted tampered spend %s", tc.name)
		}
		if strings.Contains(out, "Review before signing") {
			t.Fatalf("sign printed Summary() before rejecting tampered spend %s: %s", tc.name, out)
		}
	}

	// Trailing JSON token in spend file rejected cleanly.
	rawSpend, err := os.ReadFile(spendPath)
	if err != nil {
		t.Fatalf("ReadFile spend: %v", err)
	}
	trailingPath := filepath.Join(dir, "trailing.json")
	if err := os.WriteFile(trailingPath, append(rawSpend, []byte(`{"extra":true}`)...), 0600); err != nil {
		t.Fatalf("WriteFile trailing: %v", err)
	}
	if code, out, _ := runMultisigForTest(t, "sign\n", with("sign", "-in", trailingPath, "-wallet", keystores[0], "-out", filepath.Join(dir, "out_trailing.json"))...); code == 0 || strings.Contains(out, "Review before signing") {
		t.Fatalf("sign accepted trailing JSON: code=%d out=%s", code, out)
	}

	// Mismatched -descriptor is rejected before printing Summary(), even when the cosigner key
	// belongs to both descriptors.
	code, mismatchOut, _ := runMultisigForTest(t, "sign\n", with("sign", "-in", spendPath, "-descriptor", descBPath,
		"-wallet", keystores[0], "-out", filepath.Join(dir, "mismatch.json"))...)
	if code == 0 {
		t.Fatal("sign accepted spend with mismatched -descriptor")
	}
	if strings.Contains(mismatchOut, "Review before signing") {
		t.Fatalf("sign printed Summary() before rejecting mismatched -descriptor: %s", mismatchOut)
	}

	// Matching -descriptor succeeds and prints quorum + descriptor fingerprint.
	signed1 := filepath.Join(dir, "signed1.json")
	signed3 := filepath.Join(dir, "signed3.json")
	code, signOut, errOut := runMultisigForTest(t, "sign\n", with("sign", "-in", spendPath, "-descriptor", descAPath,
		"-wallet", keystores[0], "-out", signed1)...)
	if code != 0 {
		t.Fatalf("sign 1 with matching -descriptor exit %d: %s", code, errOut)
	}
	if !strings.Contains(signOut, "quorum=2-of-3") || !strings.Contains(signOut, "desc="+fpA[:16]) {
		t.Fatalf("sign summary missing quorum or descriptor fingerprint: %s", signOut)
	}
	if code, _, errOut := runMultisigForTest(t, "", with("sign", "-in", spendPath, "-descriptor", descAPath,
		"-wallet", keystores[2], "-out", signed3, "-yes")...); code != 0 {
		t.Fatalf("sign 3 exit %d: %s", code, errOut)
	}

	// Poisoned first share for signer 0 followed by valid signed1 + signed3 combines cleanly.
	var s1 wallet.MultisigSpendFile
	if err := wallet.ReadMultisigJSON(signed1, &s1); err != nil {
		t.Fatalf("ReadMultisigJSON signed1: %v", err)
	}
	var idx0 string
	for k := range s1.PartialSignatures {
		idx0 = k
	}
	poisoned := baseSpend
	poisoned.PartialSignatures = map[string]string{
		idx0: hex.EncodeToString(make([]byte, pqsig.SignatureSize)),
	}
	poisonedPath := filepath.Join(dir, "poisoned.json")
	if err := wallet.WriteMultisigJSON(poisonedPath, &poisoned); err != nil {
		t.Fatalf("WriteMultisigJSON poisoned: %v", err)
	}
	finalPath := filepath.Join(dir, "final.json")
	if code, _, errOut := runMultisigForTest(t, "", with("combine", "-in", poisonedPath, "-in", signed1, "-in", signed3, "-out", finalPath)...); code != 0 {
		t.Fatalf("combine blocked by poisoned first share: exit %d %s", code, errOut)
	}

	// Explicit -rpcpassword emits a process-list warning on stderr.
	_, _, warnErr := runMultisigForTest(t, "", with("broadcast", "-in", finalPath,
		"-daemon", "http://203.0.113.9:19333", "-rpcuser", "u", "-rpcpassword", "secret")...)
	if !strings.Contains(warnErr, "ARMX_RPC_PASSWORD") {
		t.Fatalf("expected -rpcpassword warning on stderr, got: %s", warnErr)
	}
}
