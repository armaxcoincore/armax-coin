package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
	"github.com/armaxcoincore/armax-coin/wallet"
)

func buildArmwalletForTest(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "armwallet")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build armwallet: %v\n%s", err, out)
	}
	return bin
}

func makeValidTestKeystore(t *testing.T) (*wallet.Wallet, string) {
	t.Helper()
	w, err := wallet.NewWallet()
	if err != nil {
		t.Fatalf("NewWallet: %v", err)
	}
	t.Cleanup(w.Zeroize)
	ksPath := filepath.Join(t.TempDir(), "wallet.json")
	if err := wallet.EncryptAndSaveKeystore(w, "ArmwalletTestPass#2026", ksPath); err != nil {
		t.Fatalf("EncryptAndSaveKeystore: %v", err)
	}
	return w, ksPath
}

func TestArmwalletRPC_StatusNetworkIDAndSizeGuards(t *testing.T) {
	w, ksPath := makeValidTestKeystore(t)

	cases := []struct {
		name      string
		status    int
		netHeader string
		body      string
		wantErr   string
	}{
		{"http 401", http.StatusUnauthorized, core.NetworkID(), `{"error":"unauthorized"}`, "HTTP 401"},
		{"http 500", http.StatusInternalServerError, core.NetworkID(), `{"error":"internal error"}`, "HTTP 500"},
		{"missing X-Network-ID", http.StatusOK, "", `{"address":"` + w.Address + `","balance":0}`, "X-Network-ID"},
		{"wrong X-Network-ID", http.StatusOK, "ARMX-MAINNET-1", `{"address":"` + w.Address + `","balance":0}`, "network mismatch"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if tc.netHeader != "" {
					rw.Header().Set("X-Network-ID", tc.netHeader)
				}
				rw.WriteHeader(tc.status)
				_, _ = rw.Write([]byte(tc.body))
			}))
			defer srv.Close()

			if err := checkBalanceErr(w.Address, srv.URL, http.Get); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("checkBalanceErr(%s) = %v, want %q", tc.name, err, tc.wantErr)
			}
			if err := showTransactionErr(strings.Repeat("a", 64), srv.URL, http.Get); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("showTransactionErr(%s) = %v, want %q", tc.name, err, tc.wantErr)
			}
			if err := rescanWalletErr(ksPath, srv.URL, http.Get); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("rescanWalletErr(%s) = %v, want %q", tc.name, err, tc.wantErr)
			}
			if err := showMempoolErr(srv.URL, http.Get); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("showMempoolErr(%s) = %v, want %q", tc.name, err, tc.wantErr)
			}
		})
	}

	// Oversized response body is rejected by fetchDaemonJSON.
	bigSrv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("X-Network-ID", core.NetworkID())
		_, _ = rw.Write(bytes.Repeat([]byte("a"), 256))
	}))
	defer bigSrv.Close()
	if _, err := fetchDaemonJSON(bigSrv.URL, 64, http.Get); err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
		t.Fatalf("expected oversized response rejection, got: %v", err)
	}

	// End-to-end CLI exit code check: HTTP 401/500 and wrong X-Network-ID must exit non-zero
	// and never print a fake zero balance.
	bin := buildArmwalletForTest(t)
	cliCases := []struct {
		name      string
		status    int
		netHeader string
	}{
		{"cli_401", http.StatusUnauthorized, core.NetworkID()},
		{"cli_500", http.StatusInternalServerError, core.NetworkID()},
		{"cli_wrong_net", http.StatusOK, "ARMX-MAINNET-1"},
		{"cli_missing_net", http.StatusOK, ""},
	}
	for _, tc := range cliCases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if tc.netHeader != "" {
					rw.Header().Set("X-Network-ID", tc.netHeader)
				}
				rw.WriteHeader(tc.status)
				_, _ = rw.Write([]byte(`{"error":"denied"}`))
			}))
			defer srv.Close()

			cmd := exec.Command(bin, "-network", "testnet", "-balance", w.Address, "-daemon", srv.URL)
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("%s exited 0 unexpectedly:\n%s", tc.name, out)
			}
			if strings.Contains(string(out), "Confirmed Balance") || strings.Contains(string(out), "0.00000000") {
				t.Fatalf("%s printed fake zero balance on failure:\n%s", tc.name, out)
			}
		})
	}
}

func TestArmwalletRescan_PagedTraversalAndNonAdvancingGuard(t *testing.T) {
	w, ksPath := makeValidTestKeystore(t)
	recipient := wallet.MustNewWallet()
	defer recipient.Zeroize()

	var pagesServed atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/history" || r.URL.Query().Get("format") != "paged" {
			t.Errorf("expected paged /history request, got %s", r.URL.String())
		}
		rw.Header().Set("X-Network-ID", core.NetworkID())
		cursor := r.URL.Query().Get("cursor_height")
		pagesServed.Add(1)
		switch cursor {
		case "":
			_, _ = fmt.Fprintf(rw, `{"records":[{"block_index":4500,"timestamp":1700000200,"status":"confirmed","tx":{"sender":"SYSTEM","recipient":%q,"amount":6000000000,"fee":0,"nonce":1}}],"chain_height":5000,"scanned_from":5000,"scanned_to":3001,"next_cursor_height":3000,"has_more":true}`, w.Address)
		case "3000":
			_, _ = fmt.Fprintf(rw, `{"records":[{"block_index":1500,"timestamp":1700000100,"status":"confirmed","tx":{"sender":%q,"recipient":%q,"amount":250000000,"fee":1000,"nonce":1}}],"chain_height":5000,"scanned_from":3000,"scanned_to":1001,"next_cursor_height":1000,"has_more":true}`, w.Address, recipient.Address)
		case "1000":
			_, _ = fmt.Fprintf(rw, `{"records":[{"block_index":50,"timestamp":1700000000,"status":"confirmed","tx":{"sender":"SYSTEM","recipient":%q,"amount":500000000,"fee":0,"nonce":2}}],"chain_height":5000,"scanned_from":1000,"scanned_to":0,"next_cursor_height":-1,"has_more":false}`, w.Address)
		default:
			t.Errorf("unexpected cursor_height %q", cursor)
		}
	}))
	defer srv.Close()

	var err error
	out := captureStdout(t, func() {
		err = rescanWalletErr(ksPath, srv.URL, http.Get)
	})
	if err != nil {
		t.Fatalf("rescanWalletErr paged failed: %v", err)
	}
	if pagesServed.Load() != 3 {
		t.Fatalf("expected 3 paged requests, got %d", pagesServed.Load())
	}
	for _, want := range []string{"(3 txs found)", "60.00000000 tARMX", "2.50000000 tARMX", "5.00000000 tARMX"} {
		if !strings.Contains(out, want) {
			t.Fatalf("paged rescan output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "non-paged /history") {
		t.Fatalf("unexpected non-paged warning on paged response:\n%s", out)
	}

	// Non-advancing cursor stops cleanly with a warning rather than looping forever.
	stuckSrv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("X-Network-ID", core.NetworkID())
		_, _ = rw.Write([]byte(`{"records":[],"chain_height":5000,"scanned_from":5000,"scanned_to":3000,"next_cursor_height":3000,"has_more":true}`))
	}))
	defer stuckSrv.Close()

	stuckOut := captureStdout(t, func() {
		err = rescanWalletErr(ksPath, stuckSrv.URL, http.Get)
	})
	if err != nil {
		t.Fatalf("rescanWalletErr on stuck cursor returned error: %v", err)
	}
	if !strings.Contains(stuckOut, "non-advancing cursor") {
		t.Fatalf("expected non-advancing cursor warning, got:\n%s", stuckOut)
	}
}

func TestArmwalletValidateKeystoreMetadata_FailClosed(t *testing.T) {
	w, ksPath := makeValidTestKeystore(t)
	raw, err := os.ReadFile(ksPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var validKS wallet.KeystoreFile
	if err := json.Unmarshal(raw, &validKS); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if err := validateKeystoreMetadata(&validKS); err != nil {
		t.Fatalf("valid keystore rejected: %v", err)
	}

	// Re-encode the same payload with Mainnet HRP to construct a valid foreign-network address.
	payloadHex, err := core.AddressToHex(w.Address)
	if err != nil {
		t.Fatalf("AddressToHex: %v", err)
	}
	payload, _ := hex.DecodeString(payloadHex)
	mainnetAddr, err := core.Bech32Encode(core.MainnetAddressHRP, payload)
	if err != nil {
		t.Fatalf("Bech32Encode mainnet: %v", err)
	}

	other := wallet.MustNewWallet()
	defer other.Zeroize()

	cases := []struct {
		name   string
		mutate func(*wallet.KeystoreFile)
	}{
		{"v2 missing public key", func(ks *wallet.KeystoreFile) { ks.PublicKey = "" }},
		{"v2 missing network", func(ks *wallet.KeystoreFile) { ks.Network = "" }},
		{"contradictory network tag", func(ks *wallet.KeystoreFile) { ks.Network = "ARMX-MAINNET-1" }},
		{"foreign network address", func(ks *wallet.KeystoreFile) { ks.Address = mainnetAddr; ks.Network = "ARMX-MAINNET-1" }},
		{"invalid address", func(ks *wallet.KeystoreFile) { ks.Address = "not-a-bech32-address" }},
		{"mismatched public key", func(ks *wallet.KeystoreFile) { ks.PublicKey = other.PublicKey }},
		{"v1 encrypted missing public key", func(ks *wallet.KeystoreFile) {
			ks.Version = wallet.KeystoreVersionV1
			ks.Network = ""
			ks.PublicKey = ""
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ks := validKS
			tc.mutate(&ks)
			if err := validateKeystoreMetadata(&ks); err == nil {
				t.Fatalf("validateKeystoreMetadata accepted %s", tc.name)
			}
		})
	}
}

func TestArmwalletBackup_RefusesOverwriteAndSameFile(t *testing.T) {
	_, ksPath := makeValidTestKeystore(t)
	origBytes, err := os.ReadFile(ksPath)
	if err != nil {
		t.Fatalf("ReadFile source: %v", err)
	}

	dir := t.TempDir()
	destPath := filepath.Join(dir, "backup.json")

	// 1. Fresh backup succeeds.
	if err := backupWalletErr(ksPath, destPath, false); err != nil {
		t.Fatalf("initial backup failed: %v", err)
	}
	backedBytes, err := os.ReadFile(destPath)
	if err != nil || !bytes.Equal(backedBytes, origBytes) {
		t.Fatalf("backup content mismatch (err=%v)", err)
	}

	// 2. Existing destination refused without -force, preserving existing file content.
	sentinel := []byte("EXISTING_BACKUP_DO_NOT_OVERWRITE")
	if err := os.WriteFile(destPath, sentinel, 0600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}
	if err := backupWalletErr(ksPath, destPath, false); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected existing destination refusal without -force, got: %v", err)
	}
	afterRefusal, _ := os.ReadFile(destPath)
	if !bytes.Equal(afterRefusal, sentinel) {
		t.Fatal("existing backup file was overwritten despite refusal")
	}

	// 3. Existing destination allowed when force=true.
	if err := backupWalletErr(ksPath, destPath, true); err != nil {
		t.Fatalf("backup with force=true failed: %v", err)
	}
	afterForce, _ := os.ReadFile(destPath)
	if !bytes.Equal(afterForce, origBytes) {
		t.Fatal("forced backup did not write source keystore bytes")
	}

	// 4. Same-file backup refused even when force=true (direct and via cleaned relative alias).
	if err := backupWalletErr(ksPath, ksPath, true); err == nil || !strings.Contains(err.Error(), "onto itself") {
		t.Fatalf("expected same-file backup refusal, got: %v", err)
	}
	aliasPath := filepath.Join(filepath.Dir(ksPath), ".", filepath.Base(ksPath))
	if err := backupWalletErr(ksPath, aliasPath, true); err == nil || !strings.Contains(err.Error(), "onto itself") {
		t.Fatalf("expected alias same-file backup refusal, got: %v", err)
	}
	stillOrig, _ := os.ReadFile(ksPath)
	if !bytes.Equal(stillOrig, origBytes) {
		t.Fatal("source keystore altered by same-file backup refusal")
	}
}

func TestArmwalletLocalMainnet_RefusesNonLoopbackDaemon(t *testing.T) {
	for _, bad := range []string{
		"https://mainnet.example.com:9333",
		"http://203.0.113.10:9333",
		"https://192.168.1.20:9333",
	} {
		if err := validateDaemonURLForMode(bad, true); err == nil || !strings.Contains(err.Error(), "non-loopback") {
			t.Fatalf("validateDaemonURLForMode(%q, true) = %v, want non-loopback refusal", bad, err)
		}
	}
	for _, good := range []string{
		"http://127.0.0.1:9333",
		"https://127.0.0.1:9333",
		"http://localhost:9333",
		"http://[::1]:9333",
	} {
		if err := validateDaemonURLForMode(good, true); err != nil {
			t.Fatalf("validateDaemonURLForMode(%q, true) unexpected error: %v", good, err)
		}
	}

	// End-to-end CLI checks for both top-level armwallet and multisig broadcast.
	bin := buildArmwalletForTest(t)
	cmd := exec.Command(bin, "-local-mainnet", "-mempool", "-daemon", "https://mainnet.example.com:9333")
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "non-loopback") {
		t.Fatalf("armwallet -local-mainnet allowed remote daemon (err=%v):\n%s", err, out)
	}

	cmdMS := exec.Command(bin, "multisig", "broadcast", "-local-mainnet", "-daemon", "https://mainnet.example.com:9333", "-in", filepath.Join(t.TempDir(), "tx.json"))
	outMS, errMS := cmdMS.CombinedOutput()
	if errMS == nil || !strings.Contains(string(outMS), "non-loopback") {
		t.Fatalf("armwallet multisig broadcast -local-mainnet allowed remote daemon (err=%v):\n%s", errMS, outMS)
	}
}

func TestArmwalletFormatting_ExactPrecisionAboveFloat53(t *testing.T) {
	w, ksPath := makeValidTestKeystore(t)
	// 90,071,992.54740993 = 2^53 + 1 Armoids (float64 rounds this to .54740992)
	// 125,999,999.99999999 = MaxSupply - 1 Armoid (float64 rounds this to 126000000.00000000)
	const exactHigh int64 = 9007199254740993
	const nearMax int64 = 12599999999999999

	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("X-Network-ID", core.NetworkID())
		switch r.URL.Path {
		case "/balance":
			_, _ = fmt.Fprintf(rw, `{"address":%q,"balance":%d,"pending_balance":%d,"nonce":1,"pending_nonce":1,"next_nonce":2}`,
				w.Address, nearMax, exactHigh)
		case "/tx":
			_, _ = fmt.Fprintf(rw, `{"status":"confirmed","block_index":10,"block_hash":"00","confirmations":5,"timestamp":1700000000,"tx":{"sender":"SYSTEM","recipient":%q,"amount":%d,"fee":%d,"nonce":1}}`,
				w.Address, nearMax, exactHigh)
		case "/history":
			_, _ = fmt.Fprintf(rw, `{"records":[{"block_index":10,"timestamp":1700000000,"status":"confirmed","tx":{"sender":"SYSTEM","recipient":%q,"amount":%d,"fee":0,"nonce":1}}],"chain_height":10,"scanned_from":10,"scanned_to":0,"next_cursor_height":-1,"has_more":false}`,
				w.Address, exactHigh)
		}
	}))
	defer srv.Close()

	balOut := captureStdout(t, func() {
		if err := checkBalanceErr(w.Address, srv.URL, http.Get); err != nil {
			t.Errorf("checkBalanceErr: %v", err)
		}
	})
	if !strings.Contains(balOut, "125999999.99999999 tARMX") || !strings.Contains(balOut, "90071992.54740993 tARMX") {
		t.Fatalf("checkBalance lost precision above 2^53:\n%s", balOut)
	}

	txOut := captureStdout(t, func() {
		if err := showTransactionErr(strings.Repeat("b", 64), srv.URL, http.Get); err != nil {
			t.Errorf("showTransactionErr: %v", err)
		}
	})
	if !strings.Contains(txOut, "125999999.99999999 tARMX") || !strings.Contains(txOut, "90071992.54740993 tARMX") {
		t.Fatalf("showTransaction lost precision above 2^53:\n%s", txOut)
	}

	rescanOut := captureStdout(t, func() {
		if err := rescanWalletErr(ksPath, srv.URL, http.Get); err != nil {
			t.Errorf("rescanWalletErr: %v", err)
		}
	})
	if !strings.Contains(rescanOut, "90071992.54740993 tARMX") {
		t.Fatalf("rescanWallet lost precision above 2^53:\n%s", rescanOut)
	}
}
