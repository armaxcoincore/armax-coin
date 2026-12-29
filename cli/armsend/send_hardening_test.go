package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/armaxcoincore/armax-coin/wallet"
)

func runArmsendWithEnvAndStdin(t *testing.T, extraEnv []string, stdin string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(armsendBinary(t), args...)
	cmd.Env = append(os.Environ(), extraEnv...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("run failed: %v", err)
		}
		code = ee.ExitCode()
	}
	return string(out), code
}

func TestArmsend_RejectsLowExplicitFeeNegativeFlagsAndSelfTransfer(t *testing.T) {
	tempDir := t.TempDir()
	walletPath := filepath.Join(tempDir, "sender.json")
	passphrase := "HardeningSendPass#2026"

	sender, err := wallet.NewWallet()
	if err != nil {
		t.Fatalf("NewWallet sender: %v", err)
	}
	defer sender.Zeroize()
	recipient, err := wallet.NewWallet()
	if err != nil {
		t.Fatalf("NewWallet recipient: %v", err)
	}
	defer recipient.Zeroize()
	if err := wallet.EncryptAndSaveKeystore(sender, passphrase, walletPath); err != nil {
		t.Fatalf("EncryptAndSaveKeystore: %v", err)
	}

	var balanceCalls atomic.Int32
	var broadcastCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Network-ID", "ARMX-TESTNET-1")
		switch r.URL.Path {
		case "/balance":
			balanceCalls.Add(1)
			_, _ = fmt.Fprintf(w, `{"address":%q,"balance":5000000000,"pending_balance":5000000000,"spendable_balance":5000000000,"nonce":0,"pending_nonce":0,"next_nonce":1}`, sender.Address)
		case "/tx/new":
			broadcastCalls.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"accepted"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	env := []string{"ARMX_WALLET_PASSPHRASE=" + passphrase}

	// 1. Negative -amount-armoids and -fee-armoids rejected before touching daemon.
	for _, tc := range []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"negative amount-armoids", []string{"-to", recipient.Address, "-amount-armoids", "-100", "-wallet", walletPath, "-daemon", srv.URL, "-yes"}, "must be greater than 0"},
		{"zero amount-armoids", []string{"-to", recipient.Address, "-amount-armoids", "0", "-wallet", walletPath, "-daemon", srv.URL, "-yes"}, "must be greater than 0"},
		{"negative fee-armoids", []string{"-to", recipient.Address, "-amount", "1.0", "-fee-armoids", "-1", "-wallet", walletPath, "-daemon", srv.URL, "-yes"}, "cannot be negative"},
		{"non-positive wait-timeout", []string{"-to", recipient.Address, "-amount", "1.0", "-wallet", walletPath, "-daemon", srv.URL, "-wait", "-wait-timeout", "-1s", "-yes"}, "wait-timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			balanceCalls.Store(0)
			broadcastCalls.Store(0)
			out, code := runArmsendWithEnv(t, env, tc.args...)
			if code == 0 || !strings.Contains(out, tc.wantErr) {
				t.Fatalf("%s: expected failure containing %q, got code=%d out=%s", tc.name, tc.wantErr, code, out)
			}
			if balanceCalls.Load() != 0 || broadcastCalls.Load() != 0 {
				t.Fatalf("%s made unexpected daemon calls: balance=%d broadcast=%d", tc.name, balanceCalls.Load(), broadcastCalls.Load())
			}
		})
	}

	// 2. Self-transfer rejected BEFORE passphrase prompt and BEFORE querying daemon.
	balanceCalls.Store(0)
	broadcastCalls.Store(0)
	out, code := runArmsendWithEnvAndStdin(t, []string{"ARMX_WALLET_PASSPHRASE="}, "",
		"-network", "testnet", "-daemon", srv.URL, "-wallet", walletPath,
		"-to", sender.Address, "-amount", "1.0", "-yes",
	)
	if code == 0 || !strings.Contains(out, "Refusing self-transfer") {
		t.Fatalf("expected self-transfer refusal before passphrase prompt, got code=%d out=%s", code, out)
	}
	if balanceCalls.Load() != 0 || broadcastCalls.Load() != 0 {
		t.Fatalf("self-transfer queried daemon: balance=%d broadcast=%d", balanceCalls.Load(), broadcastCalls.Load())
	}

	// 3. Explicit low -fee / -fee-armoids must be rejected (no silent fee upgrade, 0 broadcasts).
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"low decimal -fee", []string{"-network", "testnet", "-daemon", srv.URL, "-wallet", walletPath, "-to", recipient.Address, "-amount", "1.0", "-fee", "0.00001", "-yes"}},
		{"low -fee-armoids", []string{"-network", "testnet", "-daemon", srv.URL, "-wallet", walletPath, "-to", recipient.Address, "-amount", "1.0", "-fee-armoids", "1000", "-yes"}},
		{"explicit zero -fee-armoids", []string{"-network", "testnet", "-daemon", srv.URL, "-wallet", walletPath, "-to", recipient.Address, "-amount", "1.0", "-fee-armoids", "0", "-yes"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			broadcastCalls.Store(0)
			out, code := runArmsendWithEnv(t, env, tc.args...)
			if code == 0 || !strings.Contains(out, "below required minimum relay fee") {
				t.Fatalf("%s: expected low-fee refusal, got code=%d out=%s", tc.name, code, out)
			}
			if broadcastCalls.Load() != 0 {
				t.Fatalf("%s unexpectedly broadcast transaction", tc.name)
			}
		})
	}
}

func TestArmsend_ConfirmationDryRunNoSignAndExactJSON(t *testing.T) {
	tempDir := t.TempDir()
	walletPath := filepath.Join(tempDir, "sender.json")
	passphrase := "HardeningSendPass#2026"

	sender, err := wallet.NewWallet()
	if err != nil {
		t.Fatalf("NewWallet sender: %v", err)
	}
	defer sender.Zeroize()
	recipient, err := wallet.NewWallet()
	if err != nil {
		t.Fatalf("NewWallet recipient: %v", err)
	}
	defer recipient.Zeroize()
	if err := wallet.EncryptAndSaveKeystore(sender, passphrase, walletPath); err != nil {
		t.Fatalf("EncryptAndSaveKeystore: %v", err)
	}

	// 90,071,992.54740993 = 2^53 + 1 Armoids (float64 loses precision here).
	const highExactAmount int64 = 9007199254740993
	const ampleBalance int64 = 10000000000000000

	var broadcastCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Network-ID", "ARMX-TESTNET-1")
		switch r.URL.Path {
		case "/balance":
			_, _ = fmt.Fprintf(w, `{"address":%q,"balance":%d,"pending_balance":%d,"spendable_balance":%d,"nonce":0,"pending_nonce":0,"next_nonce":1}`,
				sender.Address, ampleBalance, ampleBalance, ampleBalance)
		case "/tx/new":
			broadcastCalls.Add(1)
			_, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"accepted"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// 1. -dry-run succeeds WITHOUT passphrase (never decrypts private key or calls Sign) and
	// outputs exact decimal strings + integer *_armoids in -json mode.
	out, code := runArmsendWithEnvAndStdin(t, []string{"ARMX_WALLET_PASSPHRASE=WRONG_PASSPHRASE_IGNORED"}, "",
		"-network", "testnet", "-daemon", srv.URL, "-wallet", walletPath,
		"-to", recipient.Address, "-amount-armoids", fmt.Sprintf("%d", highExactAmount),
		"-dry-run", "-json",
	)
	if code != 0 {
		t.Fatalf("-dry-run -json failed (code=%d): %s", code, out)
	}
	if broadcastCalls.Load() != 0 {
		t.Fatalf("-dry-run unexpectedly broadcast transaction")
	}
	var dryJSON struct {
		Status        string `json:"status"`
		DryRun        bool   `json:"dry_run"`
		Amount        string `json:"amount"`
		AmountArmoids int64  `json:"amount_armoids"`
		Fee           string `json:"fee"`
		FeeArmoids    int64  `json:"fee_armoids"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &dryJSON); err != nil {
		t.Fatalf("parse -dry-run -json failed: %v\nraw=%s", err, out)
	}
	if !dryJSON.DryRun || dryJSON.Amount != "90071992.54740993" || dryJSON.AmountArmoids != highExactAmount || dryJSON.Fee != "0.00011000" || dryJSON.FeeArmoids != 11000 {
		t.Fatalf("unexpected -dry-run -json payload: %+v", dryJSON)
	}

	// 2. Interactive confirmation cancelled without -yes aborts before broadcast.
	env := []string{"ARMX_WALLET_PASSPHRASE=" + passphrase}
	broadcastCalls.Store(0)
	out, code = runArmsendWithEnvAndStdin(t, env, "no\n",
		"-network", "testnet", "-daemon", srv.URL, "-wallet", walletPath,
		"-to", recipient.Address, "-amount", "1.0",
	)
	if code == 0 || !strings.Contains(out, "cancelled before signing") {
		t.Fatalf("expected cancellation when user declines prompt, got code=%d out=%s", code, out)
	}
	if broadcastCalls.Load() != 0 {
		t.Fatalf("cancelled transaction was broadcast")
	}

	// 3. Interactive confirmation accepted ("send\n") signs and broadcasts.
	broadcastCalls.Store(0)
	out, code = runArmsendWithEnvAndStdin(t, env, "send\n",
		"-network", "testnet", "-daemon", srv.URL, "-wallet", walletPath,
		"-to", recipient.Address, "-amount", "1.0",
	)
	if code != 0 || broadcastCalls.Load() != 1 {
		t.Fatalf("confirmed interactive send failed: code=%d broadcasts=%d out=%s", code, broadcastCalls.Load(), out)
	}

	// 4. -json broadcast mode preserves exact decimal strings above 2^53 without float64 rounding.
	broadcastCalls.Store(0)
	out, code = runArmsendWithEnvAndStdin(t, env, "",
		"-network", "testnet", "-daemon", srv.URL, "-wallet", walletPath,
		"-to", recipient.Address, "-amount-armoids", fmt.Sprintf("%d", highExactAmount),
		"-json",
	)
	if code != 0 || broadcastCalls.Load() != 1 {
		t.Fatalf("-json broadcast failed: code=%d broadcasts=%d out=%s", code, broadcastCalls.Load(), out)
	}
	var sendJSON struct {
		Status        string `json:"status"`
		Amount        string `json:"amount"`
		AmountArmoids int64  `json:"amount_armoids"`
		Fee           string `json:"fee"`
		FeeArmoids    int64  `json:"fee_armoids"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &sendJSON); err != nil {
		t.Fatalf("parse broadcast -json failed: %v\nraw=%s", err, out)
	}
	if sendJSON.Status != "broadcast_success" || sendJSON.Amount != "90071992.54740993" || sendJSON.AmountArmoids != highExactAmount {
		t.Fatalf("unexpected broadcast -json payload: %+v", sendJSON)
	}
}

func TestArmsend_WaitConfirmationTimeoutEvictionAndNetworkGuard(t *testing.T) {
	txHash := strings.Repeat("a", 64)

	// 1. Confirms cleanly on second poll.
	var polls atomic.Int32
	confirmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Network-ID", "ARMX-TESTNET-1")
		if polls.Add(1) == 1 {
			_, _ = w.Write([]byte(`{"status":"pending","confirmations":0}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"confirmed","block_index":42,"confirmations":1}`))
	}))
	defer confirmSrv.Close()
	if err := waitForConfirmation(txHash, confirmSrv.URL, "ARMX-TESTNET-1", 2*time.Second, 15*time.Millisecond, true, http.Get); err != nil {
		t.Fatalf("waitForConfirmation(confirm) failed: %v", err)
	}

	// 2. Exits cleanly on timeout when transaction stays pending.
	pendingSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Network-ID", "ARMX-TESTNET-1")
		_, _ = w.Write([]byte(`{"status":"pending","confirmations":0}`))
	}))
	defer pendingSrv.Close()
	if err := waitForConfirmation(txHash, pendingSrv.URL, "ARMX-TESTNET-1", 80*time.Millisecond, 15*time.Millisecond, true, http.Get); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected timeout error, got: %v", err)
	}

	// 3. Exits cleanly when transaction is evicted from mempool (HTTP 404).
	evictedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Network-ID", "ARMX-TESTNET-1")
		http.NotFound(w, r)
	}))
	defer evictedSrv.Close()
	if err := waitForConfirmation(txHash, evictedSrv.URL, "ARMX-TESTNET-1", 2*time.Second, 15*time.Millisecond, true, http.Get); err == nil || !strings.Contains(err.Error(), "evicted or dropped") {
		t.Fatalf("expected eviction error, got: %v", err)
	}

	// 4. Fails closed on missing or mismatched X-Network-ID during -wait.
	for _, tc := range []struct {
		name    string
		hdr     string
		wantErr string
	}{
		{"missing X-Network-ID", "", "did not report X-Network-ID"},
		{"wrong X-Network-ID", "ARMX-MAINNET-1", "network mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.hdr != "" {
					w.Header().Set("X-Network-ID", tc.hdr)
				}
				_, _ = w.Write([]byte(`{"status":"confirmed","block_index":1,"confirmations":1}`))
			}))
			defer srv.Close()
			if err := waitForConfirmation(txHash, srv.URL, "ARMX-TESTNET-1", 2*time.Second, 15*time.Millisecond, true, http.Get); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("%s: got %v, want %q", tc.name, err, tc.wantErr)
			}
		})
	}

	// 5. Rejects oversized /tx response during -wait.
	oversizedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Network-ID", "ARMX-TESTNET-1")
		_, _ = w.Write(bytes.Repeat([]byte(" "), maxWaitBodyBytes+64))
	}))
	defer oversizedSrv.Close()
	if err := waitForConfirmation(txHash, oversizedSrv.URL, "ARMX-TESTNET-1", 2*time.Second, 15*time.Millisecond, true, http.Get); err == nil || !strings.Contains(err.Error(), "exceeded maximum size") {
		t.Fatalf("expected oversized body rejection during -wait, got: %v", err)
	}
}

func TestArmsend_LocalMainnetRefusesNonLoopbackDaemon(t *testing.T) {
	for _, bad := range []string{
		"https://mainnet.example.com:9333",
		"http://203.0.113.9:9333",
	} {
		if err := validateDaemonURLForMode(bad, true); err == nil || !strings.Contains(err.Error(), "non-loopback") {
			t.Fatalf("validateDaemonURLForMode(%q, true) = %v, want non-loopback refusal", bad, err)
		}
	}
	for _, good := range []string{
		"http://127.0.0.1:9333",
		"http://localhost:9333",
		"http://[::1]:9333",
	} {
		if err := validateDaemonURLForMode(good, true); err != nil {
			t.Fatalf("validateDaemonURLForMode(%q, true) unexpected error: %v", good, err)
		}
	}

	out, code := runArmsend(t, "-local-mainnet", "-mempool", "-daemon", "https://mainnet.example.com:9333")
	if code == 0 || !strings.Contains(out, "non-loopback") {
		t.Fatalf("expected -local-mainnet to refuse remote daemon, got code=%d out=%s", code, out)
	}
}
