//go:build testhooks

package node

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
)

// TestSubmitBlock_AcceptsFullBinaryBlock verifies that both submit routes accept a block that fills
// MaxBlockSize in its binary encoding, whose JSON is about twice that size, and that the request
// body stays bounded by MaxIncomingPacketSize.
func TestSubmitBlock_AcceptsFullBinaryBlock(t *testing.T) {
	core.LockNetworkForTesting(t)
	core.SetTargetOverrideForTesting(core.DifficultyToTarget(1))
	core.SetBlockBinarySizeActivationHeight(1)
	t.Setenv("ARMX_DATA_DIR", t.TempDir())

	bc, err := core.NewBlockchainWithStoragePath(1, filepath.Join(t.TempDir(), "submit.db"))
	if err != nil {
		t.Fatalf("init blockchain: %v", err)
	}
	t.Cleanup(func() { _ = bc.Close() })
	sender := newTestAccount(t, "submit_sender")
	recipient := newTestAccount(t, "submit_recipient")
	fundAccount(bc, sender.Address, 1_000_000*core.CoinUnit)

	block := createLargeBlock(t, bc, sender, recipient, 370)
	body, err := json.Marshal(block)
	if err != nil {
		t.Fatalf("marshal block: %v", err)
	}
	if size := block.BinarySize(); size > core.MaxBlockSize || size < core.MaxBlockSize*95/100 {
		t.Fatalf("test setup: binary block size %d is not close below the %d byte limit", size, core.MaxBlockSize)
	}
	if len(body) < core.MaxBlockSize*3/2 || len(body) >= MaxIncomingPacketSize {
		t.Fatalf("test setup: unexpected JSON block size %d", len(body))
	}

	const mineKey = "submit-mine-key-0123456789abcdef0"
	handler := NewRPCHandler(bc, nil, nil, &ServerConfig{RPCBind: "127.0.0.1", MineKey: mineKey, auth: &RPCAuthManager{lockout: newAuthLockoutTracker()}})
	submit := func(path string, body []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
		r.Host = "127.0.0.1:19333"
		r.RemoteAddr = "127.0.0.1:50000"
		r.Header.Set("X-Mine-Key", mineKey)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}

	if w := submit("/submitblock", body); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"accepted"`) {
		t.Fatalf("full block on /submitblock: got %d %s, want it accepted", w.Code, w.Body.String())
	}
	// The block is known now, so the other route must reach validation instead of failing to decode.
	if w := submit("/block/submit", body); !strings.Contains(w.Body.String(), `"status":"rejected"`) {
		t.Fatalf("full block on /block/submit: got %d %s, want a validation result", w.Code, w.Body.String())
	}
	if w := submit("/submitblock", paddedJSON(MaxIncomingPacketSize+1, `{}`)); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Invalid block JSON") {
		t.Fatalf("oversized body: got %d %s, want 400 Invalid block JSON", w.Code, w.Body.String())
	}
}

// TestRPCServer_RequiresTLS13 verifies that the RPC listener refuses TLS 1.2 clients and serves
// TLS 1.3 clients.
func TestRPCServer_RequiresTLS13(t *testing.T) {
	dir := t.TempDir()
	if _, err := loadOrGenerateNodeTLSCertificate(dir); err != nil {
		t.Fatalf("create a certificate: %v", err)
	}
	pemPath := GetNodeTLSCertPath(dir) // holds both the certificate and its key
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	server := newRPCHTTPServer(ln.Addr().String(), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	done := make(chan error, 1)
	go func() { done <- server.ServeTLS(ln, pemPath, pemPath) }()
	t.Cleanup(func() {
		_ = server.Close()
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("ServeTLS: %v", err)
		}
	})

	get := func(maxVersion uint16) error {
		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12, MaxVersion: maxVersion},
		}}
		defer client.CloseIdleConnections()
		resp, err := client.Get("https://" + ln.Addr().String() + "/")
		if err != nil {
			return err
		}
		return resp.Body.Close()
	}
	if err := get(tls.VersionTLS13); err != nil {
		t.Fatalf("TLS 1.3 client was refused: %v", err)
	}
	if err := get(tls.VersionTLS12); err == nil {
		t.Fatal("a TLS 1.2 client was served by the RPC listener")
	}
}

// TestRPCHost_WildcardBind verifies which Host headers a changing request may carry. A listener on
// every interface has no single configured host, so it accepts IP literals, and names only over TLS,
// where the certificate check of the browser already defeats DNS rebinding.
func TestRPCHost_WildcardBind(t *testing.T) {
	t.Setenv("ARMX_DATA_DIR", t.TempDir())
	bc, err := core.NewBlockchainWithStoragePath(1, filepath.Join(t.TempDir(), "host.db"))
	if err != nil {
		t.Fatalf("init blockchain: %v", err)
	}
	t.Cleanup(func() { _ = bc.Close() })

	cases := []struct {
		bind, host string
		overTLS    bool
		allowed    bool
	}{
		{bind: "0.0.0.0", host: "203.0.113.7:19333", overTLS: true, allowed: true},
		{bind: "0.0.0.0", host: "rpc.example.com:19333", overTLS: true, allowed: true},
		{bind: "0.0.0.0:19333", host: "203.0.113.7:19333", overTLS: true, allowed: true},
		{bind: "::", host: "[2001:db8::7]:19333", overTLS: true, allowed: true},
		{bind: ":19333", host: "203.0.113.7", overTLS: true, allowed: true},
		{bind: "0.0.0.0", host: "rpc.example.com:19333", allowed: false},
		{bind: "0.0.0.0", host: "localhost:19333", allowed: true},
		{bind: "127.0.0.1", host: "203.0.113.7:19333", allowed: false},
		{bind: "127.0.0.1", host: "rpc.example.com:19333", overTLS: true, allowed: false},
		{bind: "", host: "203.0.113.7:19333", allowed: false},
		{bind: "203.0.113.7", host: "203.0.113.7:19333", overTLS: true, allowed: true},
		{bind: "203.0.113.7", host: "203.0.113.8:19333", overTLS: true, allowed: false},
	}
	for _, tc := range cases {
		handler := NewRPCHandler(bc, nil, nil, &ServerConfig{RPCBind: tc.bind, auth: &RPCAuthManager{lockout: newAuthLockoutTracker()}})
		r := httptest.NewRequest(http.MethodPost, "/submitblock", strings.NewReader("{}"))
		r.Host = tc.host
		if tc.overTLS {
			r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		// Without credentials an accepted Host continues to the authentication check.
		want := http.StatusForbidden
		if tc.allowed {
			want = http.StatusUnauthorized
		}
		if w.Code != want {
			t.Errorf("bind %q, host %q, TLS %v: got %d, want %d", tc.bind, tc.host, tc.overTLS, w.Code, want)
		}
	}
}

// TestRPCHistory_PagedScanIsBoundedByTransactions verifies that a page of /history ends after a
// bounded number of examined transactions, and that following next_cursor_height still returns every
// record once.
func TestRPCHistory_PagedScanIsBoundedByTransactions(t *testing.T) {
	t.Setenv("ARMX_DATA_DIR", t.TempDir())
	bc, err := core.NewBlockchainWithStoragePath(1, filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatalf("init blockchain: %v", err)
	}
	t.Cleanup(func() { _ = bc.Close() })
	wallet := newTestAccount(t, "history_wallet").Address

	// Each block holds one record of the wallet behind many transactions of others.
	const blocks, txsPerBlock = 6, 40_000
	filler := make([]core.Transaction, txsPerBlock)
	for i := range filler {
		filler[i] = core.Transaction{Sender: "SYSTEM", Recipient: "SYSTEM"}
	}
	bc.Lock.Lock()
	for i := 1; i <= blocks; i++ {
		txs := append(append([]core.Transaction(nil), filler...), core.Transaction{Sender: "SYSTEM", Recipient: wallet, Amount: int64(i)})
		bc.Chain = append(bc.Chain, core.Block{Index: i, Hash: fmt.Sprintf("%064x", i), Transactions: txs})
	}
	bc.Lock.Unlock()
	handler := NewRPCHandler(bc, nil, nil, nil)

	seen := map[int]int{}
	cursor := ""
	pages := 0
	for {
		pages++
		if pages > 2*blocks {
			t.Fatal("paging did not end")
		}
		r := httptest.NewRequest(http.MethodGet, "/history?format=paged&batch_blocks=5000&limit=1000&address="+wallet+cursor, nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		var page struct {
			Records []struct {
				BlockIndex int `json:"block_index"`
			} `json:"records"`
			ScannedFrom int  `json:"scanned_from"`
			ScannedTo   int  `json:"scanned_to"`
			NextCursor  int  `json:"next_cursor_height"`
			HasMore     bool `json:"has_more"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
			t.Fatalf("page %d: %v", pages, err)
		}
		if n := page.ScannedFrom - page.ScannedTo + 1; n*txsPerBlock > 4*txsPerBlock {
			t.Fatalf("page %d examined %d blocks with %d transactions each", pages, n, txsPerBlock)
		}
		for _, rec := range page.Records {
			seen[rec.BlockIndex]++
		}
		if !page.HasMore {
			break
		}
		cursor = fmt.Sprintf("&cursor_height=%d", page.NextCursor)
	}
	for i := 1; i <= blocks; i++ {
		if seen[i] != 1 {
			t.Errorf("record of block %d returned %d times, want once", i, seen[i])
		}
	}
}
