package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
	"github.com/armaxcoincore/armax-coin/wallet"
)

func TestGUI_HandleSendAndFeeEstimateConcurrentZeroize(t *testing.T) {
	origRPCURL := rpcURL
	origAuthReq := startupAuthRequired.Load()
	origAuthed := startupAuthenticated.Load()

	unlockedMu.Lock()
	origActiveW := activeWallet
	origActiveAddr := activeAddress
	origActiveID := activeWalletID
	origMap := unlockedWallets
	unlockedWallets = make(map[string]*wallet.Wallet)
	unlockedMu.Unlock()

	defer func() {
		rpcURL = origRPCURL
		startupAuthRequired.Store(origAuthReq)
		startupAuthenticated.Store(origAuthed)
		unlockedMu.Lock()
		activeWallet = origActiveW
		activeAddress = origActiveAddr
		activeWalletID = origActiveID
		unlockedWallets = origMap
		unlockedMu.Unlock()
	}()

	recip, err := wallet.NewWallet()
	if err != nil {
		t.Fatalf("NewWallet recipient failed: %v", err)
	}
	defer recip.Zeroize()

	seedWallet, err := wallet.NewWallet()
	if err != nil {
		t.Fatalf("NewWallet sender failed: %v", err)
	}
	defer seedWallet.Zeroize()

	// Verify fee estimation matches identically with a public-only Wallet snapshot (nil PrivateKey).
	fullEst := ComputeGUIFeeEstimateAtHeight(seedWallet, recip.Address, core.CoinUnit, 0, core.GetActiveNetwork().NetworkID, 1)
	pubOnlyEst := ComputeGUIFeeEstimateAtHeight(
		&wallet.Wallet{Address: seedWallet.Address, PublicKey: seedWallet.PublicKey},
		recip.Address,
		core.CoinUnit,
		0,
		core.GetActiveNetwork().NetworkID,
		1,
	)
	if fullEst != pubOnlyEst {
		t.Fatalf("public-only fee estimate differed from full wallet: got %+v, want %+v", pubOnlyEst, fullEst)
	}

	var acceptedTxs atomic.Int32
	var invalidSigs atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Network-ID", core.GetActiveNetwork().NetworkID)
		switch r.URL.Path {
		case "/stats":
			_, _ = w.Write([]byte(`{"height":10,"blocks":11,"network_id":"` + core.GetActiveNetwork().NetworkID + `"}`))
		case "/balance":
			_, _ = w.Write([]byte(`{"balance":5000000000,"confirmed_balance":5000000000,"pending_balance":5000000000,"immature_balance":0,"spendable_balance":5000000000,"next_nonce":1}`))
		case "/tx/new":
			var tx core.Transaction
			if err := json.NewDecoder(r.Body).Decode(&tx); err != nil || !tx.Verify() {
				invalidSigs.Add(1)
				http.Error(w, "invalid tx", http.StatusBadRequest)
				return
			}
			acceptedTxs.Add(1)
			_, _ = w.Write([]byte(`{"status":"accepted","tx_hash":"` + tx.HashHex() + `"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	rpcURL = srv.URL
	startupAuthRequired.Store(false)
	startupAuthenticated.Store(true)

	const wid = "concurrent-race-wallet"
	installFresh := func() {
		w, err := wallet.NewWallet()
		if err != nil {
			t.Errorf("NewWallet failed: %v", err)
			return
		}
		unlockedMu.Lock()
		activeWalletID = wid
		activeAddress = w.Address
		activeWallet = w
		unlockedWallets[wid] = w
		unlockedMu.Unlock()
	}
	installFresh()

	payload, _ := json.Marshal(map[string]string{
		"to":     recip.Address,
		"amount": "1.0",
	})

	var wg sync.WaitGroup
	stop := make(chan struct{})

	// Goroutine 1: repeatedly zeroize and re-install unlocked wallets (simulating idle auto-lock / lock toggle).
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			zeroizeAllUnlockedWallets()
			installFresh()
		}
		close(stop)
	}()

	// Goroutine 2: hammer handleFeeEstimate concurrently.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			req := httptest.NewRequest(http.MethodGet, "/api/fee-estimate?to="+recip.Address+"&amount=1.0", nil)
			rec := httptest.NewRecorder()
			handleFeeEstimate(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("handleFeeEstimate returned HTTP %d: %s", rec.Code, rec.Body.String())
				return
			}
		}
	}()

	// Goroutines 3 & 4: hammer handleSend concurrently using the cached unlocked wallet.
	for worker := 0; worker < 2; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				req := httptest.NewRequest(http.MethodPost, "/api/send", bytes.NewReader(payload))
				rec := httptest.NewRecorder()
				handleSend(rec, req)
				if rec.Code != http.StatusOK && rec.Code != http.StatusUnauthorized {
					t.Errorf("handleSend unexpected HTTP %d: %s", rec.Code, rec.Body.String())
					return
				}
			}
		}()
	}

	wg.Wait()
	zeroizeAllUnlockedWallets()

	if invalidSigs.Load() != 0 {
		t.Fatalf("expected 0 invalid signatures during concurrent zeroize, got %d", invalidSigs.Load())
	}
}

func TestGUI_WebUIUsesDelegatedDataAttributesInsteadOfDynamicInlineHandlers(t *testing.T) {
	// No dynamic JS string concatenation may construct inline HTML event handler attributes.
	dynamicInlineRe := regexp.MustCompile(`on[a-z]+="[^"]*\+`)
	for _, match := range dynamicInlineRe.FindAllString(webUIHTML, -1) {
		// Allow static expression like setTxPage(currentTxPage+1) with no quote concatenation.
		if !strings.Contains(match, "'") {
			continue
		}
		t.Fatalf("found dynamic inline event handler concatenation in webUIHTML: %s", match)
	}

	forbiddenInlineCalls := []string{
		`onclick="selectWallet1Click(`,
		`onclick="renameManagedWallet(`,
		`onclick="showTxDetailsByHash(`,
		`onclick="useContactForSend(`,
		`onclick="deleteContact(`,
	}
	for _, bad := range forbiddenInlineCalls {
		if strings.Contains(webUIHTML, bad) {
			t.Fatalf("webUIHTML still contains dynamic inline handler %q", bad)
		}
	}

	requiredDelegated := []string{
		`data-action="select-wallet"`,
		`data-action="rename-wallet"`,
		`data-wallet-label="`,
		`data-tx-hash="`,
		`data-action="use-contact"`,
		`data-contact-address="`,
		`data-action="delete-contact"`,
		`bindDelegatedEventHandlers()`,
	}
	for _, want := range requiredDelegated {
		if !strings.Contains(webUIHTML, want) {
			t.Fatalf("webUIHTML missing expected delegated handler markup %q", want)
		}
	}
}

func TestGUI_WalletsListRedactsFilePath(t *testing.T) {
	dir := t.TempDir()
	wm := wallet.NewWalletManagerForDir(dir)
	entry, w, _, err := wm.Create("Primary 'Quote' Wallet", "StrongTestPass!2026")
	if err != nil {
		t.Fatalf("Create wallet: %v", err)
	}
	defer w.Zeroize()

	walletMgrMu.Lock()
	origMgr := walletMgr
	walletMgr = wm
	walletMgrMu.Unlock()

	unlockedMu.Lock()
	origActiveW := activeWallet
	origActiveAddr := activeAddress
	origActiveID := activeWalletID
	origMap := unlockedWallets
	unlockedWallets = map[string]*wallet.Wallet{entry.ID: w}
	activeWalletID = entry.ID
	activeAddress = entry.Address
	activeWallet = w
	unlockedMu.Unlock()

	defer func() {
		walletMgrMu.Lock()
		walletMgr = origMgr
		walletMgrMu.Unlock()
		unlockedMu.Lock()
		activeWallet = origActiveW
		activeAddress = origActiveAddr
		activeWalletID = origActiveID
		unlockedWallets = origMap
		unlockedMu.Unlock()
	}()

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18088/api/wallets", nil)
	rec := httptest.NewRecorder()
	handleWalletsList(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/wallets returned HTTP %d: %s", rec.Code, rec.Body.String())
	}

	var resp struct {
		Wallets []struct {
			ID       string `json:"id"`
			FilePath string `json:"file_path"`
		} `json:"wallets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode /api/wallets: %v", err)
	}
	if len(resp.Wallets) != 1 {
		t.Fatalf("expected 1 wallet, got %d", len(resp.Wallets))
	}
	gotPath := resp.Wallets[0].FilePath
	wantPath := RedactLocalPaths(entry.FilePath)
	if gotPath != wantPath {
		t.Fatalf("/api/wallets file_path not redacted: got %q, want %q", gotPath, wantPath)
	}
	if strings.Contains(strings.ToLower(gotPath), `\users\`) && !strings.Contains(gotPath, "[redacted-user]") {
		t.Fatalf("/api/wallets leaked Windows username in file_path: %q", gotPath)
	}
	if strings.Contains(gotPath, "/home/") && !strings.Contains(gotPath, "[redacted-user]") {
		t.Fatalf("/api/wallets leaked Unix username in file_path: %q", gotPath)
	}
}

func TestGUI_AddressBookValidatesAddressesAndBoundsReads(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARMX_DATA_DIR", dir)
	t.Chdir(dir)

	validWallet, err := wallet.NewWallet()
	if err != nil {
		t.Fatalf("NewWallet: %v", err)
	}
	defer validWallet.Zeroize()

	// 1. Reject crafted / invalid addresses.
	badPayload, _ := json.Marshal([]map[string]string{
		{"name": "Crafted", "address": "armx1invalid');alert(1);//", "date_added": "2026-12-27"},
	})
	reqBad := httptest.NewRequest(http.MethodPost, "/api/addressbook", bytes.NewReader(badPayload))
	recBad := httptest.NewRecorder()
	handleAddressBook(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected HTTP 400 for invalid contact address, got %d (%s)", recBad.Code, recBad.Body.String())
	}

	// 2. Reject empty contact name.
	emptyNamePayload, _ := json.Marshal([]map[string]string{
		{"name": "   ", "address": validWallet.Address, "date_added": "2026-12-27"},
	})
	reqEmpty := httptest.NewRequest(http.MethodPost, "/api/addressbook", bytes.NewReader(emptyNamePayload))
	recEmpty := httptest.NewRecorder()
	handleAddressBook(recEmpty, reqEmpty)
	if recEmpty.Code != http.StatusBadRequest {
		t.Fatalf("expected HTTP 400 for empty contact name, got %d (%s)", recEmpty.Code, recEmpty.Body.String())
	}

	// 3. Accept valid contact with quotes/backslashes in name and read it back.
	goodPayload, _ := json.Marshal([]map[string]string{
		{"name": `Alice's "Cold" \ Vault`, "address": validWallet.Address, "date_added": "2026-12-27"},
	})
	reqGood := httptest.NewRequest(http.MethodPost, "/api/addressbook", bytes.NewReader(goodPayload))
	recGood := httptest.NewRecorder()
	handleAddressBook(recGood, reqGood)
	if recGood.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200 for valid contact, got %d (%s)", recGood.Code, recGood.Body.String())
	}

	reqGet := httptest.NewRequest(http.MethodGet, "/api/addressbook", nil)
	recGet := httptest.NewRecorder()
	handleAddressBook(recGet, reqGet)
	if recGet.Code != http.StatusOK {
		t.Fatalf("GET /api/addressbook returned HTTP %d", recGet.Code)
	}
	var loaded []struct {
		Name    string `json:"name"`
		Address string `json:"address"`
	}
	if err := json.Unmarshal(recGet.Body.Bytes(), &loaded); err != nil {
		t.Fatalf("decode GET /api/addressbook: %v", err)
	}
	if len(loaded) != 1 || loaded[0].Address != validWallet.Address || loaded[0].Name != `Alice's "Cold" \ Vault` {
		t.Fatalf("unexpected loaded contacts: %+v", loaded)
	}

	// 4. Oversized addressbook.json (> 1 MiB) is ignored safely rather than read unboundedly.
	bookPath := findAddressBookPath()
	oversized := bytes.Repeat([]byte(" "), (1<<20)+128)
	if err := os.WriteFile(bookPath, oversized, 0600); err != nil {
		t.Fatalf("write oversized addressbook: %v", err)
	}
	reqBig := httptest.NewRequest(http.MethodGet, "/api/addressbook", nil)
	recBig := httptest.NewRecorder()
	handleAddressBook(recBig, reqBig)
	if recBig.Code != http.StatusOK {
		t.Fatalf("GET oversized /api/addressbook returned HTTP %d", recBig.Code)
	}
	var bigLoaded []map[string]string
	if err := json.Unmarshal(recBig.Body.Bytes(), &bigLoaded); err != nil || len(bigLoaded) != 0 {
		t.Fatalf("expected empty slice for oversized addressbook, got %q (err=%v)", recBig.Body.String(), err)
	}
	if _, err := os.Stat(filepath.Clean(bookPath)); err != nil {
		t.Fatalf("expected oversized file path %s to exist: %v", bookPath, err)
	}
}
