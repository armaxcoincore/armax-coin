package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
	"github.com/armaxcoincore/armax-coin/internal/rpcauth"
	"github.com/armaxcoincore/armax-coin/wallet"
)

// failIfDialed is a transport that fails the test when any request reaches the network layer,
// proving that a refused request is stopped before credentials could leave the process.
type failIfDialed struct{ t *testing.T }

func (f failIfDialed) RoundTrip(*http.Request) (*http.Response, error) {
	f.t.Helper()
	f.t.Fatal("request reached the transport; credentials were not guarded")
	return nil, errors.New("unreachable")
}

func TestMinerRequests_RefuseCleartextRemoteCredentials(t *testing.T) {
	client := &http.Client{Transport: failIfDialed{t}}
	const remote = "http://203.0.113.9:19333"

	if _, err := fetchBlockTemplate(t.Context(), client, remote, "minekey", "", ""); !errors.Is(err, rpcauth.ErrCleartextCredentials) {
		t.Fatalf("fetchBlockTemplate with mine key: err = %v, want ErrCleartextCredentials", err)
	}
	if _, err := fetchBlockTemplate(t.Context(), client, remote, "", "user", "pass"); !errors.Is(err, rpcauth.ErrCleartextCredentials) {
		t.Fatalf("fetchBlockTemplate with basic auth: err = %v, want ErrCleartextCredentials", err)
	}
	if _, err := submitSolvedBlock(client, remote, core.Block{Index: 1}, "minekey", "", ""); !errors.Is(err, rpcauth.ErrCleartextCredentials) {
		t.Fatalf("submitSolvedBlock with mine key: err = %v, want ErrCleartextCredentials", err)
	}
	if _, err := submitSolvedBlock(client, remote, core.Block{Index: 1}, "", "user", "pass"); !errors.Is(err, rpcauth.ErrCleartextCredentials) {
		t.Fatalf("submitSolvedBlock with basic auth: err = %v, want ErrCleartextCredentials", err)
	}
}

func TestGuardDaemonCredentials(t *testing.T) {
	const (
		local     = "http://127.0.0.1:19333"
		remoteHTP = "http://203.0.113.9:19333"
		remoteTLS = "https://node.example.com:19333"
	)
	tests := []struct {
		name         string
		daemons      []string
		cookie       bool
		key, usr, pw string
		wantErr      bool
		wantUsr      string
		wantPw       string
	}{
		{"cookie kept for loopback", []string{local}, true, "", "cookie-user", "cookie-pass", false, "cookie-user", "cookie-pass"},
		{"cookie dropped for remote http", []string{remoteHTP}, true, "", "cookie-user", "cookie-pass", false, "", ""},
		{"cookie dropped for remote https", []string{remoteTLS}, true, "", "cookie-user", "cookie-pass", false, "", ""},
		{"cookie dropped when any daemon is remote", []string{local, remoteHTP}, true, "", "cookie-user", "cookie-pass", false, "", ""},
		{"explicit key refused for remote http", []string{remoteHTP}, false, "minekey", "", "", true, "", ""},
		{"explicit basic auth refused for remote http", []string{remoteHTP}, false, "", "u", "p", true, "u", "p"},
		{"explicit key allowed for remote https", []string{remoteTLS}, false, "minekey", "", "", false, "", ""},
		{"explicit basic auth allowed for remote https", []string{remoteTLS}, false, "", "u", "p", false, "u", "p"},
		{"mixed daemons refuse explicit secrets", []string{local, remoteHTP}, false, "minekey", "", "", true, "", ""},
		{"no secrets toward remote http", []string{remoteHTP}, false, "", "", "", false, "", ""},
		{"explicit secrets toward loopback", []string{local}, false, "minekey", "u", "p", false, "u", "p"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cookie, key, usr, pw := tc.cookie, tc.key, tc.usr, tc.pw
			err := guardDaemonCredentials(tc.daemons, &cookie, &key, &usr, &pw)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantErr {
				if !errors.Is(err, rpcauth.ErrCleartextCredentials) {
					t.Fatalf("err = %v, want ErrCleartextCredentials", err)
				}
				return
			}
			if usr != tc.wantUsr || pw != tc.wantPw {
				t.Fatalf("credentials = %q/%q, want %q/%q", usr, pw, tc.wantUsr, tc.wantPw)
			}
		})
	}
}

func TestResolveMinerCredentials_StratumNeverUsesCookieOrRPCEnv(t *testing.T) {
	dir := t.TempDir()
	cookieFile := filepath.Join(dir, "armax.cookie")
	const cookieSecret = "deadbeefcafebabe0123456789abcdef0123456789abcdef0123456789abcdef"
	if err := os.WriteFile(cookieFile, []byte("__cookie__:"+cookieSecret+"\n"), 0600); err != nil {
		t.Fatalf("write cookie: %v", err)
	}

	t.Setenv("ARMX_RPC_USER", "env-rpc-user")
	t.Setenv("ARMX_RPC_PASSWORD", "env-rpc-secret")
	t.Setenv("ARMX_MINE_KEY", "env-mine-key")

	// Stratum mode without explicit -user/-pass must not inherit RPC env vars or local cookie.
	creds := resolveMinerCredentials(
		true,
		"", false,
		"", false,
		"", false,
		"", false,
		"", false,
		[]string{cookieFile},
	)
	if creds.cookieAutoLoaded {
		t.Fatal("cookieAutoLoaded must be false in Stratum mode")
	}
	if creds.stratumUser != "" || creds.stratumPass != "" {
		t.Fatalf("stratum credentials leaked RPC state: user=%q pass=%q", creds.stratumUser, creds.stratumPass)
	}

	// End-to-end check against a mock Stratum server: authorize must receive "x", never cookie/env secret.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	authPassCh := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		for i := 0; i < 2; i++ {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			var msg StratumMessage
			if err := json.Unmarshal([]byte(line), &msg); err != nil {
				return
			}
			switch msg.Method {
			case stratumRPCMethod("subscribe"):
				_, _ = conn.Write([]byte(`{"id":1,"result":[null,"00000001"],"error":null}` + "\n"))
			case stratumRPCMethod("authorize"):
				if len(msg.Params) >= 2 {
					if pw, ok := msg.Params[1].(string); ok {
						authPassCh <- pw
					}
				}
				_, _ = conn.Write([]byte(`{"id":2,"result":true,"error":null}` + "\n"))
			}
		}
	}()

	if err := testStratumPoolConnection(ln.Addr().String(), "armx1testaddr", "w1", creds.stratumPass); err != nil {
		t.Fatalf("testStratumPoolConnection: %v", err)
	}
	gotPass := <-authPassCh
	if gotPass != "x" {
		t.Fatalf("mining.authorize password = %q, want %q", gotPass, "x")
	}

	// Explicit -user / -pass in Stratum mode is forwarded, while -rpcpassword is not.
	explicitCreds := resolveMinerCredentials(
		true,
		"", false,
		"worker-addr", true,
		"pool-pass", true,
		"", false,
		"rpc-only-pass", true,
		[]string{cookieFile},
	)
	if explicitCreds.stratumUser != "worker-addr" || explicitCreds.stratumPass != "pool-pass" {
		t.Fatalf("explicit stratum creds = %q/%q, want worker-addr/pool-pass", explicitCreds.stratumUser, explicitCreds.stratumPass)
	}

	// Solo mode (non-Stratum) without explicit RPC credentials auto-loads the local cookie.
	t.Setenv("ARMX_RPC_USER", "")
	t.Setenv("ARMX_RPC_PASSWORD", "")
	t.Setenv("ARMX_MINE_KEY", "")
	soloCreds := resolveMinerCredentials(
		false,
		"", false,
		"", false,
		"", false,
		"", false,
		"", false,
		[]string{cookieFile},
	)
	if !soloCreds.cookieAutoLoaded || soloCreds.rpcUser != "__cookie__" || soloCreds.rpcPass != cookieSecret {
		t.Fatalf("solo cookie autoload failed: %+v", soloCreds)
	}
}

func TestGuardLocalMainnetEndpoints(t *testing.T) {
	if err := guardLocalMainnetEndpoints(false, []string{"https://node.example.com:19332"}, []string{"stratum+ssl://pool.example.com:3334"}); err != nil {
		t.Fatalf("non-local-mainnet must allow remote endpoints: %v", err)
	}
	if err := guardLocalMainnetEndpoints(true, []string{"http://127.0.0.1:19332", "https://[::1]:19332"}, []string{"stratum+ssl://127.0.0.1:3334", "localhost:3333"}); err != nil {
		t.Fatalf("local-mainnet must allow loopback endpoints: %v", err)
	}
	if err := guardLocalMainnetEndpoints(true, []string{"https://node.example.com:19332"}, nil); err == nil {
		t.Fatal("local-mainnet must reject remote daemon")
	}
	if err := guardLocalMainnetEndpoints(true, []string{"http://127.0.0.1:19332"}, []string{"stratum+tcp://pool.example.com:3333"}); err == nil {
		t.Fatal("local-mainnet must reject remote stratum pool")
	}
	if err := guardLocalMainnetEndpoints(true, []string{"http://127.0.0.1:19332"}, []string{"stratum+ssl://203.0.113.9:3334"}); err == nil {
		t.Fatal("local-mainnet must reject remote TLS stratum pool")
	}
}

func TestReadBoundedCookieFile(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "valid.cookie")
	if err := os.WriteFile(validPath, []byte("__cookie__:secret123\n"), 0600); err != nil {
		t.Fatalf("write valid cookie: %v", err)
	}
	u, p, ok := readBoundedCookieFile(validPath)
	if !ok || u != "__cookie__" || p != "secret123" {
		t.Fatalf("readBoundedCookieFile(valid) = (%q, %q, %v)", u, p, ok)
	}

	oversizedPath := filepath.Join(dir, "oversized.cookie")
	oversized := append([]byte("__cookie__:"), bytes.Repeat([]byte("a"), maxCookieFileBytes+10)...)
	if err := os.WriteFile(oversizedPath, oversized, 0600); err != nil {
		t.Fatalf("write oversized cookie: %v", err)
	}
	if _, _, ok := readBoundedCookieFile(oversizedPath); ok {
		t.Fatal("readBoundedCookieFile must reject files exceeding maxCookieFileBytes")
	}
}

func TestLoadMinerAddressFromKeystore(t *testing.T) {
	core.LockNetworkForTesting(t)
	if err := core.SetNetwork("testnet"); err != nil {
		t.Fatalf("SetNetwork(testnet): %v", err)
	}

	dir := t.TempDir()
	w, err := wallet.NewWallet()
	if err != nil {
		t.Fatalf("NewWallet: %v", err)
	}
	defer w.Zeroize()

	validPath := filepath.Join(dir, "valid_wallet.json")
	if err := wallet.EncryptAndSaveKeystore(w, "StrongTestPassphrase!123", validPath); err != nil {
		t.Fatalf("EncryptAndSaveKeystore: %v", err)
	}

	addr, err := loadMinerAddressFromKeystore(validPath)
	if err != nil || addr != w.Address {
		t.Fatalf("loadMinerAddressFromKeystore(valid) = (%q, %v), want %q", addr, err, w.Address)
	}

	raw, err := os.ReadFile(validPath)
	if err != nil {
		t.Fatalf("read valid keystore: %v", err)
	}
	var ks wallet.KeystoreFile
	if err := json.Unmarshal(raw, &ks); err != nil {
		t.Fatalf("unmarshal valid keystore: %v", err)
	}

	// Missing public_key on V2 must be rejected.
	noPub := ks
	noPub.PublicKey = ""
	noPubPath := filepath.Join(dir, "nopub.json")
	b, _ := json.Marshal(noPub)
	_ = os.WriteFile(noPubPath, b, 0600)
	if _, err := loadMinerAddressFromKeystore(noPubPath); err == nil {
		t.Fatal("expected rejection for V2 keystore without public_key")
	}

	// Cross-network keystore must be rejected.
	foreign := ks
	foreign.Network = core.MainnetProfile.NetworkID
	foreignPath := filepath.Join(dir, "foreign.json")
	b, _ = json.Marshal(foreign)
	_ = os.WriteFile(foreignPath, b, 0600)
	if _, err := loadMinerAddressFromKeystore(foreignPath); err == nil || !strings.Contains(err.Error(), "network") {
		t.Fatalf("expected network mismatch error, got %v", err)
	}

	// Tampered address (valid testnet address but not derived from PublicKey) must be rejected.
	w2, err := wallet.NewWallet()
	if err != nil {
		t.Fatalf("NewWallet 2: %v", err)
	}
	defer w2.Zeroize()
	tampered := ks
	tampered.Address = w2.Address
	tamperedPath := filepath.Join(dir, "tampered.json")
	b, _ = json.Marshal(tampered)
	_ = os.WriteFile(tamperedPath, b, 0600)
	if _, err := loadMinerAddressFromKeystore(tamperedPath); err == nil {
		t.Fatal("expected rejection for mismatched address and public_key")
	}

	// Oversized keystore must be rejected.
	oversizedPath := filepath.Join(dir, "oversized.json")
	if err := os.WriteFile(oversizedPath, bytes.Repeat([]byte(" "), wallet.MaxKeystoreFileSize+64), 0600); err != nil {
		t.Fatalf("write oversized keystore: %v", err)
	}
	if _, err := loadMinerAddressFromKeystore(oversizedPath); err == nil {
		t.Fatal("expected rejection for oversized keystore file")
	}
}
