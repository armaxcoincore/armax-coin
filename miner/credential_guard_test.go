package main

import (
	"errors"
	"net/http"
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
	"github.com/armaxcoincore/armax-coin/internal/rpcauth"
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

	if _, err := fetchBlockTemplate(client, remote, "minekey", "", ""); !errors.Is(err, rpcauth.ErrCleartextCredentials) {
		t.Fatalf("fetchBlockTemplate with mine key: err = %v, want ErrCleartextCredentials", err)
	}
	if _, err := fetchBlockTemplate(client, remote, "", "user", "pass"); !errors.Is(err, rpcauth.ErrCleartextCredentials) {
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
