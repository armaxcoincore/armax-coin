package main

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/armaxcoincore/armax-coin/internal/rpcauth"
)

func TestResolveDaemonURL(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no args uses the default port", nil, "http://127.0.0.1:19333"},
		{"ipv4 host:port", []string{"10.1.2.3:29333"}, "http://10.1.2.3:29333"},
		{"ipv6 literal in brackets", []string{"[::1]:19333"}, "http://[::1]:19333"},
		{"https url", []string{"https://node.example.com:19333"}, "https://node.example.com:19333"},
		{"http url keeps loopback", []string{"http://127.0.0.1:19333"}, "http://127.0.0.1:19333"},
		{"url credentials are ignored", []string{"https://user:secret@node.example.com:19333"}, "http://127.0.0.1:19333"},
		{"missing port is ignored", []string{"localhost:"}, "http://127.0.0.1:19333"},
		{"plain words are ignored", []string{"status"}, "http://127.0.0.1:19333"},
		{"first valid argument wins", []string{"status", "10.1.2.3:29333", "10.9.9.9:1"}, "http://10.1.2.3:29333"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolveDaemonURL(tc.args, "19333"); got != tc.want {
				t.Fatalf("resolveDaemonURL(%v) = %q, want %q", tc.args, got, tc.want)
			}
		})
	}
}

// roundTripFunc adapts a function to http.RoundTripper.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestDaemonGet_RefusesCleartextRemoteCredentials checks the query commands: credentials are
// refused over http:// to a non-loopback daemon before the transport is reached, are attached
// for a loopback daemon, and credential-free queries to a remote daemon still work.
func TestDaemonGet_RefusesCleartextRemoteCredentials(t *testing.T) {
	refusing := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("request reached the transport; credentials were not guarded")
		return nil, errors.New("unreachable")
	})}
	if _, err := daemonGet(refusing, "http://203.0.113.9:19333", "/stats", "user", "pass"); !errors.Is(err, rpcauth.ErrCleartextCredentials) {
		t.Fatalf("remote http with credentials: err = %v, want ErrCleartextCredentials", err)
	}

	// A credential-free query to a remote daemon is unaffected.
	var sawAuth bool
	open := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		_, _, sawAuth = r.BasicAuth()
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"ok":true}`)), Header: http.Header{}}, nil
	})}
	body, err := daemonGet(open, "http://203.0.113.9:19333", "/stats", "", "")
	if err != nil || string(body) != `{"ok":true}` || sawAuth {
		t.Fatalf("remote query without credentials: body=%q err=%v auth=%v", body, err, sawAuth)
	}

	// A loopback daemon receives the credentials over http://.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "user" || p != "pass" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte("authorized"))
	}))
	defer srv.Close()
	body, err = daemonGet(srv.Client(), srv.URL, "/stats", "user", "pass")
	if err != nil || string(body) != "authorized" {
		t.Fatalf("loopback query with credentials: body=%q err=%v", body, err)
	}
}
