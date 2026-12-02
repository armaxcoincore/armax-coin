package main

import (
	"net/http"
	"testing"
)

// TestSetLocalCookieAuth_OnlyForLoopback verifies that the local RPC cookie is attached to
// requests for the local daemon and never to a remote host, whether over http:// or https://.
func TestSetLocalCookieAuth_OnlyForLoopback(t *testing.T) {
	tests := []struct {
		name     string
		endpoint string
		user     string
		pass     string
		want     bool
	}{
		{"loopback v4", "http://127.0.0.1:19333/mine", "u", "p", true},
		{"loopback v6", "http://[::1]:19333/mine/stop", "u", "p", true},
		{"localhost", "http://localhost:19333/mine", "u", "p", true},
		{"remote http", "http://203.0.113.9:19333/mine", "u", "p", false},
		{"remote https is still not the local daemon", "https://node.example.com:19333/mine", "u", "p", false},
		{"lookalike host", "http://localhost.example.com:19333/mine", "u", "p", false},
		{"userinfo does not make host local", "http://127.0.0.1@203.0.113.9:19333/mine", "u", "p", false},
		{"missing cookie", "http://127.0.0.1:19333/mine", "", "", false},
		{"half a cookie", "http://127.0.0.1:19333/mine", "u", "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, tc.endpoint, nil)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			setLocalCookieAuth(req, tc.user, tc.pass)
			u, p, ok := req.BasicAuth()
			if ok != tc.want {
				t.Fatalf("auth attached = %v, want %v (user=%q)", ok, tc.want, u)
			}
			if tc.want && (u != tc.user || p != tc.pass) {
				t.Fatalf("credentials = %q/%q, want %q/%q", u, p, tc.user, tc.pass)
			}
		})
	}
}
