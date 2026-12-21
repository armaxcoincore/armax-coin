package rpcauth

import (
	"errors"
	"net/http"
	"testing"
)

func newReq(t *testing.T, endpoint string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		t.Fatalf("NewRequest(%q): %v", endpoint, err)
	}
	return req
}

func TestIsLoopbackHost(t *testing.T) {
	for host, want := range map[string]bool{
		"127.0.0.1": true, "127.5.6.7": true, "::1": true, "[::1]": true,
		"localhost": true, "LOCALHOST": true,
		"192.168.1.5": false, "10.0.0.1": false, "203.0.113.9": false, "example.com": false,
		"localhost.example.com": false, "": false, "::ffff:8.8.8.8": false,
	} {
		if got := IsLoopbackHost(host); got != want {
			t.Errorf("IsLoopbackHost(%q) = %v, want %v", host, got, want)
		}
	}
}

// TestCLIRPCAuth_RefusesCleartextRemoteCredentials verifies that Basic Auth and the mining key
// are only attached over https:// or to a loopback daemon, and never leave the request on refusal.
func TestCLIRPCAuth_RefusesCleartextRemoteCredentials(t *testing.T) {
	tests := []struct {
		name     string
		endpoint string
		wantErr  bool
	}{
		{"http loopback v4", "http://127.0.0.1:19333/balance", false},
		{"http loopback v6", "http://[::1]:19333/balance", false},
		{"http localhost", "http://localhost:19333/balance", false},
		{"https loopback", "https://127.0.0.1:19333/balance", false},
		{"https remote", "https://node.example.com:19333/balance", false},
		{"https remote uppercase scheme", "HTTPS://node.example.com/balance", false},
		{"http remote ip", "http://203.0.113.9:19333/balance", true},
		{"http remote name", "http://node.example.com:19333/balance", true},
		{"http private lan", "http://192.168.1.20:19333/balance", true},
		{"lookalike host", "http://localhost.example.com:19333/balance", true},
		{"userinfo does not make host local", "http://127.0.0.1@203.0.113.9:19333/balance", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := newReq(t, tc.endpoint)
			err := SetBasicAuth(req, "user", "secret")
			if tc.wantErr {
				if !errors.Is(err, ErrCleartextCredentials) && err == nil {
					t.Fatalf("expected refusal for %s", tc.endpoint)
				}
				if _, _, ok := req.BasicAuth(); ok {
					t.Fatal("credentials must not be attached when the transport is refused")
				}
			} else {
				if err != nil {
					t.Fatalf("unexpected refusal for %s: %v", tc.endpoint, err)
				}
				if u, p, ok := req.BasicAuth(); !ok || u != "user" || p != "secret" {
					t.Fatalf("credentials not attached: %q %q %v", u, p, ok)
				}
			}

			keyReq := newReq(t, tc.endpoint)
			keyErr := SetMineKey(keyReq, "minekey")
			if (keyErr != nil) != tc.wantErr {
				t.Fatalf("SetMineKey error = %v, wantErr %v", keyErr, tc.wantErr)
			}
			if tc.wantErr && keyReq.Header.Get(MineKeyHeader) != "" {
				t.Fatal("mine key must not be attached when the transport is refused")
			}
			if !tc.wantErr && keyReq.Header.Get(MineKeyHeader) != "minekey" {
				t.Fatal("mine key not attached")
			}
		})
	}
}

func TestCheckTransport_RejectsUnverifiableEndpoints(t *testing.T) {
	for _, endpoint := range []string{"", "203.0.113.9:19333/balance", "http://", "://x"} {
		if err := CheckTransport(endpoint); err == nil {
			t.Errorf("CheckTransport(%q) must fail closed", endpoint)
		}
	}
}

func TestSetBasicAuth_NoCredentialsIsAlwaysAllowed(t *testing.T) {
	req := newReq(t, "http://203.0.113.9:19333/balance")
	if err := SetBasicAuth(req, "", ""); err != nil {
		t.Fatalf("public query without credentials must be allowed: %v", err)
	}
	if err := SetMineKey(req, ""); err != nil {
		t.Fatalf("empty mine key must be allowed: %v", err)
	}
	if _, _, ok := req.BasicAuth(); ok {
		t.Fatal("no credentials expected")
	}
}

func TestCheckTransport_ErrorDoesNotEchoUserinfo(t *testing.T) {
	err := CheckTransport("http://u:topsecret@")
	if err == nil {
		t.Fatal("expected error for URL without host")
	}
	if got := err.Error(); containsSecret(got, "topsecret") {
		t.Fatalf("error leaks the password: %q", got)
	}
}

func TestSanitizeURL(t *testing.T) {
	if got, want := SanitizeURL("https://rpcuser:topsecret@127.0.0.1:19333"), "https://127.0.0.1:19333"; got != want {
		t.Fatalf("SanitizeURL with userinfo = %q, want %q", got, want)
	}
	if got, want := SanitizeURL("http://127.0.0.1:19333"), "http://127.0.0.1:19333"; got != want {
		t.Fatalf("SanitizeURL plain = %q, want %q", got, want)
	}
}

func containsSecret(s, secret string) bool {
	for i := 0; i+len(secret) <= len(s); i++ {
		if s[i:i+len(secret)] == secret {
			return true
		}
	}
	return false
}
