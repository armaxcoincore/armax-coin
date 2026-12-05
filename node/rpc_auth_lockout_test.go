package node

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestRPCAuth_LoopbackValidCookieNotBlockedByStaleProbes verifies that header-less or stale-cookie
// probes from loopback cannot lock local clients holding the valid cookie or a long X-Mine-Key out
// of RPC, while armax.conf credentials, remote clients and proxied requests stay behind the lockout.
func TestRPCAuth_LoopbackValidCookieNotBlockedByStaleProbes(t *testing.T) {
	ResetRPCAuthForTesting()
	t.Cleanup(ResetRPCAuthForTesting)

	const cookie = "0123456789abcdef0123456789abcdef"
	GlobalAuth.lock.Lock()
	GlobalAuth.Cookie = cookie
	GlobalAuth.User = "operator"
	GlobalAuth.Password = "short-pass"
	GlobalAuth.lock.Unlock()

	basic := func(user, pass string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
	}
	request := func(remote, auth string, headers map[string]string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/balance", nil)
		r.RemoteAddr = remote
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		return r
	}
	lockOut := func(remote string) {
		t.Helper()
		for i := 0; i < 12; i++ {
			Authenticate(request(remote, "", nil))
			Authenticate(request(remote, basic("__cookie__", "stale-cookie-from-before-restart"), nil))
		}
		ip := strings.Split(remote, ":")[0]
		if strings.HasPrefix(remote, "[") {
			ip = strings.Trim(strings.SplitN(remote, "]", 2)[0], "[")
		}
		if !globalAuthLockout.isLocked(ip) {
			t.Fatalf("test setup: %s is not locked out after failed probes", remote)
		}
	}

	for _, local := range []string{"127.0.0.1:50001", "[::1]:50001"} {
		lockOut(local)
		if !Authenticate(request(local, basic("__cookie__", cookie), nil)) {
			t.Fatalf("valid cookie from %s was blocked by the lockout", local)
		}
		if Authenticate(request(local, basic("operator", "short-pass"), nil)) {
			t.Fatalf("armax.conf credentials from %s bypassed the lockout", local)
		}
		if Authenticate(request(local, basic("__cookie__", cookie), map[string]string{"X-Forwarded-For": "198.51.100.9"})) {
			t.Fatalf("proxied request via %s bypassed the lockout", local)
		}
	}
	// A cookie success while locked must not lift the lockout for password guessing.
	if !globalAuthLockout.isLocked("127.0.0.1") {
		t.Fatal("cookie success lifted the loopback lockout")
	}

	remote := "203.0.113.9:50001"
	lockOut(remote)
	if Authenticate(request(remote, basic("__cookie__", cookie), nil)) {
		t.Fatal("remote client bypassed the lockout with the cookie")
	}

	longKey := strings.Repeat("k", minLockoutBypassMineKeyLen)
	mine := func(remote, key, configured string) bool {
		r := request(remote, "", map[string]string{"X-Mine-Key": key})
		return isAuthorizedMiner(r, &ServerConfig{MineKey: configured})
	}
	if !mine("127.0.0.1:50002", longKey, longKey) {
		t.Fatal("long X-Mine-Key from loopback was blocked by the lockout")
	}
	if mine("127.0.0.1:50002", "short-key", "short-key") {
		t.Fatal("short X-Mine-Key from loopback bypassed the lockout")
	}
	if mine(remote, longKey, longKey) {
		t.Fatal("X-Mine-Key from a locked remote IP bypassed the lockout")
	}

	ResetRPCAuthForTesting()
	GlobalAuth.lock.Lock()
	GlobalAuth.User = "operator"
	GlobalAuth.Password = "short-pass"
	GlobalAuth.lock.Unlock()
	if !Authenticate(request("127.0.0.1:50003", basic("operator", "short-pass"), nil)) {
		t.Fatal("armax.conf credentials rejected without a lockout")
	}
}
