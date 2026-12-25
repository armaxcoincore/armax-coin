//go:build testhooks

package node

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestAuthLockout_GroupsIPv6Prefix verifies that failed logins from different addresses of one IPv6
// /64, which a single client can use freely, add up to one lockout, while other networks and the
// loopback address are counted separately.
func TestAuthLockout_GroupsIPv6Prefix(t *testing.T) {
	tracker := newAuthLockoutTracker()
	for i := 1; i <= 5; i++ {
		tracker.recordFailure(fmt.Sprintf("2001:db8:1:2::%x", i))
	}
	if !tracker.isLocked("2001:db8:1:2:ffff::9") {
		t.Fatal("five failures from one /64 did not lock out another address of it")
	}
	if n := len(tracker.fails); n != 1 {
		t.Fatalf("one /64 takes %d tracker entries, want 1", n)
	}
	for _, other := range []string{"2001:db8:1:3::1", "::1", "127.0.0.1", "203.0.113.9"} {
		if tracker.isLocked(other) {
			t.Fatalf("%s is locked out by failures from another network", other)
		}
	}
	tracker.recordSuccess("2001:db8:1:2::77")
	if tracker.isLocked("2001:db8:1:2::1") || len(tracker.fails) != 0 {
		t.Fatal("a success did not clear the record of its /64")
	}

	// IPv4 clients keep one record per address, however the address is written.
	for i := 0; i < 5; i++ {
		tracker.recordFailure("::ffff:203.0.113.9")
	}
	if !tracker.isLocked("203.0.113.9") || tracker.isLocked("203.0.113.10") {
		t.Fatal("an IPv4 lockout must cover exactly one address")
	}
}

// TestAuthLockout_FloodKeepsLongLockouts verifies that a flood of briefly locked addresses does not
// push a client with a long lockout out of the full tracker.
func TestAuthLockout_FloodKeepsLongLockouts(t *testing.T) {
	tracker := newAuthLockoutTracker()
	const guesser = "203.0.113.50"
	for i := 0; i < 10; i++ {
		tracker.recordFailure(guesser)
	}
	for i := 0; i < 12_000; i++ {
		ip := fmt.Sprintf("10.%d.%d.%d", i>>16&0xff, i>>8&0xff, i&0xff)
		for j := 0; j < 5; j++ {
			tracker.recordFailure(ip)
		}
	}
	if !tracker.isLocked(guesser) {
		t.Fatal("a flood of other addresses lifted a 10-minute lockout")
	}
	if n := len(tracker.fails); n > 5000 {
		t.Fatalf("tracker holds %d entries, want at most 5000", n)
	}
}

// TestIPRateLimiter_GroupsIPv6PrefixAndAdmitsLoopback verifies that addresses of one IPv6 /64 share
// a request budget, and that remote clients filling the limiter cannot keep local clients out.
func TestIPRateLimiter_GroupsIPv6PrefixAndAdmitsLoopback(t *testing.T) {
	limiter := newPassiveIPRateLimiter()
	for i := 1; i <= 3; i++ {
		if !limiter.allow(fmt.Sprintf("2001:db8:1:2::%x", i), 3) {
			t.Fatalf("request %d of the /64 was refused within its budget", i)
		}
	}
	if limiter.allow("2001:db8:1:2::ffff", 3) {
		t.Fatal("a new address of the same /64 got a budget of its own")
	}
	if !limiter.allow("2001:db8:1:3::1", 3) {
		t.Fatal("another /64 was refused")
	}
	if !limiter.allowMine("2001:db8:1:2::1", time.Minute) || limiter.allowMine("2001:db8:1:2::2", time.Minute) {
		t.Fatal("the /mine interval is not shared by one /64")
	}

	now := time.Now()
	for i := 0; len(limiter.requests) < maxRateLimiterIPs || len(limiter.lastMine) < maxRateLimiterIPs; i++ {
		ip := fmt.Sprintf("198.18.%d.%d", i/256, i%256)
		limiter.requests[ip] = []time.Time{now}
		limiter.lastMine[ip] = now
	}
	if limiter.allow("203.0.113.5", 120) || limiter.allowMine("203.0.113.5", time.Second) {
		t.Fatal("a new remote address was admitted to a full limiter")
	}
	for _, local := range []string{"127.0.0.1", "::1"} {
		if !limiter.allow(local, 2400) || !limiter.allowMine(local, time.Second) {
			t.Fatalf("remote clients filling the limiter kept %s out", local)
		}
	}
}

// TestRPCCookie_OnlyForDirectLoopback verifies that the RPC cookie, a credential of the local
// machine, is refused from other hosts and through a reverse proxy, while configured credentials
// keep working for them.
func TestRPCCookie_OnlyForDirectLoopback(t *testing.T) {
	const cookie = "0123456789abcdef0123456789abcdef"
	auth := &RPCAuthManager{User: "operator", Password: "a-long-operator-password", Cookie: cookie, lockout: newAuthLockoutTracker()}
	login := func(remote, user, pass, forwardedFor string) bool {
		r := httptest.NewRequest(http.MethodGet, "/peers", nil)
		r.RemoteAddr = remote
		r.SetBasicAuth(user, pass)
		if forwardedFor != "" {
			r.Header.Set("X-Forwarded-For", forwardedFor)
		}
		return auth.authenticate(r)
	}
	for _, local := range []string{"127.0.0.1:50001", "[::1]:50001"} {
		if !login(local, "__cookie__", cookie, "") {
			t.Fatalf("the cookie was refused from %s", local)
		}
	}
	if login("203.0.113.9:50001", "__cookie__", cookie, "") {
		t.Fatal("the cookie was accepted from another host")
	}
	if login("127.0.0.1:50002", "__cookie__", cookie, "203.0.113.9") {
		t.Fatal("the cookie was accepted through a reverse proxy")
	}
	if !login("203.0.113.9:50002", "operator", "a-long-operator-password", "") ||
		!login("127.0.0.1:50003", "operator", "a-long-operator-password", "203.0.113.9") {
		t.Fatal("configured credentials were refused")
	}
}
