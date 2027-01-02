package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
)

func TestRemoteMiningLoop_ShortAddressDelayClampAnd5xxFailover(t *testing.T) {
	useTestnet(t)

	for _, tc := range []struct {
		addr string
		want string
	}{
		{"", ""},
		{"abc", "abc"},
		{"123456789012", "123456789012"},
		{"1234567890123", "123456789012..."},
	} {
		if got := shortAddressLabel(tc.addr, 12); got != tc.want {
			t.Fatalf("shortAddressLabel(%q, 12) = %q, want %q", tc.addr, got, tc.want)
		}
	}

	if clampDelayMs(-500) != 0 || clampDelayMs(250) != 250 {
		t.Fatal("clampDelayMs did not clamp negative delay")
	}
	if sm := newSoloMiner(nil, []string{"http://127.0.0.1:1"}, daemonAuth{}, "short", 1, 0, -500*time.Millisecond); sm.delay != 0 {
		t.Fatalf("newSoloMiner negative delay = %v, want 0", sm.delay)
	}

	client := newRemoteMiningHTTPClient()
	tr, ok := client.Transport.(*http.Transport)
	if !ok || tr.DialContext == nil || tr.TLSHandshakeTimeout <= 0 {
		t.Fatalf("expected configured DialContext and TLSHandshakeTimeout, got %#v", client.Transport)
	}

	oldFailoverWait := remoteFailoverWait
	remoteFailoverWait = 10 * time.Millisecond
	t.Cleanup(func() { remoteFailoverWait = oldFailoverWait })

	stopChan := make(chan os.Signal, 1)
	var srv1Hits atomic.Int32
	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv1Hits.Add(1)
		w.Header().Set("X-Network-ID", core.NetworkID())
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(MineResponse{Status: "error", Message: "internal failure"})
	}))
	defer srv1.Close()

	var srv2Hits atomic.Int32
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv2Hits.Add(1)
		w.Header().Set("X-Network-ID", core.NetworkID())
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(MineResponse{Status: "success"})
		select {
		case stopChan <- os.Interrupt:
		default:
		}
	}))
	defer srv2.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		runRemoteMiningLoopWithClient(stopChan, client, []string{srv1.URL, srv2.URL}, "short", 1, "", "", "", -10)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("runRemoteMiningLoopWithClient did not exit promptly")
	}
	if srv1Hits.Load() < 1 || srv2Hits.Load() < 1 {
		t.Fatalf("expected failover from srv1 (%d) to srv2 (%d)", srv1Hits.Load(), srv2Hits.Load())
	}
}

func TestStratumMiningLoop_FastShutdownDuringReconnect(t *testing.T) {
	useTestnet(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	stopChan := make(chan os.Signal, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runStratumMiningLoop(stopChan, []string{addr}, core.TestnetGenesisMiner, "rig01", "x", 1, 10)
	}()

	time.AfterFunc(150*time.Millisecond, func() {
		select {
		case stopChan <- os.Interrupt:
		default:
		}
	})

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("runStratumMiningLoop did not exit promptly on shutdown")
	}
}
