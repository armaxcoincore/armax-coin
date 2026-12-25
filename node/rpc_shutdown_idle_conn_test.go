//go:build testhooks

package node

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
)

// silentConnShutdownBudget is how long a shutdown may take when only silent connections are open.
// net/http itself keeps waiting for such a connection until it is more than five seconds old, so
// the budget stays well below that while leaving room for slow machines.
const silentConnShutdownBudget = 3 * time.Second

// openSilentConn dials addr, optionally sends partial, and returns once the server has accepted the
// connection: connections are accepted in order, so an answered request on a later one proves it.
func openSilentConn(t *testing.T, addr, partial string, probe func()) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if partial != "" {
		if _, err := io.WriteString(conn, partial); err != nil {
			t.Fatalf("write partial request: %v", err)
		}
	}
	probe()
	return conn
}

// requireClosedByServer fails unless the peer has closed conn.
func requireClosedByServer(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err := conn.Read(make([]byte, 1))
	if err == nil {
		t.Fatal("the server answered a connection that never sent a request")
	}
	if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		t.Fatal("the server left the silent connection open after shutdown")
	}
}

// TestShutdownServerSafely_SilentConnectionsDoNotBlockDatabaseSave verifies that RPC connections
// which have not sent a complete request cannot keep a shutdown waiting past its timeout, which
// would skip the final database save.
func TestShutdownServerSafely_SilentConnectionsDoNotBlockDatabaseSave(t *testing.T) {
	for _, tc := range []struct {
		name    string
		partial string
		useTLS  bool
	}{
		{name: "nothing sent"},
		{name: "unfinished request header", partial: "GET /stats HTTP/1.1\r\nHost: localhost\r\n"},
		{name: "unfinished TLS handshake", useTLS: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			core.LockNetworkForTesting(t)
			t.Setenv("ARMX_DATA_DIR", t.TempDir())
			bc, err := core.OpenBlockchain(1)
			if err != nil {
				t.Fatalf("OpenBlockchain: %v", err)
			}
			t.Cleanup(func() { _ = bc.Close() })

			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			addr := ln.Addr().String()
			client := &http.Client{Timeout: 3 * time.Second}
			scheme := "http"
			if tc.useTLS {
				scheme = "https"
				ps := NewPeerServer("0", nil, t.TempDir())
				ln = tls.NewListener(ln, &tls.Config{Certificates: ps.tlsConfig.Certificates})
				client.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
			}
			defer client.CloseIdleConnections()

			srv := newRPCHTTPServer(addr, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			go func() { _ = srv.Serve(ln) }()

			conn := openSilentConn(t, addr, tc.partial, func() {
				resp, err := client.Get(scheme + "://" + addr + "/")
				if err != nil {
					t.Fatalf("probe request: %v", err)
				}
				_ = resp.Body.Close()
			})

			drained, err := ShutdownServerSafely(srv, nil, nil, bc, silentConnShutdownBudget)
			if !drained || err != nil {
				t.Fatalf("shutdown with a silent connection: drained=%v err=%v, want a clean shutdown", drained, err)
			}
			requireClosedByServer(t, conn)

			reopened, err := core.OpenBlockchain(1)
			if err != nil {
				t.Fatalf("the database was not closed by the shutdown: %v", err)
			}
			_ = reopened.Close()
		})
	}
}

// TestShutdownServerSafely_RunningRequestStillCompletes verifies that closing silent connections
// leaves a request that is already being handled alone: the shutdown waits for it and the client
// receives the full answer.
func TestShutdownServerSafely_RunningRequestStillCompletes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	started := make(chan struct{})
	release := make(chan struct{})
	srv := newRPCHTTPServer(addr, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-release
		_, _ = io.WriteString(w, "complete")
	}))
	go func() { _ = srv.Serve(ln) }()

	type answer struct {
		body string
		err  error
	}
	answers := make(chan answer, 1)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{}}
	defer client.CloseIdleConnections()
	silent := openSilentConn(t, addr, "", func() {
		go func() {
			resp, err := client.Get("http://" + addr + "/")
			if err != nil {
				answers <- answer{err: err}
				return
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			answers <- answer{body: string(body), err: err}
		}()
		<-started
	})

	type result struct {
		drained bool
		err     error
	}
	shutdown := make(chan result, 1)
	go func() {
		drained, err := ShutdownServerSafely(srv, nil, nil, nil, 5*time.Second)
		shutdown <- result{drained, err}
	}()

	// The silent connection is closed while the request is still running.
	requireClosedByServer(t, silent)
	select {
	case res := <-shutdown:
		t.Fatalf("shutdown returned while a request was running: %+v", res)
	default:
	}
	close(release)

	if got := <-answers; got.err != nil || got.body != "complete" {
		t.Fatalf("running request: body=%q err=%v, want the full answer", got.body, got.err)
	}
	if res := <-shutdown; !res.drained || res.err != nil {
		t.Fatalf("shutdown after the request finished: %+v, want a clean shutdown", res)
	}
}

// TestPendingConnTracker_ClosesConnectionsAcceptedDuringShutdown verifies that a connection accepted
// after the shutdown has closed the pending ones is closed as well, and that a connection which has
// delivered a request is never closed by the tracker.
func TestPendingConnTracker_ClosesConnectionsAcceptedDuringShutdown(t *testing.T) {
	tracker := trackPendingConns(&http.Server{})
	pipe := func() (server, client net.Conn) {
		server, client = net.Pipe()
		t.Cleanup(func() { _ = server.Close(); _ = client.Close() })
		return server, client
	}

	busy, busyClient := pipe()
	tracker.connState(busy, http.StateNew)
	tracker.connState(busy, http.StateActive)
	tracker.closePending()

	late, lateClient := pipe()
	tracker.connState(late, http.StateNew)
	requireClosedByServer(t, lateClient)

	_ = busyClient.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	_, err := busyClient.Read(make([]byte, 1))
	if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatalf("a connection with a request was closed by the tracker: %v", err)
	}
	if n := len(tracker.conns); n != 0 {
		t.Fatalf("tracker still holds %d connections", n)
	}
}

// blockingSeedResolver returns a resolver that, like a lookup against an offline DNS server, only
// returns shortly after its context is cancelled, and a channel that is closed when the first lookup
// starts.
func blockingSeedResolver(result string) (seedResolver, <-chan struct{}) {
	started := make(chan struct{})
	var once sync.Once
	return func(ctx context.Context, _ string, _ bool) []string {
		once.Do(func() { close(started) })
		select {
		case <-ctx.Done():
			time.Sleep(150 * time.Millisecond)
		case <-time.After(20 * time.Second):
		}
		return []string{result}
	}, started
}

// requireNoSeedAddresses fails if ps recorded any result of a seed lookup.
func requireNoSeedAddresses(t *testing.T, ps *PeerServer) {
	t.Helper()
	if peers := ps.GetPeers(); len(peers) != 0 {
		t.Fatalf("an interrupted seed lookup changed the address book: %v", peers)
	}
	ps.seedMu.RLock()
	defer ps.seedMu.RUnlock()
	if len(ps.seedAddrs) != 0 || len(ps.seedHostToIPs) != 0 {
		t.Fatalf("an interrupted seed lookup recorded its result: %v", ps.seedHostToIPs)
	}
}

// TestEmbeddedNodeShutdown_StopsSeedLookup verifies that shutting an embedded node down ends the
// initial seed lookup, and that the lookup changes neither the address book nor its file afterwards.
func TestEmbeddedNodeShutdown_StopsSeedLookup(t *testing.T) {
	const seedAddr = "203.0.113.9:19335"
	ps := NewPeerServer("0", nil, t.TempDir())
	resolver, started := blockingSeedResolver(seedAddr)
	ps.seedMu.Lock()
	ps.resolveSeed = resolver
	ps.seedMu.Unlock()
	handle := &EmbeddedNodeHandle{peerServer: ps}
	handle.startSeedLookup([]string{"seed.example:19335"})
	<-started

	begin := time.Now()
	if drained, err := handle.Shutdown(3 * time.Second); !drained || err != nil {
		t.Fatalf("shutdown during a seed lookup: drained=%v err=%v, want a clean shutdown", drained, err)
	}
	if elapsed := time.Since(begin); elapsed > 2*time.Second {
		t.Fatalf("shutdown waited %v for a seed lookup", elapsed)
	}
	select {
	case <-handle.seedsDone:
	default:
		t.Fatal("the seed lookup is still running after the shutdown")
	}
	requireNoSeedAddresses(t, ps)
	data, err := os.ReadFile(ps.GetPeersPath())
	if err != nil {
		t.Fatalf("read the saved peer file: %v", err)
	}
	if strings.Contains(string(data), seedAddr) {
		t.Fatal("an interrupted seed lookup wrote the peer file")
	}
}

// TestReseedPeers_LookupEndsWhenServerStops verifies that the periodic seed refresh of the sync
// worker cannot keep the P2P server from draining while a DNS lookup hangs.
func TestReseedPeers_LookupEndsWhenServerStops(t *testing.T) {
	ps := NewPeerServer("0", nil, t.TempDir())
	ps.Bind = "127.0.0.1"
	resolver, started := blockingSeedResolver("203.0.113.9:19335")
	ps.seedMu.Lock()
	ps.seedPeers = []string{"seed.example:19335"}
	ps.resolveSeed = resolver
	ps.seedMu.Unlock()

	go ps.StartServer()
	deadline := time.Now().Add(5 * time.Second)
	for ps.GetState() != ServerStateRunning {
		if time.Now().After(deadline) {
			t.Fatal("the P2P server did not start")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !ps.goTracked(ps.ReseedPeers) {
		t.Fatal("a running server refused the seed refresh")
	}
	<-started

	if !ps.StopWithTimeout(3 * time.Second) {
		t.Fatal("a hanging seed lookup kept the P2P server from stopping")
	}
	requireNoSeedAddresses(t, ps)
}

// TestSetSeedPeers_StopsBetweenAddresses verifies that a cancelled seed lookup also stops while its
// results are being added, instead of writing the peer file once for every remaining address.
func TestSetSeedPeers_StopsBetweenAddresses(t *testing.T) {
	ps := NewPeerServer("0", nil, t.TempDir())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ps.seedMu.Lock()
	ps.resolveSeed = func(context.Context, string, bool) []string {
		return []string{"203.0.113.1:19335", "198.51.100.2:19335", "192.0.2.3:19335"}
	}
	ps.seedMu.Unlock()
	savePeersCreateTempHook = func(dir, pattern string) (*os.File, error) {
		cancel()
		return os.CreateTemp(dir, pattern)
	}
	t.Cleanup(func() { savePeersCreateTempHook = nil })

	ps.setSeedPeers(ctx, []string{"seed.example:19335"})
	if peers := ps.GetPeers(); len(peers) != 1 {
		t.Fatalf("addresses added after the cancellation: %v, want only the first one", peers)
	}
}
