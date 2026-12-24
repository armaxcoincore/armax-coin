package node

import (
	"net"
	"net/http"
	"sync"
)

// pendingConnTracker tracks RPC connections that have not delivered a complete request yet, so a
// shutdown can close them at once.
//
// http.Server.Shutdown waits for such a connection until it is more than five seconds old, which is
// at least as long as our shutdown timeouts. One of them (HTTP clients routinely leave a spare
// connection open) would therefore make the shutdown time out and skip the final database save.
type pendingConnTracker struct {
	mu      sync.Mutex
	conns   map[net.Conn]struct{}
	closing bool
}

// trackPendingConns installs a pendingConnTracker on server.
func trackPendingConns(server *http.Server) *pendingConnTracker {
	t := &pendingConnTracker{conns: make(map[net.Conn]struct{})}
	server.ConnState = t.connState
	server.RegisterOnShutdown(t.closePending)
	return t
}

// connState is the http.Server.ConnState hook. A connection is pending from StateNew until its first
// request has been read; one accepted while the server is already shutting down is closed right away.
func (t *pendingConnTracker) connState(conn net.Conn, state http.ConnState) {
	t.mu.Lock()
	closeNow := false
	switch {
	case state != http.StateNew:
		delete(t.conns, conn)
	case t.closing:
		closeNow = true
	default:
		t.conns[conn] = struct{}{}
	}
	t.mu.Unlock()
	if closeNow {
		_ = conn.Close()
	}
}

// closePending closes every pending connection. Only the socket is closed: http.Server keeps
// tracking the connection, so if its request arrives at that very moment, the shutdown still waits
// for the handler before the database is closed.
func (t *pendingConnTracker) closePending() {
	t.mu.Lock()
	t.closing = true
	pending := make([]net.Conn, 0, len(t.conns))
	for conn := range t.conns {
		pending = append(pending, conn)
	}
	t.mu.Unlock()
	for _, conn := range pending {
		_ = conn.Close()
	}
}
