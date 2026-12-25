package node

import (
	"context"
	"net"
	"sync"
)

const (
	// MaxConcurrentChainPushes bounds parallel pushChainToPeer sessions started by SyncBestPeer.
	// A push serializes up to MaxPushBatchBytes per peer, so the bound keeps memory and upload
	// bandwidth predictable when many peers lag behind at once.
	MaxConcurrentChainPushes = 4
	// maxConcurrentRelaySends bounds the in-flight sends of one block or transaction relay and of a
	// mempool rebroadcast. More sends than outbound slots would only displace each other's sessions.
	maxConcurrentRelaySends = MaxOutboundPeersDefault
	// maxConcurrentMempoolQueries bounds parallel GET_MEMPOOL queries in SyncMempool.
	maxConcurrentMempoolQueries = 4
)

// goTracked runs fn in a goroutine registered with the active server cycle, so a shutdown waits
// for it before the chain is saved and closed. It returns false, without running fn, while the
// server is stopping.
func (p *PeerServer) goTracked(fn func()) bool {
	done, admitted := p.registerOutboundWork()
	if !admitted {
		return false
	}
	go func() {
		defer done()
		fn()
	}()
	return true
}

// cycleContext returns a context that is cancelled when the active server cycle stops, for blocking
// calls that take a context. Without an active cycle only the returned cancel function ends it. The
// caller must call cancel when the work is done.
func (p *PeerServer) cycleContext() (context.Context, context.CancelFunc) {
	return p.cycleContextWithParent(context.Background())
}

// cycleContextWithParent derives a context from parent that is cancelled when the active server
// cycle stops. The caller must call cancel when the work is done.
func (p *PeerServer) cycleContextWithParent(parent context.Context) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	if p == nil {
		return ctx, cancel
	}
	if quitCh := p.activeCycleQuitChan(); quitCh != nil {
		go func() {
			select {
			case <-quitCh:
				cancel()
			case <-ctx.Done():
			}
		}()
	}
	return ctx, cancel
}

// triggerCatchUpSync starts a catch-up sync with the sender of a block this node cannot attach to
// its tip, unless a sync with that host was started within the cooldown [T3].
func (p *PeerServer) triggerCatchUpSync(remoteIP, remoteAddr string) {
	host := remoteIP
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil && h != "" {
		host = h
	}
	if !p.isSyncCoolingDown(net.JoinHostPort(host, p.Port)) && p.canTriggerSync(host) {
		p.launchCatchUpSync(host, p.dialablePeersOnHost(host))
	}
}

// dialablePeersOnHost returns the dialable peers whose address is on host. Hosts are compared after
// splitting off the port, because an IPv6 peer is stored as "[ip]:port" while host is a bare "ip".
func (p *PeerServer) dialablePeersOnHost(host string) []string {
	var matching []string
	for _, peer := range p.GetDialablePeers() {
		if extractHost(peer) == host {
			matching = append(matching, peer)
		}
	}
	return matching
}

// launchCatchUpSync starts the tracked catch-up sync for a block from host: a direct chain sync
// with the single known peer on that host, a best-peer round when several peers share it, or a
// dial to host on our own P2P port when none is known.
func (p *PeerServer) launchCatchUpSync(host string, matchingPeers []string) {
	switch {
	case len(matchingPeers) == 1:
		target := matchingPeers[0]
		p.goTracked(func() { p.RequestChainSync(target) })
	case len(matchingPeers) > 1:
		p.goTracked(p.SyncBestPeer)
	case p.Port != "":
		target := net.JoinHostPort(host, p.Port)
		p.goTracked(func() { p.RequestChainSync(target) })
	}
}

// launchChainPush starts a tracked pushChainToPeer unless MaxConcurrentChainPushes pushes are
// already running. A skipped peer is offered the chain again on a later sync round.
func (p *PeerServer) launchChainPush(peerAddress string, peerHeight int) bool {
	for {
		cur := p.activeChainPushes.Load()
		if cur >= MaxConcurrentChainPushes {
			return false
		}
		if p.activeChainPushes.CompareAndSwap(cur, cur+1) {
			break
		}
	}
	release := func() { p.activeChainPushes.Add(-1) }
	if !p.goTracked(func() {
		defer release()
		p.pushChainToPeer(peerAddress, peerHeight)
	}) {
		release()
		return false
	}
	return true
}

// launchMempoolSync runs SyncMempool and RebroadcastMempool off the sync worker, so slow mempool
// peers never delay SyncBestPeer. At most one round runs at a time.
func (p *PeerServer) launchMempoolSync() bool {
	if !p.mempoolSyncRunning.CompareAndSwap(false, true) {
		return false
	}
	if !p.goTracked(func() {
		defer p.mempoolSyncRunning.Store(false)
		p.SyncMempool()
		p.RebroadcastMempool()
	}) {
		p.mempoolSyncRunning.Store(false)
		return false
	}
	return true
}

// isRelayTarget reports whether a peer should be contacted for gossip or sync: peers that are
// banned, currently unreachable or stale (failed and never verified, or inactive too long) are
// skipped.
func (p *PeerServer) isRelayTarget(peer string) bool {
	return !p.isPeerUnreachable(peer) && !p.isPeerStale(peer) && !p.isPeerBanned(peer)
}

// relayFanOut sends to targets from one tracked dispatcher with at most maxConcurrentRelaySends
// sends in flight, so a relay to a large address book cannot start an unbounded number of
// goroutines. skipped, when non-nil, is called for every target that is not sent because the
// server is stopping.
func (p *PeerServer) relayFanOut(targets []string, send func(target string), skipped func(target string)) {
	if len(targets) == 0 {
		return
	}
	skipAll := func(rest []string) {
		if skipped == nil {
			return
		}
		for _, t := range rest {
			skipped(t)
		}
	}
	quitCh := p.activeCycleQuitChan()
	if !p.goTracked(func() {
		sem := make(chan struct{}, maxConcurrentRelaySends)
		var wg sync.WaitGroup
		defer wg.Wait()
		for i, target := range targets {
			select {
			case sem <- struct{}{}:
			case <-quitCh:
				skipAll(targets[i:])
				return
			}
			if p.isShuttingDown() {
				<-sem
				skipAll(targets[i:])
				return
			}
			wg.Add(1)
			go func(target string) {
				defer func() {
					<-sem
					wg.Done()
				}()
				send(target)
			}(target)
		}
	}) {
		skipAll(targets)
	}
}

// persistGossipedPeers saves the peer store once for all peers added from one gossip message.
// If the save fails, the unverified entries added by that message are removed again, matching
// AddPeer's fail-closed behavior.
func (p *PeerServer) persistGossipedPeers(added []string) {
	if len(added) == 0 {
		return
	}
	if err := p.savePeers(); err != nil {
		p.Lock.Lock()
		for _, addr := range added {
			if pi, ok := p.newPeers[addr]; ok && pi != nil && pi.LastSeen.IsZero() {
				delete(p.newPeers, addr)
			}
		}
		p.rebuildPeersListLocked()
		p.Lock.Unlock()
		debugLogf("[P2P] failed to persist %d gossiped peers: %v", len(added), err)
	}
}
