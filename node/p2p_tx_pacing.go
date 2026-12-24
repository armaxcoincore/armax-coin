package node

import (
	"errors"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
)

const (
	// txSendBurst and txSendInterval pace the NEW_TX messages sent to one peer: a short burst, then
	// one per interval. Both stay well below the general limit (burst 30, 20 per second, shared by
	// all message types and by every node behind one address) that peers without a NEW_TX bucket
	// apply, because those peers add ban score for every message above it.
	txSendBurst    = 10
	txSendInterval = 100 * time.Millisecond
	// maxTxSendWait bounds how far ahead sends to one peer are queued, and with it the number of
	// waiting goroutines. It covers a burst of maxRebroadcastTxsPerCycle transactions.
	maxTxSendWait = 10 * time.Second
)

var (
	errTxSendBacklog = errors.New("too many transactions are waiting to be sent to this peer")
	errServerStopped = errors.New("P2P server is stopping")
)

// reserveTxSend reserves the next NEW_TX send slot of peer and returns how long the caller must wait
// before sending. It returns false, without reserving anything, when that is above maxTxSendWait.
func (p *PeerServer) reserveTxSend(peer string, now time.Time) (time.Duration, bool) {
	p.relayLock.Lock()
	defer p.relayLock.Unlock()

	// The schedule holds the time at which every slot reserved so far is used up at the paced rate.
	// Slots may be used up to txSendBurst-1 intervals ahead of it.
	end := p.txSendSchedule[peer]
	if end.Before(now) {
		end = now
	}
	wait := max(0, end.Sub(now)-(txSendBurst-1)*txSendInterval)
	if wait > maxTxSendWait {
		return 0, false
	}
	if p.txSendSchedule == nil {
		p.txSendSchedule = make(map[string]time.Time)
	}
	p.txSendSchedule[peer] = end.Add(txSendInterval)
	return wait, true
}

// sendTransaction sends a NEW_TX message to peer, waiting for its send slot first. It fails at once
// when too many transactions are already waiting for peer, and when the server stops meanwhile.
func (p *PeerServer) sendTransaction(peer string, msg Message) error {
	wait, ok := p.reserveTxSend(peer, time.Now())
	if !ok {
		return errTxSendBacklog
	}
	if wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-p.activeCycleQuitChan():
			return errServerStopped
		}
	}
	if p.isShuttingDown() {
		return errServerStopped
	}
	return p.SendMessage(peer, msg)
}

// rebroadcastTo offers txs, whose hashes are txHashes, to one peer in order, skipping those it was
// sent recently. It stops at the first failed send: the rest would only repeat the same dial timeout,
// or join a queue that is already full, and a later round offers them again.
func (p *PeerServer) rebroadcastTo(peer string, txs []core.Transaction, txHashes []string) {
	netID := p.GetNetworkID()
	for i := range txs {
		if p.isShuttingDown() {
			return
		}
		claimTime, claimed := p.claimTxRelay(txHashes[i], peer)
		if !claimed {
			continue
		}
		if err := p.sendTransaction(peer, Message{NetworkID: netID, Type: "NEW_TX", Payload: txs[i]}); err != nil {
			p.releaseTxRelay(txHashes[i], peer, claimTime)
			return
		}
	}
}
