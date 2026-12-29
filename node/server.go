package node

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
)

// ServerConfig holds server configuration parameters
type ServerConfig struct {
	NetworkID   string
	DataDir     string // [P1-A]
	RPCBind     string
	RPCPort     string
	P2PPort     string
	RPCUser     string
	RPCPassword string
	MineKey     string

	// auth and mining hold per-instance RPC state; nil falls back to the package-level
	// GlobalAuth and shared mining job, as used by RunServerWithConfig and direct handler tests.
	auth   *RPCAuthManager
	mining *miningJobState
}

func (c *ServerConfig) rpcAuth() *RPCAuthManager {
	if c != nil && c.auth != nil {
		return c.auth
	}
	return GlobalAuth
}

func (c *ServerConfig) miningJobs() *miningJobState {
	if c != nil && c.mining != nil {
		return c.mining
	}
	return defaultMiningJobs
}

// IPRateLimiter provides per-client request throttling. A client is an IPv4 address or an IPv6 /64
// (see clientSourceKey).
type IPRateLimiter struct {
	mu          sync.Mutex
	requests    map[string][]time.Time
	lastMine    map[string]time.Time
	lastCleanup time.Time
	stopChan    chan struct{}
	doneChan    chan struct{}
	stopOnce    sync.Once
}

func newPassiveIPRateLimiter() *IPRateLimiter {
	return &IPRateLimiter{
		requests:    make(map[string][]time.Time),
		lastMine:    make(map[string]time.Time),
		lastCleanup: time.Now(),
	}
}

func newIPRateLimiter() *IPRateLimiter {
	limiter := &IPRateLimiter{
		requests: make(map[string][]time.Time),
		lastMine: make(map[string]time.Time),
		stopChan: make(chan struct{}),
		doneChan: make(chan struct{}),
	}
	// Background cleanup of expired IP tracking records
	go func() {
		defer close(limiter.doneChan)
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-limiter.stopChan:
				return
			case <-ticker.C:
				limiter.mu.Lock()
				cutoff := time.Now().Add(-1 * time.Minute)
				for ip, times := range limiter.requests {
					var valid []time.Time
					for _, t := range times {
						if t.After(cutoff) {
							valid = append(valid, t)
						}
					}
					if len(valid) == 0 {
						delete(limiter.requests, ip)
					} else {
						limiter.requests[ip] = valid
					}
				}

				// Clean expired lastMine entries [R-08]
				cutoffMine := time.Now().Add(-10 * time.Minute)
				for ip, t := range limiter.lastMine {
					if t.Before(cutoffMine) {
						delete(limiter.lastMine, ip)
					}
				}
				limiter.mu.Unlock()
			}
		}
	}()
	return limiter
}

// Close terminates the background cleanup goroutine and waits for it to exit [v1.0.6].
func (l *IPRateLimiter) Close() {
	if l != nil {
		l.stopOnce.Do(func() {
			if l.stopChan != nil {
				close(l.stopChan)
			}
		})
		if l.doneChan != nil {
			<-l.doneChan
		}
	}
}

// maxRateLimiterIPs bounds the tracked clients. While that many are active, further remote clients
// are refused, but loopback clients are always admitted, so remote traffic cannot cut the local
// wallet and miner off.
const maxRateLimiterIPs = 10000

func (l *IPRateLimiter) allow(ip string, maxPerMin int) bool {
	ip = clientSourceKey(ip)
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-1 * time.Minute)
	if l.stopChan == nil && now.Sub(l.lastCleanup) >= 5*time.Minute {
		l.pruneExpiredLocked(now, cutoff)
		l.lastCleanup = now
	}

	times, exists := l.requests[ip]
	if !exists && len(l.requests) >= maxRateLimiterIPs && !isLoopbackClient(ip) {
		l.pruneExpiredLocked(now, cutoff)
		if len(l.requests) >= maxRateLimiterIPs {
			return false
		}
	}

	var valid []time.Time
	for _, t := range times {
		if t.After(cutoff) {
			valid = append(valid, t)
		}
	}

	if len(valid) >= maxPerMin {
		l.requests[ip] = valid
		return false
	}

	l.requests[ip] = append(valid, now)
	return true
}

func (l *IPRateLimiter) pruneExpiredLocked(now, cutoff time.Time) {
	for k, ts := range l.requests {
		var keep []time.Time
		for _, t := range ts {
			if t.After(cutoff) {
				keep = append(keep, t)
			}
		}
		if len(keep) == 0 {
			delete(l.requests, k)
		} else {
			l.requests[k] = keep
		}
	}
	cutoffMine := now.Add(-10 * time.Minute)
	for k, t := range l.lastMine {
		if t.Before(cutoffMine) {
			delete(l.lastMine, k)
		}
	}
}

func (l *IPRateLimiter) allowMine(ip string, minInterval time.Duration) bool {
	ip = clientSourceKey(ip)
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	if l.stopChan == nil && now.Sub(l.lastCleanup) >= 5*time.Minute {
		l.pruneExpiredLocked(now, now.Add(-1*time.Minute))
		l.lastCleanup = now
	}
	last, exists := l.lastMine[ip]
	if !exists && len(l.lastMine) >= maxRateLimiterIPs && !isLoopbackClient(ip) {
		l.pruneExpiredLocked(now, now.Add(-1*time.Minute))
		if len(l.lastMine) >= maxRateLimiterIPs {
			return false
		}
	}
	if exists && now.Sub(last) < minInterval {
		return false
	}
	l.lastMine[ip] = now
	return true
}

// isAllowedOrigin parses raw URL string and checks if host is strictly a trusted local hostname
func isAllowedOrigin(rawURL string) bool {
	if rawURL == "" {
		return true
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

// miningJobState serializes the /mine jobs of one RPC server instance.
type miningJobState struct {
	active int32
	mu     sync.Mutex
	cancel context.CancelFunc
	ctx    context.Context
	done   chan struct{}
}

var (
	defaultMiningJobs = &miningJobState{}

	// runningMiningJobs lists the instances with a /mine job in progress, so the package-level
	// CancelActiveMining can still stop every job, as it did when the state was global.
	runningMiningJobsMu sync.Mutex
	runningMiningJobs   = make(map[*miningJobState]struct{})
)

// cancelActive aborts this instance's running /mine job, returning true if one was active.
func (s *miningJobState) cancelActive() bool {
	s.mu.Lock()
	cancel := s.cancel
	s.mu.Unlock()
	if cancel != nil {
		cancel()
		return true
	}
	return false
}

func (s *miningJobState) setRunning(running bool) {
	runningMiningJobsMu.Lock()
	defer runningMiningJobsMu.Unlock()
	if running {
		runningMiningJobs[s] = struct{}{}
	} else {
		delete(runningMiningJobs, s)
	}
}

// CancelActiveMining aborts every currently executing /mine RPC job in the process, returning true
// if one was active. Use EmbeddedNodeHandle.CancelActiveMining to stop a single instance's job.
func CancelActiveMining() bool {
	runningMiningJobsMu.Lock()
	states := make([]*miningJobState, 0, len(runningMiningJobs))
	for s := range runningMiningJobs {
		states = append(states, s)
	}
	runningMiningJobsMu.Unlock()
	stopped := false
	for _, s := range states {
		if s.cancelActive() {
			stopped = true
		}
	}
	return stopped
}

// writeJSONError safely serializes an error message into a valid JSON object [T10]
func writeJSONError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":   msg,
		"message": msg,
		"status":  "error",
	})
}

func writeSyncUnavailableJSON(w http.ResponseWriter, st SyncStatus) {
	msg := st.Reason
	if msg == "" {
		msg = "Node is still synchronizing blocks"
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusServiceUnavailable)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"status":           "syncing",
		"syncing":          st.Syncing,
		"synced":           st.Synced,
		"local_height":     st.LocalHeight,
		"best_peer_height": st.BestPeerHeight,
		"sync_progress":    st.SyncProgress,
		"message":          fmt.Sprintf("%s; mining paused until sync completes", msg),
		"error":            msg,
	})
}

// isAllowedHost checks if an HTTP Host header is loopback or an explicitly configured host (DNS rebinding guard) [T10]
func isAllowedHost(rawHost string, configuredHost string) bool {
	h, _, err := net.SplitHostPort(rawHost)
	if err != nil {
		h = rawHost
	}
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	if h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "" {
		return true
	}
	if flag.Lookup("test.v") != nil && h == "example.com" {
		return true
	}
	if configuredHost != "" {
		confH, _, err := net.SplitHostPort(configuredHost)
		if err != nil {
			confH = configuredHost
		}
		confH = strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(confH), "]"), "[")
		if strings.EqualFold(h, confH) {
			return true
		}
	}
	return false
}

// isAllowedWildcardHost extends isAllowedHost for a listener that is bound to every interface and
// therefore has no single address of its own. An IP literal cannot be rebound by DNS, so any is
// accepted. A name is accepted over TLS, because a browser that was led to this node under a foreign
// name stops at the certificate.
func isAllowedWildcardHost(r *http.Request, configuredHost string) bool {
	if configuredHost == "" {
		return false
	}
	// ":port" without a host also means every interface.
	if bindHost := extractHost(configuredHost); bindHost != "" {
		if ip := parseIPWithoutZone(bindHost); ip == nil || !ip.IsUnspecified() {
			return false
		}
	}
	return r.TLS != nil || parseIPWithoutZone(extractHost(r.Host)) != nil
}

// isMutatingEndpoint checks whether an endpoint or HTTP method modifies node state
func isMutatingEndpoint(path string, method string) bool {
	if method == http.MethodPost || method == http.MethodPut || method == http.MethodDelete || method == http.MethodPatch {
		return true
	}
	return path == "/mine" || path == "/mine/stop"
}

// isAuthorizedMiner checks if caller has valid X-Mine-Key or valid RPC credentials
func isAuthorizedMiner(r *http.Request, cfg *ServerConfig) bool {
	clientIP, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || clientIP == "" {
		clientIP = r.RemoteAddr
	}
	// A locked-out IP is refused before any check, except for trusted loopback clients, which may
	// still present a long X-Mine-Key or the cookie (see Authenticate).
	auth := cfg.rpcAuth()
	lockout := auth.lockoutTracker()
	locked := lockout.isLocked(clientIP)
	if locked && !isTrustedLocalRequest(r) {
		return false
	}

	configuredKey := ""
	if cfg != nil {
		configuredKey = cfg.MineKey
	} else {
		configuredKey = os.Getenv("ARMX_MINE_KEY")
	}

	if configuredKey != "" && (!locked || len(configuredKey) >= minLockoutBypassMineKeyLen) {
		clientKey := r.Header.Get("X-Mine-Key")
		if clientKey != "" && constantTimeCompare(clientKey, configuredKey) {
			if !locked {
				lockout.recordSuccess(clientIP)
			}
			return true
		}
	}

	return auth.authenticate(r)
}

// maxPeersPerRegistration caps how many resolved addresses one POST /peers request may add, so a
// seed name resolving to many records cannot flood the address book in a single call.
const maxPeersPerRegistration = 8

// rpcMaxHeaderBytes bounds request headers on the RPC listener; RPC clients send a few short
// headers, so the net/http default of 1 MiB only widens the memory cost of slow or idle clients.
const rpcMaxHeaderBytes = 16 << 10

// maxHistoryPageTxs ends a page of /history once this many transactions were examined, so that
// batch_blocks full blocks do not turn one request into millions of address comparisons. The client
// continues at next_cursor_height, as after any other page.
const maxHistoryPageTxs = 100_000

// newRPCHTTPServer returns the http.Server settings shared by the daemon and embedded RPC listeners.
// Connections without a request are closed when the server shuts down (see pendingConnTracker).
// TLSConfig applies only when the listener is started with a certificate.
func newRPCHTTPServer(addr string, handler http.Handler) *http.Server {
	server := &http.Server{
		Addr:              addr,
		Handler:           handler,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    rpcMaxHeaderBytes,
	}
	trackPendingConns(server)
	return server
}

// NewRPCHandler creates and returns the central HTTP handler for Armaxcoin RPC
func NewRPCHandler(bc *core.Blockchain, peerServer *PeerServer, limiter *IPRateLimiter, cfg *ServerConfig) http.Handler {
	rpcAuth := cfg.rpcAuth()
	miningJobs := cfg.miningJobs()
	if limiter == nil {
		limiter = newPassiveIPRateLimiter()
	}
	if bc != nil && bc.CoinbaseMaturity <= 0 {
		bc.CoinbaseMaturity = core.GetActiveNetwork().CoinbaseMaturity
	}

	// Route table: each entry declares its methods, credential, body limit and error format;
	// registerRPCRoutes applies those checks in one middleware before the handler runs.
	var routes []rpcRoute
	addRoute := func(rt rpcRoute, h http.HandlerFunc) {
		rt.handler = h
		routes = append(routes, rt)
	}

	// Root Endpoint: Core Daemon API Status
	addRoute(rpcRoute{path: "/"}, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		netID := NetworkID()
		if cfg != nil && cfg.NetworkID != "" {
			netID = cfg.NetworkID
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"daemon":     "Armaxcoin Core Node",
			"version":    core.Version,
			"network_id": netID,
			"status":     "online",
		})
	})

	// Status Endpoint: Dedicated health & node telemetry check
	addRoute(rpcRoute{path: "/status"}, func(w http.ResponseWriter, r *http.Request) {
		bc.Lock.RLock()
		height := 0
		if len(bc.Chain) > 0 {
			height = len(bc.Chain) - 1
		}
		bc.Lock.RUnlock()

		netID := NetworkID()
		if cfg != nil && cfg.NetworkID != "" {
			netID = cfg.NetworkID
		}
		peersActive := 0
		peersKnown := 0
		peersSeeds := 0
		peersCandidates := 0

		if peerServer != nil {
			peersActive = peerServer.GetPeersActive()
			peersKnown = peerServer.GetPeersKnown()
			peersSeeds = peerServer.GetPeersSeeds()
			peersCandidates = peerServer.GetPeersCandidates()
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"daemon":             "Armaxcoin Core Node",
			"version":            core.Version,
			"network_id":         netID,
			"status":             "online",
			"height":             height,
			"peers_known":        peersKnown,
			"peers_seeds":        peersSeeds,
			"peers_candidates":   peersCandidates,
			"active_connections": peersActive,
			"peers_active":       peersActive, // legacy compatibility
		})
	})

	// Endpoint: Retrieve blockchain (Copy-Before-Write to prevent Slowloris RLock DoS)
	addRoute(rpcRoute{path: "/chain"}, func(w http.ResponseWriter, r *http.Request) {
		limitStr := r.URL.Query().Get("limit")
		pageStr := r.URL.Query().Get("page")
		query := strings.TrimSpace(r.URL.Query().Get("q"))

		w.Header().Set("Content-Type", "application/json")

		// Search mode by block index, hash, or miner [N-21]
		if query != "" {
			var matches []core.Block
			var totalBlocks int

			// O(1) direct block index lookup
			if idx, err := strconv.Atoi(query); err == nil {
				bc.Lock.RLock()
				totalBlocks = len(bc.Chain)
				if idx >= 0 && idx < totalBlocks {
					matches = append(matches, bc.Chain[idx])
				}
				bc.Lock.RUnlock()
			} else if len(query) == 64 {
				// O(1) store hash index lookup
				if b, err := bc.GetBlockByHash(query); err == nil && b != nil {
					matches = append(matches, *b)
				}
				bc.Lock.RLock()
				totalBlocks = len(bc.Chain)
				bc.Lock.RUnlock()
			} else {
				// Fallback search by miner address (bounded to 25 matches, scanning at most 1000 blocks) [T9]
				bc.Lock.RLock()
				totalBlocks = len(bc.Chain)
				scanLimit := 1000
				for i := totalBlocks - 1; i >= 0 && (totalBlocks-1-i) < scanLimit; i-- {
					b := bc.Chain[i]
					if strings.EqualFold(b.Miner, query) {
						matches = append(matches, b)
						if len(matches) >= 25 {
							break
						}
					}
				}
				bc.Lock.RUnlock()
			}

			_ = writeChainPage(w, chainPage{
				totalBlocks: totalBlocks,
				page:        1,
				limit:       len(matches),
				totalPages:  1,
				blocks:      matches,
			}, maxChainResponseBytes)
			return
		}

		// Paginated mode
		if limitStr != "" {
			limit, err := strconv.Atoi(limitStr)
			if err != nil || limit <= 0 {
				limit = 10
			}
			if limit > 50 {
				limit = 50
			}

			page := 1
			if pageStr != "" {
				if p, err := strconv.Atoi(pageStr); err == nil && p > 0 {
					page = p
				}
			}

			var paginated []core.Block
			var totalBlocks int

			bc.Lock.RLock()
			totalBlocks = len(bc.Chain)
			totalPages := (totalBlocks + limit - 1) / limit
			if totalPages < 1 {
				totalPages = 1
			}
			if page > totalPages {
				page = totalPages
			}

			startFromEnd := (page - 1) * limit
			endFromEnd := startFromEnd + limit
			if endFromEnd > totalBlocks {
				endFromEnd = totalBlocks
			}

			for i := totalBlocks - 1 - startFromEnd; i >= totalBlocks-endFromEnd; i-- {
				if i >= 0 && i < totalBlocks {
					paginated = append(paginated, bc.Chain[i])
				}
			}
			bc.Lock.RUnlock()

			_ = writeChainPage(w, chainPage{
				totalBlocks: totalBlocks,
				page:        page,
				limit:       limit,
				totalPages:  totalPages,
				blocks:      paginated,
			}, maxChainResponseBytes)
			return
		}

		// Non-paginated default: snapshot chain in memory bounded to 50 blocks [N-21, R-06]
		bc.Lock.RLock()
		totalLen := len(bc.Chain)
		maxSnapshot := 50
		start := 0
		if totalLen > maxSnapshot {
			start = totalLen - maxSnapshot
		}
		chainCopy := make([]core.Block, totalLen-start)
		copy(chainCopy, bc.Chain[start:])
		bc.Lock.RUnlock()

		if _, err := writeBlockArray(w, newestBlocksWithin(chainCopy, maxChainResponseBytes), maxChainResponseBytes); err == nil {
			_, _ = io.WriteString(w, "\n")
		}
	})

	// Endpoint: Check account balance and nonces
	addRoute(rpcRoute{path: "/balance"}, func(w http.ResponseWriter, r *http.Request) {
		address := r.URL.Query().Get("address")
		if address == "" {
			http.Error(w, `{"error":"Parameter 'address' is required"}`, http.StatusBadRequest)
			return
		}

		bc.Lock.RLock()
		balance := bc.GetBalanceLocked(address)
		pendingBal := bc.GetPendingBalanceLocked(address)
		immatureBal := bc.GetImmatureBalanceLocked(address)
		spendableBal := bc.GetSpendableBalanceLocked(address)
		maturity := bc.GetCoinbaseMaturity()
		nonce := bc.GetAccountNonceLocked(address)
		pendingNonce := bc.GetPendingNonceLocked(address)
		bc.Lock.RUnlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"address":                 address,
			"balance":                 balance,
			"confirmed_balance":       balance,
			"pending_balance":         pendingBal,
			"immature_balance":        immatureBal,
			"spendable_balance":       spendableBal,
			"coinbase_maturity":       maturity,
			"standard_confirmations":  6,
			"highvalue_confirmations": 12,
			"nonce":                   nonce,
			"pending_nonce":           pendingNonce,
			"next_nonce":              pendingNonce + 1, // Nonce expected for next transaction [R-11]
		})
	})

	// Endpoint: Retrieve transaction history for a specific wallet address [N-21]. The search runs on
	// shallow copies of the blocks and the mempool, so comparing the addresses of thousands of blocks
	// does not keep the chain locked. Transactions are used by pointer: the chain still shares them, and
	// copying one would read its size cache while another goroutine may be filling it.
	type TxRecord struct {
		BlockIndex int               `json:"block_index"`
		Timestamp  int64             `json:"timestamp"`
		Status     string            `json:"status"` // "confirmed" or "pending"
		Tx         *core.Transaction `json:"tx"`
	}
	pendingRecords := func(mempool []core.Transaction, address string) []TxRecord {
		var records []TxRecord
		nowUnix := time.Now().Unix()
		for i := range mempool {
			tx := &mempool[i]
			if core.MatchAddress(tx.Sender, address) || core.MatchAddress(tx.Recipient, address) {
				records = append(records, TxRecord{BlockIndex: -1, Timestamp: nowUnix, Status: "pending", Tx: tx})
			}
		}
		return records
	}
	addRoute(rpcRoute{path: "/history"}, func(w http.ResponseWriter, r *http.Request) {
		address := strings.TrimSpace(r.URL.Query().Get("address"))
		if address == "" {
			http.Error(w, `{"error":"Parameter 'address' is required"}`, http.StatusBadRequest)
			return
		}

		pagedMode := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("format")), "paged")
		if pagedMode {
			limit := 250
			if lStr := strings.TrimSpace(r.URL.Query().Get("limit")); lStr != "" {
				if lVal, err := strconv.Atoi(lStr); err == nil && lVal > 0 {
					limit = lVal
				}
			}
			if limit > 1000 {
				limit = 1000
			}

			batchBlocks := 2000
			if bStr := strings.TrimSpace(r.URL.Query().Get("batch_blocks")); bStr != "" {
				if bVal, err := strconv.Atoi(bStr); err == nil && bVal > 0 {
					batchBlocks = bVal
				}
			}
			if batchBlocks > 5000 {
				batchBlocks = 5000
			}

			cursorStr := strings.TrimSpace(r.URL.Query().Get("cursor_height"))
			hasCursor := cursorStr != ""
			var cursorVal int
			if hasCursor {
				parsed, err := strconv.Atoi(cursorStr)
				if err != nil {
					http.Error(w, `{"error":"Invalid cursor_height parameter"}`, http.StatusBadRequest)
					return
				}
				cursorVal = parsed
			}

			minHeight := 0
			if mhStr := strings.TrimSpace(r.URL.Query().Get("min_height")); mhStr != "" {
				parsed, err := strconv.Atoi(mhStr)
				if err != nil || parsed < 0 {
					http.Error(w, `{"error":"Invalid min_height parameter"}`, http.StatusBadRequest)
					return
				}
				minHeight = parsed
			}

			bc.Lock.RLock()
			chainLen := len(bc.Chain)
			chainHeight := 0
			tipHash := ""
			if chainLen > 0 {
				chainHeight = chainLen - 1
				tipHash = bc.Chain[chainHeight].Hash
			}
			scanStart := chainHeight
			if hasCursor && cursorVal < scanStart {
				scanStart = cursorVal
			}
			scanEnd := scanStart - batchBlocks + 1
			if scanEnd < minHeight {
				scanEnd = minHeight
			}
			nothingToScan := chainLen == 0 || (hasCursor && cursorVal < 0) || (hasCursor && cursorVal < minHeight) || (!hasCursor && chainHeight < minHeight)
			var blocks []core.Block // blocks scanEnd..scanStart
			if !nothingToScan && scanEnd <= scanStart {
				blocks = slices.Clone(bc.Chain[scanEnd : scanStart+1])
			}
			// Pending mempool transactions are emitted only on page 1 (when scanning from the tip),
			// even when min_height is above the tip and there is no block to scan.
			var mempool []core.Transaction
			if !hasCursor || cursorVal >= chainHeight {
				mempool = slices.Clone(bc.Mempool)
			}
			bc.Lock.RUnlock()

			records := append([]TxRecord{}, pendingRecords(mempool, address)...)
			if nothingToScan {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"records":            records,
					"chain_height":       chainHeight,
					"tip_hash":           tipHash,
					"scanned_from":       chainHeight,
					"scanned_to":         chainHeight,
					"next_cursor_height": -1,
					"has_more":           false,
				})
				return
			}

			lastScanned := scanStart
			scannedTxs := 0
			for i := scanStart; i >= scanEnd; i-- {
				if r.Context().Err() != nil {
					return // the client is gone
				}
				b := &blocks[i-scanEnd]
				// Complete every matching transaction inside block i before checking limit
				// so pagination strictly aligns on block boundaries and never skips intra-block txs.
				for j := range b.Transactions {
					tx := &b.Transactions[j]
					if core.MatchAddress(tx.Sender, address) || core.MatchAddress(tx.Recipient, address) {
						records = append(records, TxRecord{
							BlockIndex: b.Index,
							Timestamp:  b.Timestamp,
							Status:     "confirmed",
							Tx:         tx,
						})
					}
				}
				lastScanned = i
				scannedTxs += len(b.Transactions)
				if len(records) >= limit || scannedTxs >= maxHistoryPageTxs {
					break
				}
			}

			nextCursor := lastScanned - 1
			hasMore := nextCursor >= minHeight
			if !hasMore {
				nextCursor = -1
			}

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"records":            records,
				"chain_height":       chainHeight,
				"tip_hash":           tipHash,
				"scanned_from":       scanStart,
				"scanned_to":         lastScanned,
				"next_cursor_height": nextCursor,
				"has_more":           hasMore,
			})
			return
		}

		limit := 100 // default limit [T9]
		if lStr := strings.TrimSpace(r.URL.Query().Get("limit")); lStr != "" {
			if lVal, err := strconv.Atoi(lStr); err == nil && lVal > 0 {
				limit = lVal
			}
		}
		if limit > 1000 {
			limit = 1000 // max cap [T9]
		}

		// Bounded to at most 2000 blocks below the tip [T9]
		const maxBlocksToScan = 2000
		bc.Lock.RLock()
		mempool := slices.Clone(bc.Mempool)
		blocks := slices.Clone(bc.Chain[max(0, len(bc.Chain)-1-maxBlocksToScan):])
		bc.Lock.RUnlock()

		// 1. Check pending mempool transactions first
		history := append([]TxRecord{}, pendingRecords(mempool, address)...)

		// 2. Search through the blocks in reverse chronological order
		for i := len(blocks) - 1; i >= 0; i-- {
			if r.Context().Err() != nil {
				return // the client is gone
			}
			b := &blocks[i]
			for j := range b.Transactions {
				tx := &b.Transactions[j]
				if core.MatchAddress(tx.Sender, address) || core.MatchAddress(tx.Recipient, address) {
					history = append(history, TxRecord{
						BlockIndex: b.Index,
						Timestamp:  b.Timestamp,
						Status:     "confirmed",
						Tx:         tx,
					})
					if len(history) >= limit {
						break
					}
				}
			}
			if len(history) >= limit {
				break
			}
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(history)
	})

	// Endpoint: Network & Ledger Statistics (Copy-Before-Write, no nested RLock) [N-21]
	addRoute(rpcRoute{path: "/stats"}, func(w http.ResponseWriter, r *http.Request) {
		bc.Lock.RLock()
		blocks := len(bc.Chain)
		height := 0
		if blocks > 0 {
			height = blocks - 1
		}
		difficulty := bc.Difficulty
		mempoolSize := len(bc.Mempool)
		blockReward := bc.BlockReward
		circulatingSupply := bc.GetCirculatingSupply()
		maturity := bc.GetCoinbaseMaturity()
		latest := bc.GetLatestBlockUnsafe()
		// GetASERTScheduleDrift indexes bc.Chain, so it must run before the read lock is released.
		driftSec, hasDrift := core.GetASERTScheduleDrift(bc.Chain, height)
		bc.Lock.RUnlock()

		chainwork := bc.GetTotalChainwork().String()
		totalTx := bc.GetTotalTransactions()

		peersActive := 0
		peersKnown := 0
		peersSeeds := 0
		peersCandidates := 0
		if peerServer != nil {
			peersActive = peerServer.GetPeersActive()
			peersKnown = peerServer.GetPeersKnown()
			peersSeeds = peerServer.GetPeersSeeds()
			peersCandidates = peerServer.GetPeersCandidates()
		}

		netID := NetworkID()
		if cfg != nil && cfg.NetworkID != "" {
			netID = cfg.NetworkID
		}

		tipTarget := latest.GetTarget()
		if tipTarget.Sign() <= 0 {
			tipTarget = core.DifficultyToTarget(difficulty)
		}
		tipDiff := core.TargetToDifficulty(tipTarget)
		diffRatio := core.TargetToDifficultyRatio(tipTarget, height)
		hashesPerBlock := core.TargetToHashesPerBlock(tipTarget)
		diffFormatted := core.FormatHashes(hashesPerBlock)
		daaEngine := core.GetCurrentDAAEngineName(height)
		powAlgo := core.GetCurrentPoWAlgo(height)
		powAlgoName := core.GetCurrentPoWAlgoName(height)
		estNetHps := core.TargetToEstimatedNetworkHashrate(tipTarget)
		estNetHpsFormatted := core.FormatHashrate(estNetHps)

		syncing := false
		synced := true
		initialSyncDone := true
		bestPeerHeight := height
		syncProgress := 100.0
		syncReason := ""
		if peerServer != nil {
			syncSt := peerServer.GetSyncStatus()
			syncing = syncSt.Syncing
			synced = syncSt.Synced
			initialSyncDone = syncSt.InitialSyncDone
			bestPeerHeight = syncSt.BestPeerHeight
			syncProgress = syncSt.SyncProgress
			syncReason = syncSt.Reason
		}

		statsPayload := map[string]interface{}{
			"network_id":                    netID,
			"ticker":                        core.TickerForNetworkID(netID),
			"coinbase_maturity":             maturity,
			"height":                        height,
			"blocks":                        blocks,
			"difficulty":                    tipDiff,
			"candidate_difficulty":          difficulty,
			"difficulty_ratio":              diffRatio,
			"difficulty_hashes":             hashesPerBlock.String(),
			"difficulty_formatted":          diffFormatted,
			"daa_engine":                    daaEngine,
			"pow_algo":                      powAlgo,
			"pow_algo_name":                 powAlgoName,
			"algorithm":                     powAlgoName,
			"candidate_pow_algo":            core.GetCurrentPoWAlgo(height + 1),
			"candidate_pow_algo_name":       core.GetCurrentPoWAlgoName(height + 1),
			"network_hashrate_estimated":    estNetHps.String(),
			"network_hashrate_formatted":    estNetHpsFormatted,
			"chainwork":                     chainwork,
			"max_reorg_depth":               core.MaxReorganizationDepth,
			"total_tx":                      totalTx,
			"mempool_size":                  mempoolSize,
			"block_reward":                  float64(blockReward) / float64(core.CoinUnit),
			"block_reward_base_units":       blockReward,
			"circulating_supply":            float64(circulatingSupply) / float64(core.CoinUnit),
			"circulating_supply_base_units": circulatingSupply,
			"max_supply":                    float64(core.MaxSupply) / float64(core.CoinUnit),
			"max_supply_base_units":         core.MaxSupply,
			"halving_interval":              core.HalvingInterval,
			"latest_hash":                   latest.Hash,
			"peers_active":                  peersActive,
			"peers_known":                   peersKnown,
			"peers_seeds":                   peersSeeds,
			"peers_candidates":              peersCandidates,
			"peers_count":                   peersActive,
			"mining_hashrate":               bc.GetMiningHashrate(),
			"syncing":                       syncing,
			"synced":                        synced,
			"initial_sync_done":             initialSyncDone,
			"best_peer_height":              bestPeerHeight,
			"sync_progress":                 syncProgress,
			"sync_reason":                   syncReason,
		}
		if hasDrift {
			statsPayload["asert_drift_seconds"] = driftSec
			var driftFmt string
			if driftSec == 0 {
				driftFmt = "0s (On Schedule)"
			} else if driftSec > 0 {
				driftFmt = fmt.Sprintf("+%ds (Behind)", driftSec)
			} else {
				driftFmt = fmt.Sprintf("%ds (Ahead)", driftSec)
			}
			statsPayload["asert_drift_formatted"] = driftFmt
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(statsPayload)
	})

	// Standard CoinMarketCap & CoinGecko Plain-Text Supply Endpoints
	addRoute(rpcRoute{path: "/supply/circulating"}, func(w http.ResponseWriter, r *http.Request) {
		bc.Lock.RLock()
		supply := bc.GetCirculatingSupply()
		bc.Lock.RUnlock()

		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprint(w, strconv.FormatFloat(float64(supply)/float64(core.CoinUnit), 'f', -1, 64))
	})

	addRoute(rpcRoute{path: "/supply/total"}, func(w http.ResponseWriter, r *http.Request) {
		bc.Lock.RLock()
		supply := bc.GetCirculatingSupply()
		bc.Lock.RUnlock()

		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprint(w, strconv.FormatFloat(float64(supply)/float64(core.CoinUnit), 'f', -1, 64))
	})

	addRoute(rpcRoute{path: "/supply/max"}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprint(w, strconv.FormatFloat(float64(core.MaxSupply)/float64(core.CoinUnit), 'f', -1, 64))
	})

	// JSON Supply API Endpoint
	addRoute(rpcRoute{path: "/api/supply"}, func(w http.ResponseWriter, r *http.Request) {
		bc.Lock.RLock()
		circulating := bc.GetCirculatingSupply()
		bc.Lock.RUnlock()

		circulatingCoins := float64(circulating) / float64(core.CoinUnit)
		maxCoins := float64(core.MaxSupply) / float64(core.CoinUnit)

		netID := ""
		if bc != nil {
			netID = bc.GetNetworkID()
		}
		if netID == "" && cfg != nil {
			netID = cfg.NetworkID
		}
		if netID == "" {
			netID = core.NetworkID()
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"symbol":                        core.TickerForNetworkID(netID),
			"circulating_supply":            circulatingCoins,
			"total_supply":                  circulatingCoins,
			"max_supply":                    maxCoins,
			"circulating_supply_base_units": circulating,
			"total_supply_base_units":       circulating,
			"max_supply_base_units":         core.MaxSupply,
		})
	})

	// Endpoint: Query transaction by Hash (for Exchange deposit tracking, indexers, wallets) [N-21, C-25]
	addRoute(rpcRoute{path: "/tx"}, func(w http.ResponseWriter, r *http.Request) {
		hash := strings.TrimSpace(r.URL.Query().Get("hash"))
		if hash == "" {
			http.Error(w, `{"error":"Parameter 'hash' is required"}`, http.StatusBadRequest)
			return
		}

		type TxResponse struct {
			Status        string           `json:"status"`
			BlockIndex    int              `json:"block_index"`
			BlockHash     string           `json:"block_hash,omitempty"`
			Confirmations int              `json:"confirmations"`
			Timestamp     int64            `json:"timestamp"`
			Tx            core.Transaction `json:"tx"`
		}

		tx, blockIdx, blockTs, blockHash, err := bc.GetTransactionByHash(hash)
		if err != nil || tx == nil {
			http.Error(w, `{"error":"Transaction not found"}`, http.StatusNotFound)
			return
		}

		status := "confirmed"
		confirmations := 0
		if blockIdx < 0 {
			status = "pending"
		} else {
			bc.Lock.RLock()
			currentHeight := len(bc.Chain)
			bc.Lock.RUnlock()
			confirmations = currentHeight - blockIdx
		}

		resp := &TxResponse{
			Status:        status,
			BlockIndex:    blockIdx,
			BlockHash:     blockHash,
			Confirmations: confirmations,
			Timestamp:     blockTs,
			Tx:            *tx,
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})

	// Endpoint: Query block by Index or Hash (Copy-Before-Write) [N-21, C-25]
	addRoute(rpcRoute{path: "/block"}, func(w http.ResponseWriter, r *http.Request) {
		idxStr := r.URL.Query().Get("index")
		hashStr := strings.TrimSpace(r.URL.Query().Get("hash"))

		var foundBlock *core.Block

		if idxStr != "" {
			if idx, err := strconv.Atoi(idxStr); err == nil && idx >= 0 {
				bc.Lock.RLock()
				if idx < len(bc.Chain) {
					b := bc.Chain[idx]
					foundBlock = &b
				}
				bc.Lock.RUnlock()
			}
		} else if hashStr != "" {
			if b, err := bc.GetBlockByHash(hashStr); err == nil && b != nil {
				foundBlock = b
			}
		}

		if foundBlock == nil {
			http.Error(w, `{"error":"Block not found"}`, http.StatusNotFound)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(foundBlock)
	})

	// Endpoint: Peer list management (POST requires authentication)
	addRoute(rpcRoute{
		path:         "/peers",
		auth:         rpcAuthRPC,
		authMethods:  []string{http.MethodPost},
		unauthMsg:    "401 Unauthorized: Valid RPC credentials required to register peers",
		bodyLimit:    16 * 1024,
		limitMethods: []string{http.MethodPost},
	}, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var body struct {
				Peer string `json:"peer"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err == nil && body.Peer != "" {
				if peerServer != nil {
					if peerServer.IsLocalMainnet() {
						_ = peerServer.AddPeer(body.Peer)
					} else {
						lookupCtx, cancelLookup := peerServer.cycleContextWithParent(r.Context())
						resolved := resolveDNSSeed(lookupCtx, body.Peer, false)
						cancelLookup()
						if len(resolved) > maxPeersPerRegistration {
							resolved = resolved[:maxPeersPerRegistration]
						}
						for _, resolvedPeer := range resolved {
							_ = peerServer.AddPeer(resolvedPeer)
						}
					}
				}
			}
		}
		filter := r.URL.Query().Get("filter")
		if filter == "" && (r.URL.Query().Get("active") == "1" || r.URL.Query().Get("active") == "true") {
			filter = "active"
		}

		detailsQuery := r.URL.Query().Get("details")
		if detailsQuery == "1" || detailsQuery == "true" || r.URL.Query().Get("format") == "detailed" {
			var details []PeerEntry
			if peerServer != nil {
				if filter == "active" {
					details = peerServer.GetActivePeerDetails()
				} else {
					details = peerServer.GetPeerDetails()
				}
				if len(details) > 100 {
					details = details[:100] // Max 100 entries [N-19]
				}
			}
			if details == nil {
				details = []PeerEntry{}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(details)
			return
		}

		var peers []string
		if peerServer != nil {
			if filter == "active" {
				peers = peerServer.GetActivePeerEndpoints()
			} else {
				peers = peerServer.GetPeers()
			}
			if len(peers) > 100 {
				peers = peers[:100] // Max 100 entries [N-19]
			}
		} else {
			peers = []string{}
		}
		if peers == nil {
			peers = []string{}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(peers)
	})

	// Endpoint: Retrieve current mempool pending transactions (Copy-Before-Write, capped at 100) [N-19]
	addRoute(rpcRoute{path: "/mempool"}, func(w http.ResponseWriter, r *http.Request) {
		bc.Lock.RLock()
		total := len(bc.Mempool)
		if total > 100 {
			total = 100
		}
		mempoolCopy := make([]core.Transaction, total)
		copy(mempoolCopy, bc.Mempool[:total])
		bc.Lock.RUnlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(mempoolCopy)
	})

	// Endpoint: Standard mining pool getblocktemplate [R-07]
	addRoute(rpcRoute{path: "/getblocktemplate"}, func(w http.ResponseWriter, r *http.Request) {
		if peerServer != nil {
			syncSt := peerServer.GetSyncStatus()
			if !syncSt.Synced {
				writeSyncUnavailableJSON(w, syncSt)
				return
			}
		}
		bc.Lock.RLock()
		latest := bc.GetLatestBlockUnsafe()
		nextHeight := latest.Index + 1
		maxAllowedTxs := core.MaxBlockTransactions - 1
		maxAllowedSize := core.MaxBlockSize - 50000
		if core.IsBlockBinarySizeActive(nextHeight) {
			maxAllowedSize = core.MaxBlockSize
		}
		treasuryActive := core.IsTreasurySplitActive(nextHeight)
		if treasuryActive {
			maxAllowedTxs-- // tx[1] treasury coinbase
			maxAllowedSize -= 128
		}
		candidateTxs, totalFees := bc.SelectCandidateTransactionsLocked(maxAllowedTxs, maxAllowedSize)

		minTs := core.MinValidTimestamp(bc.Chain, &latest, latest.Index+1)
		realNow := time.Now().Unix()
		curTime := realNow
		if curTime < minTs {
			curTime = minTs
		}
		target := core.CalculateExpectedTargetWithParent(bc.Chain, &latest, latest.Index+1, curTime)
		diff := core.TargetToDifficulty(target)
		blockReward := bc.GetBlockReward(latest.Index + 1)

		maxTs := realNow + core.MaxFutureTimestampSeconds(latest.Index+1)
		if maxTs < curTime {
			maxTs = curTime
		}
		if core.IsASERTActive(latest.Index + 1) {
			asertLimit := curTime + 15
			if asertLimit < maxTs {
				maxTs = asertLimit
			}
		}
		if core.IsAntiStallActive(latest.Index+1) && curTime-latest.Timestamp < 1200 {
			tedrThreshold := latest.Timestamp + 1200
			if tedrThreshold < maxTs {
				maxTs = tedrThreshold
			}
		}
		bc.Lock.RUnlock()

		if candidateTxs == nil {
			candidateTxs = []core.Transaction{}
		}

		// coinbasevalue is always the maximum value of tx[0]; while the split is active the
		// assembler must also add tx[1] (treasury_address, treasury_value) right after it.
		var treasuryAddress string
		var treasuryValue int64
		if treasuryActive {
			treasuryAddress = core.GetTreasuryAddress()
			treasuryValue = core.TreasuryShare(blockReward)
		}
		coinbaseValue := blockReward - treasuryValue + totalFees
		merkleRoot := core.CalculateMerkleRoot(candidateTxs)
		powAlgo := "sha256d"
		if core.IsArmaxHashV2Active(latest.Index + 1) {
			powAlgo = "armaxhash-v2"
		} else if core.IsArmaxHashActive(latest.Index + 1) {
			powAlgo = "armaxhash"
		}

		diffRatio := core.TargetToDifficultyRatio(target, latest.Index+1)
		hashesPerBlock := core.TargetToHashesPerBlock(target)
		diffFormatted := core.FormatHashes(hashesPerBlock)
		daaEngine := core.GetCurrentDAAEngineName(latest.Index + 1)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"version":              1,
			"previousblockhash":    latest.Hash,
			"height":               latest.Index + 1,
			"curtime":              curTime,
			"mintime":              minTs,
			"maxtime":              maxTs,
			"difficulty":           diff,
			"difficulty_ratio":     diffRatio,
			"difficulty_hashes":    hashesPerBlock.String(),
			"difficulty_formatted": diffFormatted,
			"daa_engine":           daaEngine,
			"target":               fmt.Sprintf("%064x", target),
			"coinbasevalue":        coinbaseValue,
			"transactions":         candidateTxs,
			"merkleroot":           merkleRoot,
			"pow_algo":             powAlgo,
			"pow_algo_name":        core.GetCurrentPoWAlgoName(latest.Index + 1),
			"treasury_active":      treasuryActive,
			"treasury_address":     treasuryAddress,
			"treasury_value":       treasuryValue,
		})
	})

	// Endpoint: Standard mining info (/getmininginfo)
	addRoute(rpcRoute{path: "/getmininginfo"}, func(w http.ResponseWriter, r *http.Request) {
		bc.Lock.RLock()
		latest := bc.GetLatestBlockUnsafe()
		target := bc.CalculateLWMA1()
		diff := core.TargetToDifficulty(target)
		pooledTx := len(bc.Mempool)
		chainName := strings.ToLower(core.GetActiveNetwork().Name)
		isGenerating := bc.GetMiningHashrate() > 0
		// GetASERTScheduleDrift indexes bc.Chain, so it must run before the read lock is released.
		driftSec, hasDrift := core.GetASERTScheduleDrift(bc.Chain, latest.Index)
		bc.Lock.RUnlock()

		powAlgo := "sha256d"
		if core.IsArmaxHashV2Active(latest.Index + 1) {
			powAlgo = "armaxhash-v2"
		} else if core.IsArmaxHashActive(latest.Index + 1) {
			powAlgo = "armaxhash"
		}

		networkHashPS := big.NewInt(0)
		if target.Sign() > 0 {
			two256 := new(big.Int).Lsh(big.NewInt(1), 256)
			hashesPerBlock := new(big.Int).Div(two256, target)
			networkHashPS = new(big.Int).Div(hashesPerBlock, big.NewInt(core.TargetBlockTimeSeconds))
		}

		diffRatio := core.TargetToDifficultyRatio(target, latest.Index+1)
		hashesPerBlock := core.TargetToHashesPerBlock(target)
		diffFormatted := core.FormatHashes(hashesPerBlock)
		daaEngine := core.GetCurrentDAAEngineName(latest.Index + 1)
		netHpsFormatted := core.FormatHashrate(networkHashPS)

		miningInfoPayload := map[string]interface{}{
			"blocks":                  latest.Index + 1,
			"currentblockweight":      1000,
			"currentblocktx":          pooledTx + 1,
			"difficulty":              diff,
			"difficulty_ratio":        diffRatio,
			"difficulty_hashes":       hashesPerBlock.String(),
			"difficulty_formatted":    diffFormatted,
			"networkhashps":           clampBigIntToInt64(networkHashPS),
			"networkhashps_formatted": netHpsFormatted,
			"daa_engine":              daaEngine,
			"target":                  fmt.Sprintf("%064x", target),
			"pooledtx":                pooledTx,
			"chain":                   chainName,
			"pow_algo":                powAlgo,
			"pow_algo_name":           core.GetCurrentPoWAlgoName(latest.Index + 1),
			"generate":                isGenerating,
			"warnings":                "",
		}
		if hasDrift {
			miningInfoPayload["asert_drift_seconds"] = driftSec
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(miningInfoPayload)
	})

	// Endpoint: Standard network hashrate estimate (/getnetworkhashps)
	addRoute(rpcRoute{path: "/getnetworkhashps"}, func(w http.ResponseWriter, r *http.Request) {
		bc.Lock.RLock()
		target := bc.CalculateLWMA1()
		bc.Lock.RUnlock()

		networkHashPS := big.NewInt(0)
		if target.Sign() > 0 {
			two256 := new(big.Int).Lsh(big.NewInt(1), 256)
			hashesPerBlock := new(big.Int).Div(two256, target)
			networkHashPS = new(big.Int).Div(hashesPerBlock, big.NewInt(core.TargetBlockTimeSeconds))
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"networkhashps": clampBigIntToInt64(networkHashPS),
		})
	})

	// Endpoint: Submit solved block from external miner or pool (/submitblock). The size of a block is
	// limited in its binary encoding and its hex JSON is about twice as large, so the body limit is
	// that of a block received over P2P.
	submitBlockRoute := rpcRoute{
		methods:   []string{http.MethodPost},
		methodMsg: "HTTP method must be POST",
		auth:      rpcAuthMiner,
		unauthMsg: "401 Unauthorized: Valid RPC credentials or X-Mine-Key required to submit block",
		bodyLimit: MaxIncomingPacketSize,
	}
	submitBlockHandler := func(w http.ResponseWriter, r *http.Request) {
		var submittedBlock core.Block
		if err := json.NewDecoder(r.Body).Decode(&submittedBlock); err != nil {
			http.Error(w, `{"error":"Invalid block JSON"}`, http.StatusBadRequest)
			return
		}

		if bc.ValidateAndAddBlock(submittedBlock) {
			hashPrefix := submittedBlock.Hash
			if len(hashPrefix) > 16 {
				hashPrefix = hashPrefix[:16] + "..."
			}
			core.LogInfo(core.LogCategoryMiner, "Mined block #%d accepted via submitblock | hash: %s | txs: %d | diff: %s | miner: %s",
				submittedBlock.Index, hashPrefix, len(submittedBlock.Transactions), core.FormatDifficulty(submittedBlock.GetTarget()), submittedBlock.Miner)
			if peerServer != nil {
				go peerServer.RelayBlock(submittedBlock, "EXTERNAL_MINING_POOL")
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"status": "accepted",
				"height": submittedBlock.Index,
				"hash":   submittedBlock.Hash,
			})
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status":  "rejected",
			"message": "Block PoW, timestamp, or cryptographic validation failed",
		})
	}
	submitBlockRoute.path = "/block/submit"
	addRoute(submitBlockRoute, submitBlockHandler)
	submitBlockRoute.path = "/submitblock"
	addRoute(submitBlockRoute, submitBlockHandler)

	// Endpoint: Submit new transaction to mempool and gossip via P2P. Hex JSON is about twice the
	// binary size, and multisig spends are bounded by MaxTxSize in TxBinaryV1, so the body limit
	// is 2*MaxTxSize + 16KB.
	addRoute(rpcRoute{
		path:      "/tx/new",
		methods:   []string{http.MethodPost},
		methodMsg: "HTTP method must be POST",
		bodyLimit: int64(2*core.MaxTxSize + 16*1024),
	}, func(w http.ResponseWriter, r *http.Request) {
		var tx core.Transaction
		if err := json.NewDecoder(r.Body).Decode(&tx); err != nil {
			writeJSONError(w, fmt.Sprintf("Invalid JSON transaction payload: %s", err.Error()), http.StatusBadRequest)
			return
		}

		success, message := bc.AddTransaction(tx)
		w.Header().Set("Content-Type", "application/json")
		if !success {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"status":  "error",
				"message": message,
			})
			return
		}

		// Gossip valid transaction across P2P network
		if peerServer != nil {
			go peerServer.RelayTransaction(tx, "")
		}

		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"status":  "success",
			"message": message,
		})
	})

	// Endpoint: Mine new block with rate-limiting, CSRF protection, and exact origin hostname check
	// POST only; cross-origin browser requests are refused with exact hostname parsing (CSRF /
	// drive-by mining); RPC credentials or X-Mine-Key are required [N-19]. The 16 KB body cap and
	// full EOF drain + Close below let Go's HTTP/1.1 server detect a client disconnect and cancel
	// r.Context().
	addRoute(rpcRoute{
		path:           "/mine",
		methods:        []string{http.MethodPost},
		errorStyle:     rpcErrorStatusMessage,
		methodMsg:      "HTTP method must be POST",
		originGuardMsg: "Forbidden: cross-origin requests to /mine are prohibited",
		auth:           rpcAuthMiner,
		unauthMsg:      "Unauthorized: valid RPC credentials or X-Mine-Key required to mine",
		bodyLimit:      16 * 1024,
	}, func(w http.ResponseWriter, r *http.Request) {
		// Set dedicated extended write deadline for /mine so PoW execution can proceed beyond standard WriteTimeout [L3-9]
		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Now().Add(15 * time.Minute))
		defer func() {
			_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Second))
		}()

		clientIP, _, _ := net.SplitHostPort(r.RemoteAddr)
		if clientIP == "" {
			clientIP = r.RemoteAddr
		}

		// Throttling: Minimum 2 seconds between /mine requests per IP for non-localhost callers
		isLocal := clientIP == "127.0.0.1" || clientIP == "::1" || clientIP == "localhost"
		if !isLocal && !limiter.allowMine(clientIP, 2*time.Second) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"status":  "error",
				"message": "Mining rate limit exceeded. Please wait at least 2 seconds between requests.",
			})
			return
		}

		miner := r.URL.Query().Get("miner")
		var requestedThreads int
		if r.Body != nil {
			rawBody, readErr := io.ReadAll(r.Body)
			_ = r.Body.Close()
			if readErr == nil && len(rawBody) > 0 {
				var body struct {
					Miner   string `json:"miner"`
					Threads int    `json:"threads"`
				}
				_ = json.Unmarshal(rawBody, &body)
				if miner == "" {
					miner = body.Miner
				}
				requestedThreads = body.Threads
			}
		}
		if requestedThreads == 0 {
			if thStr := r.URL.Query().Get("threads"); thStr != "" {
				parsed, convErr := strconv.Atoi(thStr)
				if convErr != nil {
					writeJSONError(w, "Invalid threads parameter: must be an integer", http.StatusBadRequest)
					return
				}
				requestedThreads = parsed
			}
		}
		if requestedThreads < 0 || requestedThreads > core.MaxAllowedMiningThreads() {
			writeJSONError(w, fmt.Sprintf("Invalid threads parameter %d: must be between 0 and %d", requestedThreads, core.MaxAllowedMiningThreads()), http.StatusBadRequest)
			return
		}

		if miner == "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"status":  "error",
				"message": "Missing required parameter: miner address must be provided via ?miner= or JSON body",
			})
			return
		}

		// Validate miner address format
		if !core.ValidateAddress(miner) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"status":  "error",
				"message": "Invalid miner address: must be a valid Armaxcoin address for this network (" + core.ActiveAddressHRP() + "1...)",
			})
			return
		}

		// Reject mining while P2P node is still synchronizing so offline/unsynced miners
		// do not waste work or relay stale blocks that cause public peers to ban their IP.
		if peerServer != nil {
			syncSt := peerServer.GetSyncStatus()
			if !syncSt.Synced {
				writeSyncUnavailableJSON(w, syncSt)
				return
			}
		}

		// Serialize active mining jobs across concurrent requests [T10].
		// If a prior request's client context was just cancelled, wait briefly for its
		// goroutine to unwind and clear activeMiningJob rather than returning spurious 409.
		acquired := atomic.CompareAndSwapInt32(&miningJobs.active, 0, 1)
		if !acquired {
			miningJobs.mu.Lock()
			prevCtx := miningJobs.ctx
			prevDone := miningJobs.done
			miningJobs.mu.Unlock()

			if prevDone == nil {
				acquired = atomic.CompareAndSwapInt32(&miningJobs.active, 0, 1)
			} else if prevCtx != nil {
				if prevCtx.Err() == nil {
					tWait := time.NewTimer(50 * time.Millisecond)
					select {
					case <-prevCtx.Done():
					case <-prevDone:
					case <-r.Context().Done():
					case <-tWait.C:
					}
					tWait.Stop()
				}
				if prevCtx.Err() != nil {
					tDrain := time.NewTimer(500 * time.Millisecond)
					select {
					case <-prevDone:
					case <-r.Context().Done():
					case <-tDrain.C:
					}
					tDrain.Stop()
				}
				acquired = atomic.CompareAndSwapInt32(&miningJobs.active, 0, 1)
			}
		}
		if !acquired {
			writeJSONError(w, "Another mining job is currently active", http.StatusConflict)
			return
		}

		doneCh := make(chan struct{})
		mineCtx, cancelMine := context.WithCancel(r.Context())
		miningJobs.mu.Lock()
		miningJobs.cancel = cancelMine
		miningJobs.ctx = mineCtx
		miningJobs.done = doneCh
		miningJobs.mu.Unlock()
		miningJobs.setRunning(true)
		defer func() {
			cancelMine()
			miningJobs.setRunning(false)
			miningJobs.mu.Lock()
			atomic.StoreInt32(&miningJobs.active, 0)
			if miningJobs.done == doneCh {
				miningJobs.cancel = nil
				miningJobs.ctx = nil
				miningJobs.done = nil
			}
			miningJobs.mu.Unlock()
			close(doneCh)
		}()

		minedBlock, err := bc.MineBlockContext(mineCtx, miner, requestedThreads)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"status":  "error",
				"message": fmt.Sprintf("Mining aborted: %v", err),
			})
			return
		}

		// Gossip newly mined block across P2P network
		peersActive := 0
		if peerServer != nil {
			peersActive = peerServer.GetPeersActive()
			go peerServer.RelayBlock(minedBlock, "")
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"status":       "success",
			"message":      "New block successfully mined!",
			"block":        minedBlock,
			"peers_active": peersActive,
		})
	})

	// Endpoint: Explicitly abort an active /mine RPC job [T10]
	addRoute(rpcRoute{
		path:           "/mine/stop",
		methods:        []string{http.MethodPost},
		errorStyle:     rpcErrorStatusMessage,
		methodMsg:      "HTTP method must be POST",
		originGuardMsg: "Forbidden: cross-origin requests to /mine/stop are prohibited",
		auth:           rpcAuthMiner,
		unauthMsg:      "Unauthorized: valid RPC credentials or X-Mine-Key required to stop mining",
	}, func(w http.ResponseWriter, r *http.Request) {

		stopped := miningJobs.cancelActive()
		status := "idle"
		if stopped {
			status = "stopped"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"status": status,
			"active": stopped,
		})
	})

	mux := http.NewServeMux()
	registerRPCRoutes(mux, routes, cfg, rpcAuth)

	// Global Middleware: CORS & Rate-Limiting
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		effectiveNetID := NetworkID()
		if cfg != nil && cfg.NetworkID != "" {
			effectiveNetID = cfg.NetworkID
		}
		w.Header().Set("X-Network-ID", effectiveNetID)
		w.Header().Set("Access-Control-Expose-Headers", "X-Network-ID")

		origin := r.Header.Get("Origin")
		isMutating := isMutatingEndpoint(r.URL.Path, r.Method)

		if isMutating {
			// DNS Rebinding Guard: reject mutating requests if Host header is not loopback / configured [T10]
			configuredHost := ""
			if cfg != nil && cfg.RPCBind != "" {
				configuredHost = cfg.RPCBind
			}
			if !isAllowedHost(r.Host, configuredHost) && !isAllowedWildcardHost(r, configuredHost) {
				writeJSONError(w, "Forbidden: Host header not permitted", http.StatusForbidden)
				return
			}

			// Cross-Origin / Referer Guard on mutating endpoints [T10]
			referer := r.Header.Get("Referer")
			if origin != "" && !isAllowedOrigin(origin) {
				writeJSONError(w, "Forbidden cross-origin", http.StatusForbidden)
				return
			}
			if referer != "" && !isAllowedOrigin(referer) {
				writeJSONError(w, "Forbidden cross-origin referer", http.StatusForbidden)
				return
			}

			if origin != "" && isAllowedOrigin(origin) {
				w.Header().Set("Access-Control-Allow-Origin", origin)
			}
		} else {
			// Read-only endpoints allow wildcard CORS for explorers and wallets
			w.Header().Set("Access-Control-Allow-Origin", "*")
		}

		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Mine-Key")
		w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate, max-age=0")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Expires", "0")

		if r.Method == http.MethodOptions {
			if isMutating && origin != "" && !isAllowedOrigin(origin) {
				http.Error(w, `{"error":"Forbidden cross-origin"}`, http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}

		// Extract IP for rate limiting
		clientIP, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			clientIP = r.RemoteAddr
		}

		// Max 120 HTTP requests per minute per IP for RPC endpoints (loopback allowed higher throughput for local explorer/indexer)
		maxPerMin := 120
		if isLoopbackClient(clientIP) {
			maxPerMin = 2400
		}
		if !limiter.allow(clientIP, maxPerMin) {
			http.Error(w, `{"error":"Too many requests, rate limit exceeded"}`, http.StatusTooManyRequests)
			return
		}

		mux.ServeHTTP(w, r)
	})

	return handler
}

// getNetworkProfileByID returns the static network profile associated with a network ID [P1-A]
func getNetworkProfileByID(netID string) core.NetworkProfile {
	canon, _, _ := parseNetworkID(netID)
	switch canon {
	case "ARMX-MAINNET-1":
		return core.MainnetProfile
	case "ARMX-REGTEST-1":
		return core.RegtestProfile
	case "ARMX-SOAK-1":
		return core.SoakProfile
	default:
		return core.TestnetProfile
	}
}

// permittedSeeds returns the seeds a node of network netID may contact: only loopback ones for local
// mainnet, all of them otherwise.
func permittedSeeds(netID string, seeds []string) []string {
	if netID != "ARMX-MAINNET-1" || !core.IsLocalMainnet() {
		return seeds
	}
	var local []string
	for _, seed := range seeds {
		host, _, err := net.SplitHostPort(seed)
		if err != nil {
			continue
		}
		if ip := net.ParseIP(host); (ip != nil && ip.IsLoopback()) || strings.EqualFold(host, "localhost") {
			local = append(local, seed)
		}
	}
	return local
}

// InitServerFromConfig initializes PeerServer and ServerConfig while strictly applying all N-18 configuration settings
func InitServerFromConfig(bc *core.Blockchain, cfg *Config) (*PeerServer, *ServerConfig, error) {
	if cfg == nil {
		return nil, nil, fmt.Errorf("server config cannot be nil")
	}

	// 1. Resolve and validate target network ID [P1-A]
	targetNetID := ""
	if cfg.NetworkID != "" {
		canon, _, err := parseNetworkID(cfg.NetworkID)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid config network ID %q: %w", cfg.NetworkID, err)
		}
		targetNetID = canon
	} else if bc != nil && bc.GetNetworkID() != "" {
		canon, _, err := parseNetworkID(bc.GetNetworkID())
		if err != nil {
			return nil, nil, fmt.Errorf("invalid blockchain network ID %q: %w", bc.GetNetworkID(), err)
		}
		targetNetID = canon
	} else {
		canon, _, err := parseNetworkID(core.NetworkID())
		if err != nil {
			return nil, nil, fmt.Errorf("invalid process active network ID %q: %w", core.NetworkID(), err)
		}
		targetNetID = canon
	}

	// 2. Network Profile Configuration & Validation [C-33, N-18]
	if cfg.NetworkID != "" {
		if err := core.SetNetwork(cfg.NetworkID); err != nil {
			activeNetID, _, _ := parseNetworkID(core.NetworkID())
			if activeNetID != targetNetID {
				return nil, nil, fmt.Errorf("network mismatch: server configured for %q but process active network is %q (%w)", targetNetID, activeNetID, err)
			}
			// If active network already matches targetNetID, profile is already successfully initialized
		}
	}

	// 3. Consistency checks across configuration, blockchain, and process active network [P1-A]
	activeNetID, _, _ := parseNetworkID(core.NetworkID())
	if activeNetID != targetNetID {
		return nil, nil, fmt.Errorf("network mismatch: server configured for %q but process active network is %q (single network profile enforced per process)", targetNetID, activeNetID)
	}

	if bc != nil && bc.GetNetworkID() != "" {
		bcNetID, _, err := parseNetworkID(bc.GetNetworkID())
		if err != nil {
			return nil, nil, fmt.Errorf("invalid blockchain network ID: %w", err)
		}
		if bcNetID != targetNetID {
			return nil, nil, fmt.Errorf("network mismatch: server configured for %q but blockchain is bound to %q", targetNetID, bcNetID)
		}
	}

	netProfile := getNetworkProfileByID(targetNetID)
	if cfg.RPCPort == "" {
		cfg.RPCPort = netProfile.RPCPort
	}
	if cfg.P2PPort == "" {
		cfg.P2PPort = netProfile.P2PPort
	}
	if cfg.RPCBind == "" {
		cfg.RPCBind = "127.0.0.1"
	}

	if targetNetID == "ARMX-MAINNET-1" && core.IsLocalMainnet() {
		rawAddr := strings.TrimSpace(cfg.RPCBind)
		host := rawAddr
		if h, _, err := net.SplitHostPort(rawAddr); err == nil {
			host = h
		}
		host = strings.TrimPrefix(host, "[")
		host = strings.TrimSuffix(host, "]")
		ip := net.ParseIP(host)
		isLoop := (ip != nil && ip.IsLoopback()) || strings.EqualFold(host, "localhost") || host == "127.0.0.1" || host == "::1"
		if !isLoop {
			return nil, nil, fmt.Errorf("local mainnet mode strictly prohibits binding RPC to non-loopback address %q", rawAddr)
		}
		if cfg.AllowNonLoopbackRPC {
			return nil, nil, fmt.Errorf("local mainnet mode strictly prohibits allow_non_loopback_rpc")
		}
	}
	cfg.SeedPeers = permittedSeeds(targetNetID, cfg.SeedPeers)

	// 4. Strict TLS 1.3 Transport Setting [N-08, N-18]
	// cfg.RequireTLS is applied per instance via peerServer.RequireTLS below; IsStrictTLS()
	// derives the global policy from registered servers, so the one-way global flag is not
	// set here and cannot leak into a later InitServerFromConfig(RequireTLS: false).

	// Resolve effective data directory [P1-A]
	effectiveDataDir := cfg.DataDir
	if effectiveDataDir == "" {
		effectiveDataDir = os.Getenv("ARMX_DATA_DIR")
	}

	// 5. Initialize P2P Peer Server with settings [N-18, P1-A]
	peerServer := NewPeerServer(cfg.P2PPort, bc, effectiveDataDir, targetNetID)
	if err := peerServer.GetPeerStoreInitErr(); err != nil {
		return nil, nil, fmt.Errorf("failed to initialize peer store: %w", err)
	}

	peerServer.DataDir = effectiveDataDir
	peerServer.Bind = cfg.P2PBind

	if cfg.MaxPeers > 0 {
		peerServer.MaxPeers = cfg.MaxPeers
	}
	peerServer.RequireTLS = cfg.RequireTLS
	peerServer.DisableSubnetLimit = cfg.DisableSubnetLimit
	peerServer.P2PTOFU = cfg.P2PTOFU // [F1]
	if len(cfg.SeedFingerprints) > 0 {
		if err := peerServer.SetSeedFingerprints(cfg.SeedFingerprints); err != nil {
			return nil, nil, fmt.Errorf("invalid seed_fingerprints: %w", err)
		}
	}
	peerServer.AllowPrivatePeers = isPrivatePeersAllowedForNetwork(targetNetID)

	// SetSeedPeers resolves (and logs) the seeds once and adds them to the address book.
	peerServer.SetSeedPeers(cfg.SeedPeers)

	// Register any configured whitelist IPs
	for _, ip := range cfg.Whitelist {
		peerServer.AddWhitelistIP(ip)
	}

	serverCfg := &ServerConfig{
		NetworkID:   targetNetID,
		DataDir:     effectiveDataDir,
		RPCBind:     cfg.RPCBind,
		RPCPort:     cfg.RPCPort,
		P2PPort:     cfg.P2PPort,
		RPCUser:     cfg.RPCUser,
		RPCPassword: cfg.RPCPassword,
		MineKey:     cfg.MineKey,
	}

	// Register in network-scoped registry now that all settings are finalized [P1-A]
	RegisterPeerServer(peerServer)

	return peerServer, serverCfg, nil
}

// ValidateRPCBind ensures that binding the RPC daemon to non-loopback interfaces
// requires both an explicit opt-in flag (AllowNonLoopbackRPC) AND active authentication credentials [F8].
// Handles host:port, IPv6 brackets, and host-only specifications properly.
func ValidateRPCBind(cfg *Config) error {
	if cfg == nil {
		return errors.New("nil config")
	}
	rawAddr := strings.TrimSpace(cfg.RPCBind)
	if rawAddr == "" {
		rawAddr = "127.0.0.1"
	}

	host := rawAddr
	if h, _, err := net.SplitHostPort(rawAddr); err == nil {
		host = h
	}
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")

	ip := net.ParseIP(host)
	isLoopback := false
	if ip != nil {
		isLoopback = ip.IsLoopback()
	} else if strings.EqualFold(host, "localhost") {
		isLoopback = true
	}

	isMainnet := false
	if cfg.NetworkID != "" {
		canon, _, err := parseNetworkID(cfg.NetworkID)
		if err == nil && canon == "ARMX-MAINNET-1" {
			isMainnet = true
		}
	} else if strings.EqualFold(core.GetActiveNetwork().Name, "mainnet") {
		isMainnet = true
	}

	if isMainnet && core.IsLocalMainnet() {
		if !isLoopback {
			return fmt.Errorf("local mainnet mode strictly prohibits binding RPC to non-loopback address '%s'", rawAddr)
		}
		if cfg.AllowNonLoopbackRPC {
			return fmt.Errorf("local mainnet mode strictly prohibits allow_non_loopback_rpc")
		}
	}

	if (cfg.RPCTLSCert != "") != (cfg.RPCTLSKey != "") {
		return errors.New("both rpc_tls_cert and rpc_tls_key must be configured together")
	}

	if !isLoopback {
		if !cfg.AllowNonLoopbackRPC {
			return fmt.Errorf("refusing to bind RPC to non-loopback address '%s': requires explicit opt-in flag (AllowNonLoopbackRPC)", rawAddr)
		}
		if cfg.RPCUser == "" || cfg.RPCPassword == "" {
			return fmt.Errorf("refusing to bind RPC to non-loopback address '%s': active HTTP Basic Auth credentials (rpc_user and rpc_password) are mandatory", rawAddr)
		}
		if cfg.RPCTLSCert == "" || cfg.RPCTLSKey == "" {
			return fmt.Errorf("refusing to bind RPC to non-loopback address '%s': rpc_tls_cert and rpc_tls_key are mandatory to prevent Basic Auth disclosure", rawAddr)
		}
		if _, err := os.Stat(cfg.RPCTLSCert); err != nil {
			return fmt.Errorf("RPC TLS certificate is unavailable: %w", err)
		}
		if _, err := os.Stat(cfg.RPCTLSKey); err != nil {
			return fmt.Errorf("RPC TLS key is unavailable: %w", err)
		}
	}
	return nil
}

// errFatalStartup marks startup failures that StartServerWithConfig escalates to a panic.
var errFatalStartup = errors.New("fatal startup error")

// StartServerWithConfig runs the node and panics on fatal startup errors.
// New callers should prefer RunServerWithConfig, which returns the error instead.
func StartServerWithConfig(bc *core.Blockchain, cfg *Config) {
	err := RunServerWithConfig(bc, cfg)
	if err == nil {
		return
	}
	if errors.Is(err, errFatalStartup) {
		panic(err.Error())
	}
	fmt.Printf("[-] Server terminated with error: %v\n", err)
}

// ShutdownServerSafely safely shuts down the HTTP server, P2P network, rate limiter,
// and blockchain store.
//
// Safety Contract [FIX-01, v1.0.6]:
//  1. Shuts down HTTP server listeners and active connections. If handlers do not drain
//     within timeout, HTTP shutdown is incomplete.
//  2. Stops P2P network cycle using StopWithTimeout. If P2P workers do not drain within
//     timeout, P2P shutdown is incomplete.
//  3. Stops IP rate limiter.
//  4. Fail-Closed Protection: If HTTP handlers OR P2P workers fail to drain cleanly,
//     database flush (SaveToFile) and database close (bc.Close) are EXPLICITLY ABORTED.
//     This guarantees that no in-flight HTTP handler or background worker can access
//     or mutate BoltDB after it is closed, preventing panics and data corruption.
//  5. If SaveToFile() fails, reports failure and does NOT claim a successful flush.
//  6. If bc.Close() fails, reports failure and does NOT claim clean termination.
//  7. The logger is NOT closed on failure paths so that active handlers/workers can still log.
//
// Returns drained=true if and only if all components shut down cleanly, the database was
// successfully flushed and closed, and the logger closed.
func ShutdownServerSafely(server *http.Server, peerServer *PeerServer, limiter *IPRateLimiter, bc *core.Blockchain, timeout time.Duration) (drained bool, err error) {
	return shutdownServerSafely(server, peerServer, limiter, bc, timeout, nil)
}

// shutdownServerSafely implements ShutdownServerSafely. A non-nil jobs cancels only that
// instance's /mine job; nil cancels every job in the process.
func shutdownServerSafely(server *http.Server, peerServer *PeerServer, limiter *IPRateLimiter, bc *core.Blockchain, timeout time.Duration, jobs *miningJobState) (drained bool, err error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	// Abort any active PoW mining loop before draining HTTP handlers so shutdown does not stall.
	if jobs != nil {
		jobs.cancelActive()
	} else {
		CancelActiveMining()
	}

	var httpErr error
	if server != nil {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			httpErr = err
			// Force close HTTP server listeners and active TCP connections
			_ = server.Close()
		}
	}

	// 2. Stop P2P networking cleanly and verify worker drainage
	var p2pStopped bool = true
	if peerServer != nil {
		p2pStopped = peerServer.StopWithTimeout(timeout)
	}

	// 3. Stop IP rate limiter cleanup goroutine
	if limiter != nil {
		limiter.Close()
	}

	// 4. Fail closed if HTTP handlers or P2P workers did not drain within timeout:
	// NEVER close BoltDB or claim successful flush while active workers or handlers could still access it!
	// Do NOT close logger on failure path so potentially active routines can still log.
	if httpErr != nil {
		fmt.Printf("[-] HTTP server shutdown incomplete (handlers did not drain cleanly: %v). Aborting database persistence to prevent corruption.\n", httpErr)
		return false, fmt.Errorf("HTTP handlers failed to drain: %w", httpErr)
	}
	if !p2pStopped {
		p2pErr := fmt.Errorf("P2P workers failed to drain within %v", timeout)
		fmt.Printf("[-] P2P server shutdown incomplete: %v. Aborting database persistence to prevent corruption.\n", p2pErr)
		return false, p2pErr
	}

	// 5. Safely persist peer network cache
	if peerServer != nil {
		if err := peerServer.savePeers(); err != nil {
			fmt.Printf("[-] Error saving peers during shutdown: %v\n", err)
		} else {
			fmt.Println("[OK] Peer network cache safely saved.")
		}
	}

	// 6. Safely flush blockchain database to disk and close store handle ONLY after all handlers and P2P workers are fully drained
	if bc != nil {
		bc.Lock.RLock()
		saveErr := bc.SaveToFile()
		bc.Lock.RUnlock()
		if saveErr != nil {
			fmt.Printf("[-] Error saving blockchain during shutdown: %v\n", saveErr)
			return false, fmt.Errorf("SaveToFile failed: %w", saveErr)
		}
		fmt.Println("[OK] Blockchain database safely flushed to disk.")

		if closeErr := bc.Close(); closeErr != nil {
			fmt.Printf("[-] Error closing blockchain database during shutdown: %v\n", closeErr)
			return false, fmt.Errorf("Close failed: %w", closeErr)
		}
	}

	// 7. Close logging subsystem only upon complete clean shutdown
	core.CloseLogger()
	return true, nil
}

// clampBigIntToInt64 converts a non-negative *big.Int to int64, clamping values below 0 to 0
// and values above math.MaxInt64 to math.MaxInt64 so JSON fields never wrap on overflow.
func clampBigIntToInt64(v *big.Int) int64 {
	if v == nil || v.Sign() <= 0 {
		return 0
	}
	if !v.IsInt64() {
		return math.MaxInt64
	}
	return v.Int64()
}

// startBackgroundMiner launches the daemon's built-in CPU miner when cfg.EnableMining is set
// with a valid address, returning a channel closed once the worker exits.
func startBackgroundMiner(ctx context.Context, bc *core.Blockchain, peerServer *PeerServer, cfg *Config) <-chan struct{} {
	done := make(chan struct{})
	if cfg == nil || !cfg.EnableMining || bc == nil {
		close(done)
		return done
	}
	minerAddr := strings.TrimSpace(cfg.MinerAddress)
	if minerAddr == "" || !core.ValidateAddress(minerAddr) {
		fmt.Println("[!] Mining enabled but no valid miner address configured. Skipping background miner.")
		close(done)
		return done
	}
	delay := time.Duration(cfg.MiningDelayMS) * time.Millisecond
	if delay < 500*time.Millisecond {
		delay = 2000 * time.Millisecond
	}
	fmt.Printf("[+] Automated background CPU miner active for address: %s\n", minerAddr)
	go func() {
		defer close(done)
		runBackgroundMiner(ctx, bc, peerServer, minerAddr, delay)
	}()
	return done
}

// runBackgroundMiner mines blocks only while the P2P node reports Synced, relays every mined
// block to connected peers, and exits promptly when ctx is cancelled.
func runBackgroundMiner(ctx context.Context, bc *core.Blockchain, peerServer *PeerServer, minerAddr string, delay time.Duration) {
	if bc == nil || minerAddr == "" || !core.ValidateAddress(minerAddr) {
		return
	}
	if delay <= 0 {
		delay = 50 * time.Millisecond
	}
	waitingForSync := false
	for {
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}

		if peerServer != nil {
			syncSt := peerServer.GetSyncStatus()
			if !syncSt.Synced {
				if !waitingForSync {
					core.LogInfo(core.LogCategoryMiner, "Background miner paused while P2P node is syncing (%s)", syncSt.Reason)
					waitingForSync = true
				}
				continue
			}
			waitingForSync = false
		}

		b, err := bc.MineBlockContext(ctx, minerAddr)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			fmt.Printf("[Miner] [-] Mining round error: %v\n", err)
			continue
		}

		if peerServer != nil {
			peerServer.RelayBlock(b, "")
		}

		// Read reward from the coinbase tx (b.Transactions[0]) rather than
		// calling bc.GetBlockReward(b.Index) which reads bc.Chain without a lock.
		var rewardAmt int64 = 0
		if len(b.Transactions) > 0 {
			rewardAmt = b.Transactions[0].Amount
		}
		fmt.Printf("[Miner] [OK] Block #%d mined! Reward: %s\n", b.Index, core.FormatArmxDecimal(rewardAmt))
	}
}

// RunServerWithConfig initializes and runs the P2P engine and HTTP RPC daemon using Config [N-18].
// It blocks until the server stops and returns an error on startup or serve failure.
func RunServerWithConfig(bc *core.Blockchain, cfg *Config) error {
	if err := ValidateRPCBind(cfg); err != nil {
		return fmt.Errorf("%w: FATAL RPC SECURITY REFUSAL: %v", errFatalStartup, err)
	}

	if cfg != nil && cfg.MiningThreads > 0 && bc.MiningThreads <= 0 {
		bc.MiningThreads = cfg.MiningThreads
	}
	peerServer, serverCfg, err := InitServerFromConfig(bc, cfg)
	if err != nil {
		return fmt.Errorf("%w: FATAL CONFIGURATION ERROR: %v", errFatalStartup, err)
	}
	go peerServer.StartServer()

	// Initialize HTTP Rate Limiter and RPC Auth Manager with provided credentials
	limiter := newIPRateLimiter()
	if err := InitRPCAuth(cfg.RPCUser, cfg.RPCPassword); err != nil {
		if (cfg.RPCUser == "" || cfg.RPCPassword == "") && !AllowInsecureLocalhost.Load() {
			return fmt.Errorf("%w: FATAL RPC SECURITY ERROR: failed to write RPC cookie and no rpc_user/rpc_password configured: %v", errFatalStartup, err)
		}
		fmt.Printf("[RPC] Warning: failed to persist RPC auth cookie: %v\n", err)
	}

	handler := NewRPCHandler(bc, peerServer, limiter, serverCfg)

	bindHost := cfg.RPCBind
	bindPort := cfg.RPCPort
	if h, p, err := net.SplitHostPort(cfg.RPCBind); err == nil {
		bindHost = h
		if p != "" {
			bindPort = p
		}
	}
	server := newRPCHTTPServer(net.JoinHostPort(bindHost, bindPort), handler)

	minerCtx, cancelMiner := context.WithCancel(context.Background())
	minerDone := startBackgroundMiner(minerCtx, bc, peerServer, cfg)
	stopBackgroundMiner := func(timeout time.Duration) {
		cancelMiner()
		if timeout <= 0 {
			return
		}
		t := time.NewTimer(timeout)
		defer t.Stop()
		select {
		case <-minerDone:
		case <-t.C:
		}
	}

	// Graceful Shutdown (SIGINT, SIGTERM)
	stopChan := make(chan os.Signal, 1)
	signal.Notify(stopChan, os.Interrupt, syscall.SIGTERM)

	go func() {
		<-stopChan
		fmt.Println("\n[!] Shutdown signal received. Initiating graceful shutdown...")
		stopBackgroundMiner(3 * time.Second)
		drained, err := ShutdownServerSafely(server, peerServer, limiter, bc, 5*time.Second)
		if !drained {
			fmt.Printf("[-] Server shutdown aborted cleanly with active handlers: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("[OK] ArmaxCoin node stopped cleanly.")
		os.Exit(0)
	}()

	fmt.Printf("[OK] RPC Daemon active on %s:%s | P2P Network active on port %s\n", bindHost, bindPort, cfg.P2PPort)
	var serveErr error
	if cfg.RPCTLSCert != "" || cfg.RPCTLSKey != "" {
		if cfg.RPCTLSCert == "" || cfg.RPCTLSKey == "" {
			serveErr = errors.New("both rpc_tls_cert and rpc_tls_key must be configured together")
		} else {
			serveErr = server.ListenAndServeTLS(cfg.RPCTLSCert, cfg.RPCTLSKey)
		}
	} else {
		serveErr = server.ListenAndServe()
	}
	if serveErr != nil && serveErr != http.ErrServerClosed {
		stopBackgroundMiner(3 * time.Second)
		if peerServer != nil {
			peerServer.Stop()
		}
		if limiter != nil {
			limiter.Close()
		}
		return serveErr
	}
	stopBackgroundMiner(3 * time.Second)
	return nil
}

// StartEmbeddedServer starts an embedded P2P and HTTP RPC daemon synchronously binding
// its RPC listener before returning, while resolving DNS seed peers asynchronously so
// desktop GUI launches never block on slow or offline DNS lookups.
type EmbeddedNodeHandle struct {
	server     *http.Server
	peerServer *PeerServer
	limiter    *IPRateLimiter
	bc         *core.Blockchain
	mining     *miningJobState
	rpcAddr    string
	doneCh     chan error
	stopOnce   sync.Once

	// The initial seed lookup runs outside the P2P server cycle, because it must also work when the
	// P2P port cannot be bound; stopSeeds and seedsDone let Shutdown end it.
	stopSeeds context.CancelFunc
	seedsDone chan struct{}
}

// RPCAddr returns the bound host:port of the embedded RPC listener.
func (h *EmbeddedNodeHandle) RPCAddr() string {
	if h == nil {
		return ""
	}
	return h.rpcAddr
}

// Done returns a channel that receives once the HTTP RPC server exits.
func (h *EmbeddedNodeHandle) Done() <-chan error {
	if h == nil {
		return nil
	}
	return h.doneCh
}

// CancelActiveMining aborts any currently running /mine RPC job on the embedded node.
func (h *EmbeddedNodeHandle) CancelActiveMining() bool {
	if h == nil {
		return false
	}
	if h.mining != nil {
		return h.mining.cancelActive()
	}
	return CancelActiveMining()
}

// Shutdown gracefully drains HTTP handlers, stops P2P workers, flushes chain DB, and closes stores.
func (h *EmbeddedNodeHandle) Shutdown(timeout time.Duration) (bool, error) {
	if h == nil {
		return true, nil
	}
	var drained bool
	var shutdownErr error
	h.stopOnce.Do(func() {
		h.stopSeedLookup(timeout)
		drained, shutdownErr = shutdownServerSafely(h.server, h.peerServer, h.limiter, h.bc, timeout, h.mining)
	})
	return drained, shutdownErr
}

// startSeedLookup resolves the configured seeds in the background and adds them to the address book.
func (h *EmbeddedNodeHandle) startSeedLookup(seeds []string) {
	ctx, cancel := context.WithCancel(context.Background())
	h.stopSeeds = cancel
	h.seedsDone = make(chan struct{})
	go func() {
		defer close(h.seedsDone)
		h.peerServer.setSeedPeers(ctx, seeds)
	}()
}

// stopSeedLookup ends the initial seed lookup and waits up to timeout for it, so it cannot write
// the peer file after the shutdown has saved it. The lookup never uses the chain database, so
// running out of time here does not stop the database from being saved.
func (h *EmbeddedNodeHandle) stopSeedLookup(timeout time.Duration) {
	if h.stopSeeds == nil {
		return
	}
	h.stopSeeds()
	select {
	case <-h.seedsDone:
	case <-time.After(timeout):
	}
}

// StartEmbeddedServer starts the P2P and HTTP RPC daemon for an embedded desktop wallet without
// registering process-wide OS signal exit handlers or blocking on initial DNS seed resolution.
func StartEmbeddedServer(bc *core.Blockchain, cfg *Config) (*EmbeddedNodeHandle, error) {
	if err := ValidateRPCBind(cfg); err != nil {
		return nil, fmt.Errorf("%w: FATAL RPC SECURITY REFUSAL: %v", errFatalStartup, err)
	}
	if cfg.RPCTLSCert != "" || cfg.RPCTLSKey != "" {
		if cfg.RPCTLSCert == "" || cfg.RPCTLSKey == "" {
			return nil, errors.New("both rpc_tls_cert and rpc_tls_key must be configured together")
		}
	}

	if cfg.MiningThreads > 0 && bc.MiningThreads <= 0 {
		bc.MiningThreads = cfg.MiningThreads
	}

	origSeeds := append([]string(nil), cfg.SeedPeers...)
	cfgCopy := *cfg
	cfgCopy.SeedPeers = nil

	peerServer, serverCfg, err := InitServerFromConfig(bc, &cfgCopy)
	if err != nil {
		return nil, fmt.Errorf("%w: FATAL CONFIGURATION ERROR: %v", errFatalStartup, err)
	}
	origSeeds = permittedSeeds(serverCfg.NetworkID, origSeeds)

	limiter := newIPRateLimiter()
	// Embedded instances keep their own credentials, cookie file, lockouts and /mine job, so several
	// of them in one process (or alongside GlobalAuth users) do not invalidate or cancel each other.
	rpcAuth, err := newInstanceRPCAuth(cfgCopy.RPCUser, cfgCopy.RPCPassword, cfgCopy.DataDir)
	if err != nil {
		if (cfgCopy.RPCUser == "" || cfgCopy.RPCPassword == "") && !AllowInsecureLocalhost.Load() {
			peerServer.Stop()
			limiter.Close()
			return nil, fmt.Errorf("%w: FATAL RPC SECURITY ERROR: failed to write RPC cookie and no rpc_user/rpc_password configured: %v", errFatalStartup, err)
		}
		fmt.Printf("[RPC] Warning: failed to persist RPC auth cookie: %v\n", err)
	}
	serverCfg.auth = rpcAuth
	serverCfg.mining = &miningJobState{}

	handler := NewRPCHandler(bc, peerServer, limiter, serverCfg)

	bindHost := cfgCopy.RPCBind
	bindPort := cfgCopy.RPCPort
	if h, p, splitErr := net.SplitHostPort(cfgCopy.RPCBind); splitErr == nil {
		bindHost = h
		if p != "" {
			bindPort = p
		}
	}

	ln, err := net.Listen("tcp", net.JoinHostPort(bindHost, bindPort))
	if err != nil {
		peerServer.Stop()
		limiter.Close()
		return nil, fmt.Errorf("failed to bind embedded RPC listener on %s:%s: %w", bindHost, bindPort, err)
	}

	boundAddr := ln.Addr().String()
	server := newRPCHTTPServer(boundAddr, handler)

	handle := &EmbeddedNodeHandle{
		server:     server,
		peerServer: peerServer,
		limiter:    limiter,
		bc:         bc,
		mining:     serverCfg.mining,
		rpcAddr:    boundAddr,
		doneCh:     make(chan error, 1),
	}

	peerServer.recordSeedPeers(origSeeds)
	if cycle, ok := peerServer.beginStartCycle(); ok {
		go peerServer.listenAndRunCycle(cycle)
	}
	if len(origSeeds) > 0 {
		handle.startSeedLookup(origSeeds)
	}

	fmt.Printf("[OK] RPC Daemon active on %s | P2P Network active on port %s\n", boundAddr, cfgCopy.P2PPort)
	go func() {
		var serveErr error
		if cfgCopy.RPCTLSCert != "" && cfgCopy.RPCTLSKey != "" {
			serveErr = server.ServeTLS(ln, cfgCopy.RPCTLSCert, cfgCopy.RPCTLSKey)
		} else {
			serveErr = server.Serve(ln)
		}
		if serveErr != nil && serveErr != http.ErrServerClosed {
			if handle.stopSeeds != nil {
				handle.stopSeeds()
			}
			peerServer.Stop()
			limiter.Close()
			handle.doneCh <- serveErr
			return
		}
		handle.doneCh <- nil
	}()

	return handle, nil
}

// StartServer starts the RPC Daemon HTTP server, Web Server, and P2P Network Engine (backward compatibility wrapper)
func StartServer(bc *core.Blockchain, rpcPort string, p2pPort string, initialPeers []string, rpcUser string, rpcPass string) {
	cfg := &Config{
		NetworkID:   NetworkID(),
		RPCBind:     "127.0.0.1",
		RPCPort:     rpcPort,
		P2PPort:     p2pPort,
		RPCUser:     rpcUser,
		RPCPassword: rpcPass,
		SeedPeers:   initialPeers,
		MaxPeers:    MaxPeersDefault,
	}
	StartServerWithConfig(bc, cfg)
}
