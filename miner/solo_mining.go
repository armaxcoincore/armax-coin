package main

import (
	"context"
	cryptoRand "crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
	"github.com/armaxcoincore/armax-coin/internal/powjob"
	"github.com/armaxcoincore/armax-coin/internal/rpcauth"
)

const (
	// tipPollInterval is how often a round asks the daemon whether the chain tip moved.
	tipPollInterval = 5 * time.Second
	// templateRefreshCooldown is the age a round must reach before a change other than a new tip
	// (transactions, reward, target) restarts it. Under Armax-ASERT-AW the target is different in
	// every second, so without the cooldown each poll would restart the round.
	templateRefreshCooldown = 15 * time.Second
)

// roundClock is the daemon's clock as seen during one round: the template's curtime plus the time
// that has passed since the template arrived. It counts on the monotonic clock, so neither a wrong
// local clock nor a clock step changes block timestamps or the end of the round.
type roundClock struct {
	curTime    int64
	maxTime    int64
	receivedAt time.Time
}

func newRoundClock(tmpl *BlockTemplate, receivedAt time.Time) roundClock {
	return roundClock{curTime: tmpl.CurTime, maxTime: tmpl.MaxTime, receivedAt: receivedAt}
}

// nodeTime returns the daemon's Unix time at the local instant now.
func (c roundClock) nodeTime(now time.Time) int64 {
	return c.curTime + int64(now.Sub(c.receivedAt)/time.Second)
}

// expired reports whether the template must no longer be mined at the local instant now.
func (c roundClock) expired(now time.Time) bool {
	return c.maxTime > 0 && c.nodeTime(now) > c.maxTime
}

// newCandidateBlock assembles the block to mine from a validated template: the miner coinbase, the
// treasury coinbase while the split is active, and the template's transactions.
//
// The timestamp is the template's own curtime, never the local clock. The daemon computed the
// target for exactly that second, and under Armax-ASERT-AW every other second has a different
// target, so a block stamped with a clock that is one second ahead is rejected.
func newCandidateBlock(tmpl *BlockTemplate, minerAddress string, target *big.Int) core.Block {
	txs := []core.Transaction{{
		Sender:    "SYSTEM",
		Recipient: minerAddress,
		Amount:    tmpl.CoinbaseValue,
		Nonce:     int64(tmpl.Height), // Coinbase nonce equals block height
		Signature: "REWARD_SIG",
	}}
	if tmpl.TreasuryActive {
		// tx[1] treasury coinbase must directly follow tx[0] while the split is active.
		txs = append(txs, core.Transaction{
			Sender:    "SYSTEM",
			Recipient: tmpl.TreasuryAddress,
			Amount:    tmpl.TreasuryValue,
			Nonce:     int64(tmpl.Height),
			Signature: core.TreasuryRewardSignature,
		})
	}
	txs = append(txs, tmpl.Transactions...)
	block := core.NewBlock(txs, tmpl.PreviousBlockHash, tmpl.Height, minerAddress, target)
	block.Timestamp = max(tmpl.CurTime, tmpl.MinTime)
	return *block
}

// templateChanged reports whether fresh, a template for the same tip as old, is worth restarting a
// round for. A later maxtime is normal, because the daemon derives it from its clock; only an
// earlier one shortens the time that old may still be mined.
func templateChanged(old, fresh *BlockTemplate) bool {
	return fresh.Target != old.Target ||
		fresh.Difficulty != old.Difficulty ||
		fresh.MerkleRoot != old.MerkleRoot ||
		fresh.CoinbaseValue != old.CoinbaseValue ||
		fresh.TreasuryActive != old.TreasuryActive ||
		fresh.TreasuryAddress != old.TreasuryAddress ||
		fresh.TreasuryValue != old.TreasuryValue ||
		fresh.MaxTime < old.MaxTime
}

// pause waits for d. It reports false when the shutdown signal arrived first.
func pause(stop <-chan os.Signal, d time.Duration) bool {
	select {
	case <-stop:
		return false
	case <-time.After(d):
		return true
	}
}

// soloMiner mines on the local CPU with templates from an armcoind.
//
// The shutdown signal is delivered once, so only the goroutine that runs the loop may receive from
// the stop channel. Everything it starts ends through a context instead.
type soloMiner struct {
	client        *http.Client
	daemons       []string // at least one
	auth          daemonAuth
	address       string
	threads       int
	statsInterval time.Duration
	delay         time.Duration // pause after a solved or failed round
	pollEvery     time.Duration
	refreshAfter  time.Duration

	current       int // index into daemons
	lastClockWarn time.Time
	slots         *WorkerSlotManager
	miningHeight  atomic.Int64 // height of the running round, 0 between rounds
}

func newSoloMiner(client *http.Client, daemons []string, auth daemonAuth, address string, threads int, statsInterval, delay time.Duration) *soloMiner {
	if statsInterval <= 0 {
		statsInterval = 10 * time.Second
	}
	if delay < 0 {
		delay = 0
	}
	return &soloMiner{
		client:        client,
		daemons:       daemons,
		auth:          auth,
		address:       address,
		threads:       threads,
		statsInterval: statsInterval,
		delay:         delay,
		pollEvery:     tipPollInterval,
		refreshAfter:  templateRefreshCooldown,
		slots:         NewWorkerSlotManager(threads),
	}
}

// run mines until the shutdown signal arrives.
func (m *soloMiner) run(stop <-chan os.Signal) {
	ctx, cancel := context.WithCancel(context.Background())
	var reporter sync.WaitGroup
	reporter.Add(1)
	go func() {
		defer reporter.Done()
		m.reportHashrate(ctx)
	}()

	for m.step(ctx, stop) {
	}
	fmt.Println("\n[!] Miner shutdown requested. Stopping cleanly...")
	cancel()
	reporter.Wait()
}

// step fetches one template and mines it. It reports false when the miner must stop.
func (m *soloMiner) step(ctx context.Context, stop <-chan os.Signal) bool {
	select {
	case <-stop:
		return false
	default:
	}
	daemon := m.daemons[m.current]
	safeDaemon := rpcauth.SanitizeURL(daemon)

	// 1. Fetch block template from daemon
	tmpl, err := m.fetchTemplate(ctx, daemon)
	if errors.Is(err, errNodeSyncing) {
		fmt.Printf("[%s] [*] %v — waiting 3s for blockchain sync...\n", clockLabel(), err)
		return pause(stop, 3*time.Second)
	}
	if err != nil {
		fmt.Printf("[-] Failed to fetch block template from %s: %v\n", safeDaemon, err)
		return pause(stop, m.switchDaemon())
	}
	clock := newRoundClock(tmpl, time.Now())

	// 2. Validate template & parse PoW target
	target, err := validateMinedBlockTemplate(tmpl)
	if err != nil {
		fmt.Printf("[-] Rejecting block template from %s: %v\n", safeDaemon, err)
		return pause(stop, m.switchDaemon())
	}

	// 3. Assemble the candidate and hold it back while its timestamp is too far in the future
	candidate := newCandidateBlock(tmpl, m.address, target)
	localNow := time.Now().Unix()
	clockOffset, clockWarn := clockOffsetFromTemplate(localNow, tmpl.CurTime)
	if clockWarn != "" && time.Since(m.lastClockWarn) > 5*time.Minute {
		fmt.Printf("[%s] [!] Clock warning: %s\n", clockLabel(), clockWarn)
		m.lastClockWarn = time.Now()
	}
	nodeNow := localNow + clockOffset
	// The timestamp always comes from the template, hence the margin for an inherited time.
	if wait := futureLimitWaitWithMinTime(tmpl.Height, candidate.Timestamp, candidate.Timestamp, nodeNow); wait > 0 {
		fmt.Printf("[%s] [!] Block #%d would be stamped %ds ahead of the node clock (limit %ds); pausing %ds instead of mining a block the network would reject. Check NTP on this machine and on the node.\n",
			clockLabel(), tmpl.Height, candidate.Timestamp-nodeNow, core.MaxFutureTimestampSeconds(tmpl.Height), wait)
		return pause(stop, time.Duration(wait)*time.Second)
	}

	prevPrefix := tmpl.PreviousBlockHash
	if len(prevPrefix) > 12 {
		prevPrefix = prevPrefix[:12]
	}
	fmt.Printf("[%s] [*] Mining Block #%d (%s) | Diff: %s (%.2fx) | Est Net: %s | DAA: %s | Prev: %s... | Txs: %d | Reward: %s\n",
		clockLabel(), tmpl.Height, candidate.PoWAlgorithm(), core.FormatDifficulty(target), core.TargetToDifficultyRatio(target, tmpl.Height),
		core.FormatHashrate(core.TargetToEstimatedNetworkHashrate(target)), core.GetCurrentDAAEngineName(tmpl.Height), prevPrefix,
		len(candidate.Transactions), core.FormatAmountWithTicker(tmpl.CoinbaseValue, core.NetworkID()))

	// 4. Hash until the round ends, then submit
	result := m.mineRound(stop, daemon, tmpl, candidate, target, clock)
	if result.solved != nil {
		m.submit(daemon, *result.solved, tmpl.CoinbaseValue)
	}
	switch {
	case result.stopped:
		return false
	case result.solved != nil || result.failed:
		return pause(stop, m.delay)
	default:
		// The template expired or changed: carry on with a new one at once. A pause here would
		// leave the CPU idle after every refresh.
		return true
	}
}

// fetchTemplate asks daemon for a block template.
func (m *soloMiner) fetchTemplate(ctx context.Context, daemon string) (*BlockTemplate, error) {
	return fetchBlockTemplate(ctx, m.client, daemon, m.auth.mineKey, m.auth.user, m.auth.pass)
}

// switchDaemon selects the next daemon, if there is one, and returns how long to wait before
// using it.
func (m *soloMiner) switchDaemon() time.Duration {
	if len(m.daemons) < 2 {
		return 3 * time.Second
	}
	m.current = (m.current + 1) % len(m.daemons)
	fmt.Printf("[ Auto-Failover] Switching to next node: %s\n", rpcauth.SanitizeURL(m.daemons[m.current]))
	return time.Second
}

// submit sends a solved block to daemon and prints the outcome.
func (m *soloMiner) submit(daemon string, block core.Block, reward int64) {
	safeDaemon := rpcauth.SanitizeURL(daemon)
	hashPrefix := block.Hash
	if len(hashPrefix) > 16 {
		hashPrefix = hashPrefix[:16] + "..."
	}
	fmt.Printf("[%s] [OK BLOCK SOLVED!] Height #%d | Hash: %s | Nonce: %d | Diff: %s\n",
		clockLabel(), block.Index, hashPrefix, block.Nonce, core.FormatDifficulty(block.GetTarget()))

	res, err := submitSolvedBlock(m.client, daemon, block, m.auth.mineKey, m.auth.user, m.auth.pass)
	switch {
	case err != nil:
		fmt.Printf("[%s] [- STALE/ERROR] Submission notice from %s: %v\n", clockLabel(), safeDaemon, err)
	case res.Status == "accepted":
		fmt.Printf("[%s] [OK ACCEPTED] Block #%d accepted by node %s | Hash: %s | Reward: %s\n",
			clockLabel(), res.Height, safeDaemon, hashPrefix, core.FormatAmountWithTicker(reward, core.NetworkID()))
	default:
		fmt.Printf("[%s] [- REJECTED] Block #%d rejected by %s: %s\n", clockLabel(), block.Index, safeDaemon, res.Message)
	}
}

// roundResult says how a round ended. With no field set, the template expired or was replaced.
type roundResult struct {
	solved  *core.Block
	stopped bool // the shutdown signal arrived
	failed  bool // hashing is not possible
}

// mineRound hashes candidate on all threads until a block is found, the template expires or
// changes, or the shutdown signal arrives. All goroutines of the round have ended on return.
func (m *soloMiner) mineRound(stop <-chan os.Signal, daemon string, tmpl *BlockTemplate, candidate core.Block, target *big.Int, clock roundClock) roundResult {
	targetBytes, ok := bigIntToTargetBytes32(target)
	if !ok {
		return roundResult{failed: true}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.miningHeight.Store(int64(tmpl.Height))
	defer m.miningHeight.Store(0)

	// Each worker walks its own nonce range from a random start.
	const workerNonceSpan int64 = 1 << 36
	var startNonce int64
	var nonceBytes [4]byte
	if _, err := io.ReadFull(cryptoRand.Reader, nonceBytes[:]); err == nil {
		startNonce = int64(binary.BigEndian.Uint32(nonceBytes[:]))
	}

	solutions := make(chan core.Block, 1)
	var failed atomic.Bool
	var logErrOnce sync.Once
	var wg sync.WaitGroup
	for i := 0; i < m.threads; i++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			defer cancel() // whatever ends one worker ends the round
			block := candidate
			block.Nonce = startNonce + int64(workerID)*workerNonceSpan
			solved, err := m.hashCandidate(ctx, workerID, &block, &targetBytes, clock)
			if err != nil {
				failed.Store(true)
				logErrOnce.Do(func() {
					fmt.Printf("[%s] [!] Hashing block #%d failed: %v (ending the round)\n", clockLabel(), block.Index, err)
				})
				return
			}
			if solved {
				select {
				case solutions <- block:
				default:
				}
			}
		}(i)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		if m.watchTemplate(ctx, daemon, tmpl, clock) {
			cancel()
		}
	}()

	var result roundResult
	select {
	case <-ctx.Done():
	case <-stop:
		result.stopped = true
	}
	cancel()
	wg.Wait()
	// Look for a solution only now: it may have been found in the same moment in which the round
	// ended for another reason.
	select {
	case block := <-solutions:
		result.solved = &block
	default:
	}
	result.failed = failed.Load()
	return result
}

// hashCandidate tries nonces of block until one meets target. It reports false when the round ends
// first. On success block holds the winning nonce and hash.
func (m *soloMiner) hashCandidate(ctx context.Context, workerID int, block *core.Block, target *[32]byte, clock roundClock) (bool, error) {
	mode := resolveMinerPoWMode(block.Index, block.PoWAlgorithm())
	batchLimit := int64(8192)
	if mode == powModeArmaxHashV1 { // memory-hard, about a millisecond per hash
		batchLimit = 1
	}
	hasher, err := powjob.NewHasher(core.NetworkID(), mode, buildHeaderPrefixBytes(block), buildHeaderSuffixBytes(block))
	if err != nil {
		return false, err
	}
	timestampFixed := core.IsASERTActive(block.Index) // see newCandidateBlock

	var batch int64
	for ; ; block.Nonce++ {
		if batch >= batchLimit {
			m.slots.AddHashes(workerID, uint64(batch))
			batch = 0
			if ctx.Err() != nil {
				return false, nil
			}
			now := time.Now()
			if clock.expired(now) {
				return false, nil
			}
			if !timestampFixed {
				// The local clock bounds the estimate for a template whose curtime was raised to
				// follow a tip from the future.
				if ts := min(clock.nodeTime(now), now.Unix()); ts > block.Timestamp {
					block.Timestamp = ts
					if err := hasher.UpdatePrefix(buildHeaderPrefixBytes(block)); err != nil {
						return false, err
					}
				}
			}
		}
		hash, err := hasher.HashNonce(block.Nonce)
		if err != nil {
			return false, err
		}
		batch++
		if hashBytesMeetTarget32(&hash, target) {
			m.slots.AddHashes(workerID, uint64(batch))
			block.Hash = hex.EncodeToString(hash[:])
			return true, nil
		}
	}
}

// watchTemplate polls daemon during a round and reports true when the round must start again: at
// once for a new chain tip, after the cooldown for any other change.
func (m *soloMiner) watchTemplate(ctx context.Context, daemon string, tmpl *BlockTemplate, clock roundClock) bool {
	ticker := time.NewTicker(m.pollEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
		}
		fresh, err := m.fetchTemplate(ctx, daemon)
		if err != nil {
			continue
		}
		if fresh.Height != tmpl.Height || fresh.PreviousBlockHash != tmpl.PreviousBlockHash {
			fmt.Printf("[%s] [INFO New Tip Detected] Block tip advanced to #%d! Updating template...\n", clockLabel(), fresh.Height)
			return true
		}
		if time.Since(clock.receivedAt) >= m.refreshAfter && templateChanged(tmpl, fresh) {
			fmt.Printf("[%s] [INFO Template Update] Refreshing block #%d (diff %s -> %s, transactions %d -> %d)\n",
				clockLabel(), fresh.Height, templateDifficulty(tmpl), templateDifficulty(fresh), len(tmpl.Transactions), len(fresh.Transactions))
			return true
		}
	}
}

// reportHashrate prints the live hashrate until ctx ends. It runs for the whole session and not per
// round, because a round is often shorter than the reporting interval.
func (m *soloMiner) reportHashrate(ctx context.Context) {
	ticker := time.NewTicker(m.statsInterval)
	defer ticker.Stop()
	started := time.Now()
	ema := NewSlidingEMA(0.3)
	ema.Reset(0, started)
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			total := m.slots.TotalHashes()
			_, hps := ema.Update(total, now)
			height := m.miningHeight.Load()
			if height == 0 {
				continue
			}
			rate := fmt.Sprintf("%.2f H/s", hps)
			if hps >= 1_000_000.0 {
				rate = fmt.Sprintf("%.2f MH/s", hps/1_000_000.0)
			} else if hps >= 1000.0 {
				rate = fmt.Sprintf("%.2f kH/s", hps/1000.0)
			}
			fmt.Printf("[%s] [ Mining] Block #%d | %d threads | %s (Total: %d hashes, %ds)\n",
				now.Format("15:04:05"), height, m.threads, rate, total, int(now.Sub(started).Seconds()))
		}
	}
}

// clockLabel is the local time shown in front of a log line.
func clockLabel() string { return time.Now().Format("15:04:05") }
