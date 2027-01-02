package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/armaxcoincore/armax-coin/core"
	"github.com/armaxcoincore/armax-coin/internal/powjob"
)

const (
	// minShareDifficulty is the difficulty at which every hash is a share. A pool cannot ask for
	// more shares than that, so smaller values are raised to it.
	minShareDifficulty = 1.0 / 16

	// Shares wait in a queue for the sender, so a slow pool never stops the hashing. When the pool
	// asks for shares faster than they can be sent, the surplus is dropped. Blocks have a queue of
	// their own, which is served first.
	maxQueuedShares = 64
	maxQueuedBlocks = 16
)

// stratumLimits are the time limits on one pool connection.
type stratumLimits struct {
	handshake time.Duration // connect, and then for both answers to subscribe and authorize
	idle      time.Duration // without new work or an answer to a share
	answer    time.Duration // without an answer to any share while shares are being sent
	write     time.Duration // one message
	shareGap  time.Duration // smallest time between two shares of the connection
}

var defaultStratumLimits = stratumLimits{
	handshake: 15 * time.Second,
	idle:      5 * time.Minute,
	answer:    2 * time.Minute,
	write:     10 * time.Second,
	shareGap:  5 * time.Millisecond,
}

// stratumOptions describe the worker and are the same for every pool.
type stratumOptions struct {
	worker        string // "<address>.<name>"
	password      string
	threads       int
	statsInterval time.Duration
	maxAccepted   int64 // end the session after this many accepted shares; 0 means never
	limits        stratumLimits
}

func newStratumOptions(minerAddress, workerName, password string, threads, statsIntervalSec int) stratumOptions {
	opts := stratumOptions{
		worker:        minerAddress,
		password:      password,
		threads:       threads,
		statsInterval: time.Duration(statsIntervalSec) * time.Second,
		limits:        defaultStratumLimits,
	}
	if workerName != "" {
		opts.worker += "." + workerName
	}
	if opts.password == "" {
		opts.password = "x"
	}
	if opts.statsInterval <= 0 {
		opts.statsInterval = 10 * time.Second
	}
	return opts
}

// runStratumMiningLoop mines on the first pool that works and moves on to the next one when a
// connection ends, until the shutdown signal arrives.
func runStratumMiningLoop(stopChan <-chan os.Signal, pools []string, minerAddress, workerName, password string, numThreads, statsIntervalSec int) {
	if len(pools) == 0 {
		return
	}
	for _, pool := range pools {
		if warn := stratumTransportWarning(pool, password); warn != "" {
			fmt.Fprintln(os.Stderr, warn)
		}
	}

	// The signal is delivered once. A context passes it on to everything that has to stop.
	ctx, cancel := context.WithCancel(context.Background())
	var sigWG sync.WaitGroup
	sigWG.Add(1)
	go func() {
		defer sigWG.Done()
		select {
		case <-stopChan:
			cancel()
		case <-ctx.Done():
		}
	}()
	defer func() {
		cancel()
		sigWG.Wait()
	}()

	opts := newStratumOptions(minerAddress, workerName, password, numThreads, statsIntervalSec)
	for i := 0; ; i = (i + 1) % len(pools) {
		err := runStratumMiningSession(ctx, pools[i], opts)
		if ctx.Err() == nil {
			if err != nil {
				fmt.Printf("[-] Stratum connection to %s ended: %v\n", pools[i], err)
			}
			wait := 3 * time.Second
			if len(pools) > 1 {
				fmt.Printf("[ Auto-Failover] Switching to Stratum pool: %s\n", pools[(i+1)%len(pools)])
				wait = 2 * time.Second
			} else {
				fmt.Println("[*] Reconnecting to Stratum pool in 3 seconds...")
			}
			select {
			case <-ctx.Done():
			case <-time.After(wait):
			}
		}
		if ctx.Err() != nil {
			fmt.Println("\n[!] Miner shutdown requested. Stopping cleanly...")
			return
		}
	}
}

// testStratumPoolConnection connects to a pool, subscribes and authorizes, and disconnects.
func testStratumPoolConnection(poolHostPort, minerAddress, workerName, password string) error {
	link, err := openStratumLink(context.Background(), poolHostPort, newStratumOptions(minerAddress, workerName, password, 1, 0))
	if err != nil {
		return err
	}
	defer link.conn.Close()
	return link.handshake(func(*StratumMessage) {})
}

// stratumLink is the line protocol on one pool connection. Only one goroutine may send at a time,
// and only one may receive.
type stratumLink struct {
	endpoint    string
	conn        net.Conn
	reader      *bufio.Reader
	opts        stratumOptions
	extraNonce1 string // assigned by the pool in the handshake
}

func openStratumLink(ctx context.Context, endpoint string, opts stratumOptions) (*stratumLink, error) {
	conn, err := dialStratumEndpoint(ctx, endpoint, opts.limits.handshake)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to %s: %w", endpoint, err)
	}
	return &stratumLink{endpoint: endpoint, conn: conn, reader: bufio.NewReader(conn), opts: opts}, nil
}

func (l *stratumLink) send(id int64, method string, params ...interface{}) error {
	line, err := json.Marshal(map[string]interface{}{"id": id, "method": stratumRPCMethod(method), "params": params})
	if err != nil {
		return err
	}
	_ = l.conn.SetWriteDeadline(time.Now().Add(l.opts.limits.write))
	_, err = l.conn.Write(append(line, '\n'))
	return err
}

// receive returns the next message. Lines that are not a message are skipped; they do not extend
// the read deadline, so a pool that sends nothing else runs into it.
func (l *stratumLink) receive() (*StratumMessage, error) {
	for {
		line, err := readBoundedStratumLine(l.reader, maxStratumLineBytes)
		if err != nil {
			return nil, err
		}
		var msg StratumMessage
		if json.Unmarshal([]byte(line), &msg) == nil {
			return &msg, nil
		}
	}
}

// handshake subscribes and authorizes the worker. It succeeds only when the pool has confirmed
// both. A pool may send its difficulty and first work earlier; notify receives those messages.
func (l *stratumLink) handshake(notify func(*StratumMessage)) error {
	_ = l.conn.SetReadDeadline(time.Now().Add(l.opts.limits.handshake))
	defer func() { _ = l.conn.SetReadDeadline(time.Time{}) }()

	if err := l.send(1, "subscribe", "armminer/"+core.Version); err != nil {
		return fmt.Errorf("subscribe write error: %w", err)
	}
	if err := l.send(2, "authorize", l.opts.worker, l.opts.password); err != nil {
		return fmt.Errorf("authorize write error: %w", err)
	}
	for subscribed, authorized := false, false; !subscribed || !authorized; {
		msg, err := l.receive()
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return fmt.Errorf("pool did not confirm the worker within %v (subscribed: %v, authorized: %v)", l.opts.limits.handshake, subscribed, authorized)
		}
		if err != nil {
			return fmt.Errorf("read error before the worker was authorized: %w", err)
		}
		if msg.Method != "" {
			notify(msg)
			continue
		}
		switch msg.ID {
		case 1.0: // JSON numbers decode as float64
			if msg.Error != nil {
				return fmt.Errorf("subscribe error: %s", poolText(msg.Error))
			}
			if msg.Result == nil || msg.Result == false {
				return errors.New("subscribe refused")
			}
			if result, ok := msg.Result.([]interface{}); ok && len(result) >= 2 {
				l.extraNonce1, _ = result[1].(string)
			}
			if warn := stratumExtraNonce1Warning(l.extraNonce1); warn != "" {
				fmt.Fprintln(os.Stderr, warn)
			}
			subscribed = true
		case 2.0:
			if msg.Error != nil {
				return fmt.Errorf("authorize rejected: %s", poolText(msg.Error))
			}
			if msg.Result != true {
				return fmt.Errorf("authorize refused, result: %s", poolText(msg.Result))
			}
			authorized = true
		}
	}
	return nil
}

// poolText makes a value received from a pool safe to print: control characters do not reach the
// terminal, and the length is limited.
func poolText(v interface{}) string {
	text := fmt.Sprint(v)
	if len(text) > 200 {
		text = text[:200] + "..."
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, text)
}

// shareTarget is the difficulty set by the pool and the largest hash that meets it.
type shareTarget struct {
	difficulty float64
	bytes      [32]byte
}

func newShareTarget(difficulty float64) *shareTarget {
	difficulty = max(difficulty, minShareDifficulty)
	target, _ := bigIntToTargetBytes32(floatDifficultyToTarget(difficulty))
	return &shareTarget{difficulty: difficulty, bytes: target}
}

type stratumShare struct {
	jobID     string
	epoch     int64
	timestamp int64
	nonce     int64
}

// stratumSession mines on one pool connection.
//
// The goroutine that runs the session receives all messages and switches jobs. It must never wait
// for the network in any other way, and neither may the workers, because it waits for them on
// every job switch. Only sendShares writes to the connection after the handshake.
type stratumSession struct {
	link   *stratumLink
	opts   stratumOptions
	ctx    context.Context // ends with the session; the cause is the reason
	cancel context.CancelCauseFunc

	// Owned by the goroutine that runs the session.
	authorized bool
	job        *StratumJob // the running job, or before the authorization the one to begin with
	stopJob    context.CancelFunc
	jobSeq     int64

	tasks   sync.WaitGroup // sender and reporter
	workers sync.WaitGroup // of the running job

	target  atomic.Pointer[shareTarget]
	epoch   atomic.Int64 // counts the jobs that made all earlier work worthless
	blocks  chan stratumShare
	shares  chan stratumShare
	lastID  atomic.Int64 // of the requests sent
	waiting atomic.Int64 // when the first share after the last answer was sent, Unix nanoseconds, or 0

	slots                       *WorkerSlotManager
	accepted, rejected, skipped atomic.Int64
}

// runStratumMiningSession connects to a pool and mines until the connection ends, which is an
// error, or until ctx is done.
func runStratumMiningSession(ctx context.Context, endpoint string, opts stratumOptions) error {
	link, err := openStratumLink(ctx, endpoint, opts)
	if err == nil {
		err = newStratumSession(ctx, link).mine()
	}
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func newStratumSession(ctx context.Context, link *stratumLink) *stratumSession {
	s := &stratumSession{
		link:   link,
		opts:   link.opts,
		blocks: make(chan stratumShare, maxQueuedBlocks),
		shares: make(chan stratumShare, maxQueuedShares),
		slots:  NewWorkerSlotManager(link.opts.threads),
	}
	s.ctx, s.cancel = context.WithCancelCause(ctx)
	s.target.Store(newShareTarget(1))
	s.lastID.Store(2) // subscribe and authorize
	return s
}

// mine runs the session, closes the connection, and returns why the session ended.
func (s *stratumSession) mine() error {
	// Closing the connection ends a read or write that is in progress.
	unwatch := context.AfterFunc(s.ctx, func() { _ = s.link.conn.Close() })
	err := s.run()
	if s.ctx.Err() != nil {
		// The connection was closed here, so err only says that it is closed.
		err = context.Cause(s.ctx)
	}
	s.cancel(nil)
	s.workers.Wait()
	s.tasks.Wait()
	unwatch()
	_ = s.link.conn.Close()
	return err
}

func (s *stratumSession) run() error {
	if err := s.link.handshake(func(msg *StratumMessage) { s.handle(msg) }); err != nil {
		return err
	}
	fmt.Printf("[%s] [Stratum] Authorized worker %s on %s\n", clockLabel(), s.opts.worker, s.link.endpoint)
	s.tasks.Go(func() {
		if err := s.sendShares(); err != nil {
			s.cancel(fmt.Errorf("sending a share failed: %w", err))
		}
	})
	s.tasks.Go(s.report)
	s.authorized = true
	if job := s.job; job != nil {
		s.job = nil
		s.startJob(job)
	}

	limits := s.opts.limits
	_ = s.link.conn.SetReadDeadline(time.Now().Add(limits.idle))
	for {
		msg, err := s.link.receive()
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return fmt.Errorf("no work and no answer to a share for %v", limits.idle)
		}
		if err != nil {
			return fmt.Errorf("read error: %w", err)
		}
		if s.handle(msg) {
			_ = s.link.conn.SetReadDeadline(time.Now().Add(limits.idle))
		}
		if since := s.waiting.Load(); since != 0 && time.Since(time.Unix(0, since)) > limits.answer {
			return fmt.Errorf("pool has not answered a share for %v", limits.answer)
		}
		if s.opts.maxAccepted > 0 && s.accepted.Load() >= s.opts.maxAccepted {
			return nil
		}
	}
}

// handle processes one message. It reports whether the message shows that the pool is working:
// valid work, or the answer to a share.
func (s *stratumSession) handle(msg *StratumMessage) bool {
	switch msg.Method {
	case "":
		id, ok := msg.ID.(float64)
		if !ok || id <= 2 || id > float64(s.lastID.Load()) {
			return false
		}
		s.waiting.Store(0)
		if msg.Error == nil && msg.Result == true {
			fmt.Printf("[%s] [Stratum Share] Accepted (#%d) | Diff: %.4f\n", clockLabel(), s.accepted.Add(1), s.target.Load().difficulty)
		} else {
			fmt.Printf("[%s] [Stratum Share] Rejected (#%d): %s\n", clockLabel(), s.rejected.Add(1), poolText(msg.Error))
		}
		return true
	case stratumRPCMethod("set_difficulty"):
		if difficulty, ok := parseShareDifficulty(msg.Params); ok {
			s.target.Store(newShareTarget(difficulty))
		}
		return false
	case stratumRPCMethod("notify"):
		job, err := parseStratumNotify(msg.Params)
		if err != nil {
			fmt.Printf("[%s] [!] Ignoring malformed Stratum notify payload: %v\n", clockLabel(), err)
			return false
		}
		if s.authorized {
			s.startJob(job)
		} else {
			s.job = job
		}
		return true
	}
	return false
}

// parseShareDifficulty reads the parameter of a set_difficulty message.
func parseShareDifficulty(params []interface{}) (float64, bool) {
	if len(params) == 0 {
		return 0, false
	}
	var difficulty float64
	switch v := params[0].(type) {
	case float64:
		difficulty = v
	case string:
		difficulty, _ = strconv.ParseFloat(v, 64)
	}
	return difficulty, difficulty > 0 && !math.IsInf(difficulty, 0)
}

// startJob makes the workers switch to job. A repeated message with the same work changes nothing,
// but the same job ID with other parameters is new work.
func (s *stratumSession) startJob(job *StratumJob) {
	if s.job != nil {
		repeated := *job
		repeated.CleanJobs = s.job.CleanJobs
		if repeated == *s.job {
			return
		}
		s.stopJob()
		s.workers.Wait()
	}
	if job.CleanJobs {
		// The pool no longer takes shares of earlier jobs. Without this flag it still does, so
		// those in the queue are sent.
		s.epoch.Add(1)
	}
	s.job = job
	ctx, stop := context.WithCancel(s.ctx)
	s.stopJob = stop

	partitionBase := deriveSessionNonceBase(s.link.extraNonce1)
	jobSeq := s.jobSeq
	s.jobSeq++
	fmt.Printf("[%s] [Stratum Job] Height #%d (%s) | Job: %s | Pool Diff: %.4f\n",
		clockLabel(), job.Height, poolText(job.PoWAlgo), job.JobID, s.target.Load().difficulty)

	epoch := s.epoch.Load()
	for i := 0; i < s.opts.threads; i++ {
		startNonce := stratumWorkerStartNonce(partitionBase, jobSeq, i)
		s.workers.Go(func() {
			if err := s.hashJob(ctx, i, job, epoch, startNonce); err != nil {
				s.cancel(fmt.Errorf("hashing job %s failed: %w", job.JobID, err))
			}
		})
	}
}

// workTarget returns the largest hash of job that is sent to the pool: a share, or a block when the
// share difficulty is above the difficulty of the network.
func (s *stratumSession) workTarget(job *StratumJob) [32]byte {
	target := s.target.Load().bytes
	if hashBytesMeetTarget32(&target, &job.networkTarget) {
		return job.networkTarget
	}
	return target
}

// hashJob searches shares of job from nonce on, in steps of the thread count, until ctx is done.
func (s *stratumSession) hashJob(ctx context.Context, workerID int, job *StratumJob, epoch, nonce int64) error {
	block := core.Block{
		Index:      job.Height,
		Timestamp:  job.Timestamp,
		PrevHash:   job.PrevHash,
		MerkleRoot: job.MerkleRoot,
		Miner:      job.PoolAddress,
		Target:     job.Target,
	}
	mode := resolveMinerPoWMode(job.Height, job.PoWAlgo)
	hasher, err := powjob.NewHasher(core.NetworkID(), mode, buildHeaderPrefixBytes(&block), buildHeaderSuffixBytes(&block))
	if err != nil {
		return err
	}
	batchLimit := int64(8192)
	if mode == powModeArmaxHashV1 { // memory-hard, about a millisecond per hash
		batchLimit = 1
	}
	step := int64(s.opts.threads)
	if step < 1 {
		step = 1
	}
	nonce &= maxSafeStratumNonceMask
	var batch int64
	target := s.workTarget(job)
	for ; ; nonce = nextStratumNonce(nonce, step) {
		if batch >= batchLimit {
			s.slots.AddHashes(workerID, uint64(batch))
			batch = 0
			if ctx.Err() != nil {
				return nil
			}
			target = s.workTarget(job)
		}
		hash, err := hasher.HashNonce(nonce)
		if err != nil {
			return err
		}
		batch++
		if !hashBytesMeetTarget32(&hash, &target) {
			continue
		}
		// The pool may have raised the difficulty since the batch began.
		if target = s.workTarget(job); !hashBytesMeetTarget32(&hash, &target) {
			continue
		}
		share := stratumShare{jobID: job.JobID, epoch: epoch, timestamp: job.Timestamp, nonce: nonce}
		if hashBytesMeetTarget32(&hash, &job.networkTarget) {
			select {
			case s.blocks <- share:
				continue
			default:
			}
			select {
			case s.blocks <- share:
				continue
			case <-ctx.Done():
				return nil
			}
		}
		select {
		case s.shares <- share:
		default:
			s.skipped.Add(1)
		}
	}
}

// sendShares submits queued shares until the session ends or the connection fails.
func (s *stratumSession) sendShares() error {
	var lastSent time.Time
	for sequence := uint32(1); ; sequence++ {
		var share stratumShare
		select {
		case share = <-s.blocks:
		default:
			select {
			case share = <-s.blocks:
			case share = <-s.shares:
			case <-s.ctx.Done():
				return nil
			}
		}
		if share.epoch != s.epoch.Load() {
			continue
		}
		if wait := s.opts.limits.shareGap - time.Since(lastSent); wait > 0 {
			select {
			case <-time.After(wait):
			case <-s.ctx.Done():
				return nil
			}
		}
		lastSent = time.Now()
		s.waiting.CompareAndSwap(0, lastSent.UnixNano())
		if err := s.link.send(s.lastID.Add(1), "submit", s.opts.worker, share.jobID, fmt.Sprintf("%08x", sequence),
			fmt.Sprintf("%x", share.timestamp), fmt.Sprintf("0x%x", share.nonce)); err != nil {
			return err
		}
	}
}

// report prints the hashrate and the share counters until the session ends.
func (s *stratumSession) report() {
	ticker := time.NewTicker(s.opts.statsInterval)
	defer ticker.Stop()
	ema := NewSlidingEMA(0.3)
	ema.Reset(0, time.Now())
	for {
		select {
		case <-s.ctx.Done():
			return
		case now := <-ticker.C:
			_, hps := ema.Update(s.slots.TotalHashes(), now)
			skipped := ""
			if n := s.skipped.Load(); n > 0 {
				skipped = fmt.Sprintf(", %d not sent (share difficulty too low for this hashrate)", n)
			}
			fmt.Printf("[%s] [Stratum] %.2f H/s | Diff: %.4f | Shares: %d accepted, %d rejected%s\n",
				now.Format("15:04:05"), hps, s.target.Load().difficulty, s.accepted.Load(), s.rejected.Load(), skipped)
		}
	}
}
