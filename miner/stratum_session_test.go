//go:build testhooks

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
)

// Tests in a synctest bubble run on a fake clock, which stands still while a goroutine works.
// Their sessions therefore have no hashing threads, and the test queues the shares itself.

// poolSide is the pool's end of a connection. Its methods report false or nil when the
// connection has ended.
type poolSide struct {
	conn  net.Conn
	in    *bufio.Reader
	ended <-chan struct{} // the session has ended; only for startSession
}

func newPoolSide(conn net.Conn) *poolSide {
	return &poolSide{conn: conn, in: bufio.NewReader(conn)}
}

// pause waits for d, or returns false when the session ends.
func (p *poolSide) pause(d time.Duration) bool {
	select {
	case <-p.ended:
		return false
	case <-time.After(d):
		return true
	}
}

func (p *poolSide) write(line string) bool {
	_, err := p.conn.Write([]byte(line + "\n"))
	return err == nil
}

func (p *poolSide) send(message map[string]interface{}) bool {
	line, err := json.Marshal(message)
	return err == nil && p.write(string(line))
}

func (p *poolSide) answer(id, result, failure interface{}) bool {
	return p.send(map[string]interface{}{"id": id, "result": result, "error": failure})
}

func (p *poolSide) setDifficulty(difficulty float64) bool {
	return p.send(map[string]interface{}{"id": nil, "method": "mining.set_difficulty", "params": []interface{}{difficulty}})
}

func (p *poolSide) notify(params []interface{}) bool {
	return p.send(map[string]interface{}{"id": nil, "method": "mining.notify", "params": params})
}

func (p *poolSide) receive() *StratumMessage {
	line, err := p.in.ReadBytes('\n')
	var msg StratumMessage
	if err != nil || json.Unmarshal(line, &msg) != nil {
		return nil
	}
	return &msg
}

// silent reports whether the miner sends nothing for d.
func (p *poolSide) silent(d time.Duration) bool {
	_ = p.conn.SetReadDeadline(time.Now().Add(d))
	defer func() { _ = p.conn.SetReadDeadline(time.Time{}) }()
	_, err := p.in.Peek(1)
	return errors.Is(err, os.ErrDeadlineExceeded)
}

func (p *poolSide) confirmSubscribe() bool {
	return p.answer(1, []interface{}{[]interface{}{}, "0a0b", 4}, nil)
}

// login confirms the worker.
func (p *poolSide) login() bool {
	subscribe, authorize := p.receive(), p.receive()
	return subscribe != nil && authorize != nil && subscribe.Method == "mining.subscribe" &&
		authorize.Method == "mining.authorize" && p.confirmSubscribe() && p.answer(2, true, nil)
}

const (
	everyHash = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff" // network target: each hash is a block
	noHash    = "0000000000000000000000000000000000000000000000000000000000000001"
)

// testWork returns the parameters of a work notification.
func testWork(jobID, networkTarget string, clean bool) []interface{} {
	return []interface{}{jobID, strings.Repeat("0a", 32), strings.Repeat("0b", 32), soloTestMiner, networkTarget, "671f8c00", clean, float64(soloTestHeight), "armaxhash-v2"}
}

func testStratumOptions(threads int) stratumOptions {
	return newStratumOptions(soloTestMiner, "rig", "", threads, 3600)
}

// startSession connects a session to the returned pool side. The channel receives the result.
// Nothing is buffered between the two: a write waits until the other side has read it.
func startSession(t *testing.T, opts stratumOptions) (*poolSide, *stratumSession, <-chan error) {
	t.Helper()
	minerConn, poolConn := net.Pipe()
	link := &stratumLink{endpoint: "test pool", conn: minerConn, reader: bufio.NewReader(minerConn), opts: opts}
	s := newStratumSession(t.Context(), link)
	ended, done := make(chan error, 1), make(chan struct{})
	go func() {
		defer close(done)
		ended <- s.mine()
	}()
	t.Cleanup(func() {
		_ = poolConn.Close()
		<-done
	})
	p := newPoolSide(poolConn)
	p.ended = s.ctx.Done()
	return p, s, ended
}

func checkEnd(t *testing.T, ended <-chan error, wantErr string, start time.Time, after, tolerance time.Duration) {
	t.Helper()
	var err error
	select {
	case err = <-ended:
	case <-time.After(time.Hour):
	}
	if err == nil || !strings.Contains(err.Error(), wantErr) {
		t.Errorf("the session ended with %v; want %q", err, wantErr)
	}
	if took := time.Since(start); took < after || took > after+tolerance {
		t.Errorf("the session ended after %v; want %v", took, after)
	}
}

func TestStratumSession_HandshakeNeedsBothConfirmations(t *testing.T) {
	useTestnet(t)
	repeat := func(p *poolSide, send func() bool) {
		for send() && p.pause(time.Second) {
		}
	}
	for _, tc := range []struct {
		name  string
		pool  func(p *poolSide)
		want  string
		after time.Duration
	}{
		{"no answer", func(p *poolSide) { p.receive(); p.receive() }, "within 15s (subscribed: false, authorized: false)", 15 * time.Second},
		{"only work", func(p *poolSide) {
			p.receive()
			p.receive()
			p.confirmSubscribe()
			repeat(p, func() bool { return p.setDifficulty(1) && p.notify(testWork("job", noHash, true)) })
		}, "within 15s (subscribed: true, authorized: false)", 15 * time.Second},
		{"only the authorization", func(p *poolSide) {
			p.receive()
			p.receive()
			p.answer(2, true, nil)
		}, "within 15s (subscribed: false, authorized: true)", 15 * time.Second},
		{"lines without a message", func(p *poolSide) {
			p.receive()
			p.receive()
			repeat(p, func() bool { return p.write("") && p.write("not json") && p.write("null") && p.answer(3, true, nil) })
		}, "within 15s", 15 * time.Second},
		{"requests not read", func(*poolSide) {}, "subscribe write error", 10 * time.Second},

		{"worker refused", func(p *poolSide) {
			p.receive()
			p.receive()
			p.confirmSubscribe()
			p.answer(2, false, nil)
		}, "authorize refused, result: false", 0},
		{"authorization without a result", func(p *poolSide) {
			p.receive()
			p.receive()
			p.confirmSubscribe()
			p.answer(2, nil, nil)
		}, "authorize refused", 0},
		{"worker rejected with an error", func(p *poolSide) {
			p.receive()
			p.receive()
			p.answer(2, nil, []interface{}{24, "bad\x1b[2J worker", nil})
		}, "authorize rejected: [24 bad?[2J worker <nil>]", 0},
		{"subscription refused", func(p *poolSide) {
			p.receive()
			p.receive()
			p.answer(1, nil, nil)
		}, "subscribe refused", 0},
		{"subscription rejected with an error", func(p *poolSide) {
			p.receive()
			p.receive()
			p.answer(1, nil, "full")
		}, "subscribe error: full", 0},
		{"connection closed", func(p *poolSide) {
			p.receive()
			p.receive()
			_ = p.conn.Close()
		}, "read error before the worker was authorized", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				p, s, ended := startSession(t, testStratumOptions(0))
				go tc.pool(p)
				checkEnd(t, ended, tc.want, start, tc.after, 0)
				if s.jobSeq != 0 {
					t.Error("work was started without the confirmation of the pool")
				}
			})
		})
	}
}

// TestStratumSession_HashesOnlyAfterConfirmation sends work before the pool has confirmed the
// worker. Every hash is a share here, so that any hashing shows at once.
func TestStratumSession_HashesOnlyAfterConfirmation(t *testing.T) {
	useTestnet(t)
	subscribe := func(p *poolSide) bool { return p.confirmSubscribe() }
	authorize := func(p *poolSide) bool { return p.answer(2, true, nil) }
	for _, tc := range []struct {
		name          string
		first, second func(p *poolSide) bool
	}{
		{"subscribe first", subscribe, authorize},
		{"authorize first", authorize, subscribe},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, s, _ := startSession(t, testStratumOptions(2))
			p.receive()
			p.receive()
			if !p.setDifficulty(minShareDifficulty) || !p.notify(testWork("old", noHash, true)) || !p.notify(testWork("current", noHash, true)) || !tc.first(p) {
				t.Fatal("the session ended early")
			}
			if !p.silent(100*time.Millisecond) || len(s.shares) != 0 || s.slots.TotalHashes() != 0 {
				t.Fatal("the miner hashed before the pool had confirmed the worker")
			}
			tc.second(p)
			if msg := p.receive(); msg == nil || msg.Method != "mining.submit" || msg.Params[0] != soloTestMiner+".rig" || msg.Params[1] != "current" {
				t.Fatalf("got %+v; want a share of the latest work", msg)
			}
		})
	}
}

// TestStratumSession_EndsWhenPoolStopsWorking covers the limits after the handshake.
func TestStratumSession_EndsWhenPoolStopsWorking(t *testing.T) {
	useTestnet(t)
	// newWork sends work every two seconds, as a pool does under Armax-ASERT-AW.
	newWork := func(p *poolSide) {
		for i := 0; p.notify(testWork(fmt.Sprint("job", i), noHash, false)) && p.pause(2*time.Second); i++ {
		}
	}
	for _, tc := range []struct {
		name  string
		pool  func(p *poolSide, s *stratumSession)
		want  string
		after time.Duration
	}{
		{"nothing sent", func(*poolSide, *stratumSession) {}, "no work and no answer to a share for 5m0s", 5 * time.Minute},
		{"nothing useful sent", func(p *poolSide, _ *stratumSession) {
			for p.write("") && p.write("not json") && p.write("{}") && p.setDifficulty(2) && p.answer(3, true, nil) &&
				p.notify(testWork("bad job", noHash, true)) && p.send(map[string]interface{}{"method": "client.show_message"}) &&
				p.pause(time.Second) {
			}
		}, "no work and no answer to a share for 5m0s", 5 * time.Minute},
		{"shares not answered", func(p *poolSide, s *stratumSession) {
			go newWork(p)
			go func() {
				for p.receive() != nil {
				}
			}()
			for more := true; more; more = p.pause(10 * time.Second) {
				s.shares <- stratumShare{jobID: "job"}
			}
		}, "pool has not answered a share for 2m0s", 2 * time.Minute},
		{"shares not read", func(p *poolSide, s *stratumSession) {
			go newWork(p)
			s.shares <- stratumShare{jobID: "job"}
		}, "sending a share failed", 10 * time.Second},
		{"connection closed", func(p *poolSide, _ *stratumSession) { _ = p.conn.Close() }, "read error: EOF", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p, s, ended := startSession(t, testStratumOptions(0))
				if !p.login() {
					t.Fatal("login failed")
				}
				start := time.Now()
				go tc.pool(p, s)
				checkEnd(t, ended, tc.want, start, tc.after, 2*time.Second)
				if n := s.accepted.Load(); n != 0 {
					t.Errorf("%d answers to requests that were never sent were counted", n)
				}
			})
		})
	}
}

// TestStratumSession_KeepsWorkingPool runs for an hour with the least that a pool may send.
func TestStratumSession_KeepsWorkingPool(t *testing.T) {
	useTestnet(t)
	for _, tc := range []struct {
		name                       string
		workEvery, shareEvery, lag time.Duration
	}{
		{"work without shares", 4 * time.Minute, 0, 0},
		{"answers without new work", 0, 4 * time.Minute, 0},
		{"slow answers", 0, 30 * time.Second, 100 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p, s, ended := startSession(t, testStratumOptions(0))
				if !p.login() {
					t.Fatal("login failed")
				}
				every := func(d time.Duration, do func()) {
					for more := d > 0; more; more = p.pause(d) {
						do()
					}
				}
				go every(tc.workEvery, func() { p.notify(testWork("job", noHash, false)) })
				go every(tc.shareEvery, func() { s.shares <- stratumShare{jobID: "job"} })
				go func() {
					for msg := p.receive(); msg != nil; msg = p.receive() {
						time.AfterFunc(tc.lag, func() { p.answer(msg.ID, nil, []interface{}{21, "Job not found", nil}) })
					}
				}()
				select {
				case err := <-ended:
					t.Fatalf("the session ended: %v", err)
				case <-time.After(time.Hour):
				}
				if tc.shareEvery > 0 && s.rejected.Load() == 0 {
					t.Error("refused shares were not counted")
				}
			})
		})
	}
}

// TestStratumSession_SendsQueuedShares checks what is left in the queue after a job switch: blocks
// go first, and shares of earlier jobs are sent only if the pool still accepts them.
func TestStratumSession_SendsQueuedShares(t *testing.T) {
	useTestnet(t)
	for _, tc := range []struct {
		name  string
		clean bool
		want  string // nonces
	}{
		{"earlier jobs stay valid", false, "0x1 0xb1 0xb2 0xb3 0xb4 0xb5 0xb6 0xb7 0xb8 0x2 0x3 0x4"},
		{"earlier jobs end", true, "0x1 0xb5 0xb6 0xb7 0xb8 0x4"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p, s, _ := startSession(t, testStratumOptions(0))
				queue := func(ch chan stratumShare, job string, nonces ...int64) {
					for _, nonce := range nonces {
						ch <- stratumShare{jobID: job, epoch: s.epoch.Load(), timestamp: 0x671f8c00, nonce: nonce}
					}
				}
				if !p.login() || !p.notify(testWork("job1", noHash, true)) {
					t.Fatal("login failed")
				}
				synctest.Wait()
				queue(s.shares, "job1", 1) // the pool does not read, so this one stays in progress
				synctest.Wait()
				queue(s.shares, "job1", 2, 3)
				queue(s.blocks, "job1", 0xb1, 0xb2, 0xb3, 0xb4)
				p.notify(testWork("job2", noHash, tc.clean))
				synctest.Wait()
				queue(s.shares, "job2", 4)
				queue(s.blocks, "job2", 0xb5, 0xb6, 0xb7, 0xb8)

				var got []string
				for !p.silent(time.Second) {
					msg := p.receive()
					if msg == nil || msg.Method != "mining.submit" || len(msg.Params) != 5 || msg.Params[0] != soloTestMiner+".rig" || msg.Params[3] != "671f8c00" {
						t.Fatalf("unexpected request %+v", msg)
					}
					got = append(got, msg.Params[4].(string))
				}
				if got := strings.Join(got, " "); got != tc.want {
					t.Fatalf("the pool received %s; want %s", got, tc.want)
				}
			})
		})
	}
}

func TestStratumSession_LimitsShareRate(t *testing.T) {
	useTestnet(t)
	synctest.Test(t, func(t *testing.T) {
		p, s, _ := startSession(t, testStratumOptions(0))
		if !p.login() {
			t.Fatal("login failed")
		}
		for range maxQueuedShares / 2 {
			s.shares <- stratumShare{jobID: "job"}
			s.blocks <- stratumShare{jobID: "job"}
			if len(s.blocks) == maxQueuedBlocks {
				break
			}
		}
		ids := map[interface{}]bool{}
		start, last := time.Now(), time.Time{}
		for !p.silent(time.Second) {
			msg := p.receive()
			if ids[msg.ID] || time.Since(last) < defaultStratumLimits.shareGap {
				t.Fatalf("share %d came %v after the one before it, with ID %v", len(ids)+1, time.Since(last), msg.ID)
			}
			ids[msg.ID], last = true, time.Now()
		}
		if want := time.Duration(len(ids)-1) * defaultStratumLimits.shareGap; len(ids) < 2*maxQueuedBlocks || last.Sub(start) != want {
			t.Fatalf("%d shares took %v; want %v", len(ids), last.Sub(start), want)
		}
	})
}

// TestStratumSession_SwitchesToChangedWork checks when a notification restarts the workers.
func TestStratumSession_SwitchesToChangedWork(t *testing.T) {
	useTestnet(t)
	synctest.Test(t, func(t *testing.T) {
		p, s, _ := startSession(t, testStratumOptions(0))
		if !p.login() {
			t.Fatal("login failed")
		}
		steps := []struct {
			name     string
			change   func(work []interface{})
			restarts bool
		}{
			{"first work", func([]interface{}) {}, true},
			{"repeated", func([]interface{}) {}, false},
			{"repeated with the other clean flag", func(w []interface{}) { w[6] = false }, false},
			{"other merkle root", func(w []interface{}) { w[2] = strings.Repeat("0c", 32) }, true},
			{"other time", func(w []interface{}) { w[5] = "671f8c02" }, true},
			{"other target", func(w []interface{}) { w[4] = everyHash }, true},
			{"other height", func(w []interface{}) { w[7] = float64(soloTestHeight + 1) }, true},
			{"unusable", func(w []interface{}) { w[3] = "nobody" }, false},
		}
		for _, step := range steps {
			before, work := s.jobSeq, testWork("job", noHash, true)
			step.change(work)
			p.notify(work)
			synctest.Wait()
			if restarted := s.jobSeq != before; restarted != step.restarts {
				t.Errorf("%s: restarted = %v; want %v", step.name, restarted, step.restarts)
			}
			if want, err := parseStratumNotify(work); step.restarts && (err != nil || *s.job != *want) {
				t.Errorf("%s: running %+v; want %+v", step.name, s.job, want)
			}
		}
	})
}

// TestStratumSession_SlowPoolDoesNotStopHashing uses a pool that asks for every hash and then reads
// none of them. The first share stays in progress for the whole test.
func TestStratumSession_SlowPoolDoesNotStopHashing(t *testing.T) {
	useTestnet(t)
	opts := testStratumOptions(2)
	opts.limits.write = time.Hour
	p, s, ended := startSession(t, opts)
	_ = p.conn.SetWriteDeadline(time.Now().Add(time.Minute))
	if !p.login() || !p.setDifficulty(1e-9) || !p.notify(testWork("job", noHash, true)) {
		t.Fatal("login failed")
	}
	waitFor(t, "a full share queue", func() bool { return s.skipped.Load() > 0 })

	for i := range 20 {
		if !p.notify(testWork(fmt.Sprint("job", i), noHash, i%2 == 0)) {
			t.Fatal("the miner did not take new work")
		}
	}
	hashes := s.slots.TotalHashes()
	waitFor(t, "more hashes", func() bool { return s.slots.TotalHashes() > hashes+20_000 })
	if len(ended) != 0 || s.lastID.Load() != 3 {
		t.Errorf("ended = %v, last request ID = %d; want one share in progress", len(ended) != 0, s.lastID.Load())
	}
	if got := s.target.Load().difficulty; got != minShareDifficulty {
		t.Errorf("share difficulty = %v; want the lower limit %v", got, minShareDifficulty)
	}
}

// TestStratumSession_SendsEveryBlock uses a share difficulty far above that of the network. Every
// hash is then a block, and none may be left out, no matter how slow the pool is.
func TestStratumSession_SendsEveryBlock(t *testing.T) {
	useTestnet(t)
	opts := testStratumOptions(1)
	opts.limits.shareGap = 0
	p, _, _ := startSession(t, opts)
	if !p.login() || !p.setDifficulty(1e12) || !p.notify(testWork("job", everyHash, true)) {
		t.Fatal("login failed")
	}
	_ = p.conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	first := deriveSessionNonceBase("0a0b")
	for i := range int64(5 * maxQueuedBlocks) {
		if msg := p.receive(); msg == nil || msg.Params[4] != fmt.Sprintf("0x%x", first+i) {
			t.Fatalf("block %d: got %+v; want nonce 0x%x", i, msg, first+i)
		}
	}
}

func TestParseShareDifficulty(t *testing.T) {
	for _, tc := range []struct {
		params []interface{}
		want   float64
		ok     bool
	}{
		{[]interface{}{4096.0}, 4096, true},
		{[]interface{}{"0.5"}, 0.5, true},
		{[]interface{}{1e-300}, 1e-300, true},
		{nil, 0, false},
		{[]interface{}{0.0}, 0, false},
		{[]interface{}{-1.0}, 0, false},
		{[]interface{}{"NaN"}, 0, false},
		{[]interface{}{"Inf"}, 0, false},
		{[]interface{}{"x"}, 0, false},
		{[]interface{}{true}, 0, false},
	} {
		if got, ok := parseShareDifficulty(tc.params); ok != tc.ok || ok && got != tc.want {
			t.Errorf("parseShareDifficulty(%v) = %v, %v; want %v, %v", tc.params, got, ok, tc.want, tc.ok)
		}
	}

	// The limit must let every hash pass, because the pool counts on it for the lowest difficulties.
	if got := newShareTarget(1e-300); got.difficulty != minShareDifficulty || new(big.Int).SetBytes(got.bytes[:]).Cmp(new(big.Int).Rsh(core.MaxTarget256, 1)) < 0 {
		t.Errorf("newShareTarget(1e-300) = %v, %x", got.difficulty, got.bytes)
	}
	if got := newShareTarget(4096); got.difficulty != 4096 || new(big.Int).SetBytes(got.bytes[:]).Cmp(floatDifficultyToTarget(4096)) != 0 {
		t.Errorf("newShareTarget(4096) = %v, %x", got.difficulty, got.bytes)
	}
}

func TestPoolText(t *testing.T) {
	for in, want := range map[string]string{
		"Low difficulty share":   "Low difficulty share",
		"a\nb\r\x1b[31mc\u202ed": "a?b??[31mc?d",
		strings.Repeat("x", 300): strings.Repeat("x", 200) + "...",
	} {
		if got := poolText(in); got != want {
			t.Errorf("poolText(%q) = %q; want %q", in, got, want)
		}
	}
}

func TestPoolAndDaemonAddresses(t *testing.T) {
	for _, tc := range []struct{ in, want, host string }{
		{"pool.example.com", "pool.example.com:3333", "pool.example.com"},
		{"pool.example.com:4444/", "pool.example.com:4444", "pool.example.com"},
		{"pool.example.com:", "pool.example.com:3333", "pool.example.com"},
		{"stratum+tcp://LocalHost:3333", "127.0.0.1:3333", "127.0.0.1"},
		{"localhost", "127.0.0.1:3333", "127.0.0.1"},
		{"ssl://LOCALHOST", "stratum+ssl://127.0.0.1:3334", "127.0.0.1"},
		{"localhost.example.com:3333", "localhost.example.com:3333", "localhost.example.com"},
		{"::1", "[::1]:3333", "::1"},
		{"[::1]", "[::1]:3333", "::1"},
		{"[::1]:4444", "[::1]:4444", "::1"},
		{"stratum+tcp://2001:db8::5", "[2001:db8::5]:3333", "2001:db8::5"},
		{"stratum+ssl://[2001:db8::5]", "stratum+ssl://[2001:db8::5]:3334", "2001:db8::5"},
		{"tls://[2001:db8::5]:4444", "stratum+ssl://[2001:db8::5]:4444", "2001:db8::5"},
	} {
		got := parseStratumPoolAddresses(tc.in)
		if len(got) != 1 || got[0] != tc.want || stratumPoolHost(got[0]) != tc.host {
			t.Errorf("parseStratumPoolAddresses(%q) = %v; want %q with host %q", tc.in, got, tc.want, tc.host)
		}
	}

	for in, want := range map[string]string{
		" 127.0.0.1:19333/ ":              "http://127.0.0.1:19333",
		"localhost:19333":                 "http://127.0.0.1:19333",
		"http://LocalHost:19333":          "http://127.0.0.1:19333",
		"HTTPS://localhost:19333":         "https://127.0.0.1:19333",
		"https://node.example.com/rpc/":   "https://node.example.com/rpc",
		"http://localhost.example.com:80": "http://localhost.example.com:80",
		"  ":                              "",
	} {
		if got := normalizeDaemonURL(in); got != want {
			t.Errorf("normalizeDaemonURL(%q) = %q; want %q", in, got, want)
		}
	}
}

// startPool listens on a local port and runs serve for each connection.
func startPool(t *testing.T, serve func(p *poolSide)) (endpoint string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var (
		mu    sync.Mutex
		conns []net.Conn
		wg    sync.WaitGroup
	)
	wg.Go(func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
			wg.Go(func() { serve(newPoolSide(conn)) })
		}
	})
	t.Cleanup(func() {
		_ = listener.Close()
		mu.Lock()
		for _, conn := range conns {
			_ = conn.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	return listener.Addr().String()
}

// startLoop mines on pools. The returned function sends the shutdown signal once and checks that
// the loop ends soon.
func startLoop(t *testing.T, pools ...string) (shutdown func()) {
	t.Helper()
	stop, done := make(chan os.Signal, 1), make(chan struct{})
	go func() {
		defer close(done)
		runStratumMiningLoop(stop, pools, soloTestMiner, "rig", "", 2, 1)
	}()
	var once sync.Once
	shutdown = func() {
		once.Do(func() {
			stop <- os.Interrupt
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Error("the miner did not stop after the shutdown signal")
			}
		})
	}
	t.Cleanup(shutdown)
	return shutdown
}

func TestStratumLoop_OneSignalStopsEveryState(t *testing.T) {
	useTestnet(t)
	for _, tc := range []struct {
		name   string
		prefix string
		serve  func(p *poolSide)
	}{
		{"mining", "", func(p *poolSide) {
			p.login()
			for p.setDifficulty(1) && p.notify(testWork("job", noHash, true)) && p.receive() != nil {
			}
		}},
		{"waiting for the authorization", "", func(p *poolSide) { p.in.WriteTo(discard{}) }},
		{"waiting for the TLS handshake", "stratum+ssl://", func(p *poolSide) { p.in.WriteTo(discard{}) }},
		{"waiting to reconnect", "", func(p *poolSide) { _ = p.conn.Close() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			connected := make(chan struct{}, 100)
			endpoint := startPool(t, func(p *poolSide) {
				connected <- struct{}{}
				tc.serve(p)
			})
			shutdown := startLoop(t, tc.prefix+endpoint)
			<-connected
			time.Sleep(100 * time.Millisecond)
			shutdown()
		})
	}
}

type discard struct{}

func (discard) Write(b []byte) (int, error) { return len(b), nil }

// TestStratumLoop_LeavesSilentPool starts with a pool that accepts connections and sends work, but
// never confirms the worker.
func TestStratumLoop_LeavesSilentPool(t *testing.T) {
	useTestnet(t)
	limits := defaultStratumLimits
	t.Cleanup(func() { defaultStratumLimits = limits })
	defaultStratumLimits.handshake = 200 * time.Millisecond

	silent := startPool(t, func(p *poolSide) {
		p.confirmSubscribe()
		for p.setDifficulty(1) && p.notify(testWork("job", noHash, true)) {
			time.Sleep(10 * time.Millisecond)
		}
	})
	submitted := make(chan struct{}, 1)
	working := startPool(t, func(p *poolSide) {
		if !p.login() || !p.setDifficulty(1) || !p.notify(testWork("job", noHash, true)) {
			return
		}
		for msg := p.receive(); msg != nil; msg = p.receive() {
			select {
			case submitted <- struct{}{}:
			default:
			}
		}
	})
	shutdown := startLoop(t, silent, working)
	select {
	case <-submitted:
	case <-time.After(20 * time.Second):
		t.Error("the miner did not move on to the working pool")
	}
	shutdown()
}

func TestStratumPoolCheck(t *testing.T) {
	useTestnet(t)
	for _, tc := range []struct {
		name  string
		serve func(p *poolSide)
		want  string
	}{
		{"confirmed", func(p *poolSide) { p.login() }, ""},
		{"refused", func(p *poolSide) { p.confirmSubscribe(); p.answer(2, false, nil) }, "authorize refused"},
		{"closed", func(p *poolSide) { _ = p.conn.Close() }, "error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := testStratumPoolConnection(startPool(t, tc.serve), soloTestMiner, "rig", "")
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("err = %v; want %q", err, tc.want)
			}
		})
	}
}

// TestDialStratumEndpoint_LimitsTLSHandshake connects to a server that never answers.
func TestDialStratumEndpoint_LimitsTLSHandshake(t *testing.T) {
	endpoint := startPool(t, func(p *poolSide) { p.in.WriteTo(discard{}) })
	start := time.Now()
	conn, err := dialStratumEndpoint(context.Background(), "stratum+ssl://"+endpoint, 100*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		t.Fatal("connected without a TLS handshake")
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("the attempt took %v", took)
	}
}
