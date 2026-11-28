package main

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncBuffer is a bytes.Buffer that is safe to poll while the child process is still writing.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// freeLoopbackPort returns a currently unused TCP port on 127.0.0.1.
func freeLoopbackPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("no free loopback port: %v", err)
	}
	defer l.Close()
	_, port, err := net.SplitHostPort(l.Addr().String())
	if err != nil {
		t.Fatalf("cannot parse listener address: %v", err)
	}
	return port
}

// daemonStartAttempts bounds how often runIsolatedDaemon retries with fresh ports when a port
// picked by freeLoopbackPort was taken by another process before armcoind could bind it.
const daemonStartAttempts = 3

// isPortConflict reports whether daemon output shows a failed bind on an already used port.
func isPortConflict(output string) bool {
	return strings.Contains(output, "address already in use") ||
		strings.Contains(output, "Only one usage of each socket address")
}

// startIsolatedDaemon starts the built armcoind once with an isolated Testnet data directory,
// fresh loopback-only ports, and extraArgs. exited is closed when the process ends; stop kills
// the process and waits for it, so the temporary directories can be removed.
func startIsolatedDaemon(t *testing.T, bin, dataDir string, extraArgs ...string) (out *syncBuffer, stop func(), exited <-chan struct{}) {
	t.Helper()
	args := []string{
		"-network", "testnet", "-daemon",
		"-datadir", dataDir,
		"-logdir", filepath.Join(filepath.Dir(dataDir), "logs"),
		"-rpcbind", "127.0.0.1", "-rpcport", freeLoopbackPort(t),
		"-p2pbind", "127.0.0.1", "-p2pport", freeLoopbackPort(t),
	}
	args = append(args, extraArgs...)

	out = &syncBuffer{}
	cmd := exec.Command(bin, args...)
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed to start armcoind: %v", err)
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			_ = cmd.Process.Kill()
			<-done
		})
	}
	t.Cleanup(stop)
	return out, stop, done
}

// runIsolatedDaemon starts armcoind via startIsolatedDaemon and waits until its P2P server is
// listening. The free ports are only reserved while freeLoopbackPort probes them, so if the
// daemon reports a port conflict it is restarted with fresh ports, up to daemonStartAttempts
// times. Any other early exit fails the test with the daemon output.
func runIsolatedDaemon(t *testing.T, bin, dataDir string, extraArgs ...string) (*syncBuffer, func()) {
	t.Helper()
	var lastOutput string
	for attempt := 1; attempt <= daemonStartAttempts; attempt++ {
		out, stop, exited := startIsolatedDaemon(t, bin, dataDir, extraArgs...)
		waitFor(30*time.Second, func() bool {
			select {
			case <-exited:
				return true
			default:
			}
			s := out.String()
			return strings.Contains(s, "actively listening") || isPortConflict(s)
		})
		lastOutput = out.String()
		if isPortConflict(lastOutput) {
			stop()
			continue
		}
		select {
		case <-exited:
			t.Fatalf("armcoind exited before its P2P server started; output:\n%s", lastOutput)
		default:
		}
		return out, stop
	}
	t.Fatalf("armcoind hit a port conflict on %d attempts; last output:\n%s", daemonStartAttempts, lastOutput)
	return nil, nil
}

// waitFor polls cond until it returns true or the timeout expires.
func waitFor(timeout time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(200 * time.Millisecond)
	}
	return cond()
}

// TestDaemon_NoSeedsKeepsExplicitPeers_EndToEnd runs the real armcoind binary to cover the
// flag -> config -> peer server path that resolveSeedPeers alone does not exercise:
// -noseeds together with -peers must still register the explicit peer, and -noseeds alone must
// leave the node without peers and say so. The daemon does not mine and never contacts a
// public seed because -noseeds is always set.
func TestDaemon_NoSeedsKeepsExplicitPeers_EndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the armcoind binary")
	}

	bin := filepath.Join(t.TempDir(), "armcoind")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, out)
	}

	const notice = "-noseeds: no seed or explicit peers configured"

	t.Run("noseeds with peers keeps the explicit peer", func(t *testing.T) {
		explicit := "127.0.0.1:" + freeLoopbackPort(t)
		dataDir := filepath.Join(t.TempDir(), "data")
		out, stop := runIsolatedDaemon(t, bin, dataDir, "-noseeds", "-peers", explicit)

		peersPath := filepath.Join(dataDir, "testnet", "peers.json")
		found := waitFor(30*time.Second, func() bool {
			data, err := os.ReadFile(peersPath)
			return err == nil && strings.Contains(string(data), explicit)
		})
		stop()
		if !found {
			t.Fatalf("explicit peer %s was not registered with -noseeds -peers; output:\n%s", explicit, out.String())
		}
		if strings.Contains(out.String(), notice) {
			t.Fatalf("no-peers notice must not be printed when -peers is given; output:\n%s", out.String())
		}
	})

	t.Run("noseeds alone leaves no peers and says so", func(t *testing.T) {
		dataDir := filepath.Join(t.TempDir(), "data")
		out, stop := runIsolatedDaemon(t, bin, dataDir, "-noseeds")

		announced := waitFor(30*time.Second, func() bool {
			return strings.Contains(out.String(), notice)
		})
		// Give the node a moment to start its P2P server before checking the address book.
		waitFor(5*time.Second, func() bool {
			return strings.Contains(out.String(), "actively listening")
		})
		stop()
		if !announced {
			t.Fatalf("expected the no-peers notice with -noseeds alone; output:\n%s", out.String())
		}
		data, err := os.ReadFile(filepath.Join(dataDir, "testnet", "peers.json"))
		if err == nil && strings.Contains(string(data), `"address"`) {
			t.Fatalf("-noseeds alone must not register any peer; peers.json:\n%s", data)
		}
	})
}
