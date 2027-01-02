//go:build testhooks

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
)

// minerCommand prepares armminer for one daemon, without cookies or credentials of this machine.
func minerCommand(t *testing.T, ctx context.Context, daemon string, args ...string) *exec.Cmd {
	t.Helper()
	for _, name := range []string{"ARMX_RPC_USER", "ARMX_RPC_PASSWORD", "ARMX_MINE_KEY", "ARMX_MINER_KEY", "ARMX_NETWORK"} {
		t.Setenv(name, "")
	}
	return exec.CommandContext(ctx, getMinerBinary(t), append([]string{
		"-network", "testnet", "-datadir", t.TempDir(), "-threads", "1", "-miner", soloTestMiner, "-daemon", daemon,
	}, args...)...)
}

// TestMinerCLI_QueriesFailOnUnusableDaemon checks the exit code of the query modes, which scripts
// and health checks rely on.
func TestMinerCLI_QueriesFailOnUnusableDaemon(t *testing.T) {
	useTestnet(t)
	now := time.Now().Unix()
	answer := func(netID string, status int, body map[string]any) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if netID != "" {
				w.Header().Set("X-Network-ID", netID)
			}
			w.WriteHeader(status)
			switch {
			case body != nil:
				_ = json.NewEncoder(w).Encode(body)
			case r.URL.Path == "/getblocktemplate":
				_ = json.NewEncoder(w).Encode(BlockTemplate{
					Height: soloTestHeight, PreviousBlockHash: strings.Repeat("0a", 32), CurTime: now, MaxTime: now + 15,
					Target: strings.Repeat("0", 8) + strings.Repeat("f", 56), CoinbaseValue: 6_012_345_678,
				})
			case r.URL.Path == "/mempool":
				_, _ = w.Write([]byte(`[]`))
			default:
				_, _ = w.Write([]byte(`{"blocks":25000}`))
			}
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	netID := core.NetworkID()
	denied := map[string]any{"status": "error", "message": "RPC credentials required"}

	modes := []struct {
		flag, wantOK string
	}{
		{"-getmininginfo", "25000"},
		{"-getworkinfo", "60.12345678 tARMX (6012345678 Armoids)"},
		{"-mempool", "0"},
		{"-dry-run", "SUCCESS"},
	}
	daemons := []struct {
		name, url, want string // want is "" for a daemon that answers properly
	}{
		{"healthy", answer(netID, http.StatusOK, nil).URL, ""},
		{"HTTP 401", answer(netID, http.StatusUnauthorized, denied).URL, "RPC credentials required (HTTP 401)"},
		{"HTTP 500", answer(netID, http.StatusInternalServerError, nil).URL, "HTTP 500"},
		{"other network", answer("ARMX-SOAK-1", http.StatusOK, nil).URL, "ARMX-SOAK-1"},
		{"no network", answer("", http.StatusOK, nil).URL, "X-Network-ID"},
	}
	for _, mode := range modes {
		for _, d := range daemons {
			t.Run(mode.flag+"/"+d.name, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
				defer cancel()
				out, err := minerCommand(t, ctx, d.url, mode.flag).CombinedOutput()
				if d.want == "" {
					if err != nil || !strings.Contains(string(out), mode.wantOK) {
						t.Fatalf("err = %v, output:\n%s\nwant success and %q", err, out, mode.wantOK)
					}
					return
				}
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(out), d.want) {
					t.Fatalf("err = %v, output:\n%s\nwant exit code 1 and %q", err, out, d.want)
				}
			})
		}
	}

	t.Run("-dry-run/foreign treasury address", func(t *testing.T) {
		srv := answer(netID, http.StatusOK, map[string]any{
			"height": soloTestHeight, "previousblockhash": strings.Repeat("0a", 32), "curtime": now, "maxtime": now + 15,
			"target": strings.Repeat("f", 64), "coinbasevalue": 48 * core.CoinUnit,
			"treasury_active": true, "treasury_address": soloTestMiner, "treasury_value": 12 * core.CoinUnit,
		})
		out, err := minerCommand(t, t.Context(), srv.URL, "-dry-run").CombinedOutput()
		if err == nil || !strings.Contains(string(out), "treasury_active") || strings.Contains(string(out), "SUCCESS") {
			t.Fatalf("err = %v, output:\n%s\nwant a refusal of the treasury fields", err, out)
		}
	})
}

// TestMinerCLI_RemoteModeReadsLateBody covers the delegated mode (-remote): the daemon sends the
// headers first and the mined block later, and a daemon of another network is not used.
func TestMinerCLI_RemoteModeReadsLateBody(t *testing.T) {
	useTestnet(t)
	mine := func(netID string) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Network-ID", netID)
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			time.Sleep(100 * time.Millisecond)
			_, _ = w.Write([]byte(`{"block":"` + strings.Repeat("0", 2<<20) + `","status":"success"}`))
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	for _, tc := range []struct{ name, netID, want string }{
		{"block mined", core.NetworkID(), "[OK] Block mined"},
		{"other network", "ARMX-SOAK-1", `cannot be used: daemon runs network "ARMX-SOAK-1"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			cmd := minerCommand(t, ctx, mine(tc.netID).URL, "-remote")
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			var output strings.Builder
			for lines := bufio.NewScanner(stdout); lines.Scan(); {
				output.WriteString(lines.Text() + "\n")
				if strings.Contains(lines.Text(), tc.want) || strings.Contains(lines.Text(), "rejected") {
					break
				}
			}
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			if !strings.Contains(output.String(), tc.want) {
				t.Fatalf("output:\n%s\nwant %q", output.String(), tc.want)
			}
		})
	}
}

// TestMinerCLI_BenchmarkRespectsNetworkAndThreads verifies that -benchmark runs after
// core.SetNetwork and GetOptimalCPUWorkerThreads rather than defaulting to Testnet/NumCPU.
func TestMinerCLI_BenchmarkRespectsNetworkAndThreads(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, getMinerBinary(t), "-local-mainnet", "-threads", "2", "-benchmark")
	for _, name := range []string{"ARMX_RPC_USER", "ARMX_RPC_PASSWORD", "ARMX_MINE_KEY", "ARMX_MINER_KEY", "ARMX_NETWORK"} {
		t.Setenv(name, "")
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("benchmark exited with %v:\n%s", err, out)
	}
	text := string(out)
	if !strings.Contains(text, "ARMX-MAINNET-1") {
		t.Fatalf("expected ARMX-MAINNET-1 in benchmark output, got:\n%s", text)
	}
	if !strings.Contains(text, "across 2 thread(s)") {
		t.Fatalf("expected 2 threads in benchmark output, got:\n%s", text)
	}
}
