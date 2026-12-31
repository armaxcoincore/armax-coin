package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func findBashForScriptTest(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		for _, candidate := range []string{
			`C:\Program Files\Git\bin\bash.exe`,
			`C:\Program Files (x86)\Git\bin\bash.exe`,
		} {
			if _, err := os.Stat(candidate); err == nil {
				return candidate
			}
		}
		return ""
	}
	if p, err := exec.LookPath("bash"); err == nil {
		return p
	}
	return ""
}

func TestBuildAndMakefile_Invariants(t *testing.T) {
	root := repoRootFromScripts(t)

	t.Run("Makefile reproducible build and testhooks flags", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(root, "Makefile"))
		if err != nil {
			t.Fatalf("read Makefile: %v", err)
		}
		text := string(raw)
		for _, want := range []string{
			"-trimpath",
			"-buildid=",
			"go test -tags testhooks ./...",
			"go test -tags testhooks -race ./...",
			"go vet -tags testhooks ./...",
			"-rpcport",
			"-p2pport",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("Makefile missing required token %q", want)
			}
		}
	})

	t.Run("build-all.ps1 targets, binaries, reproducible flags, and HTTPS TSA", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(root, "scripts", "build-all.ps1"))
		if err != nil {
			t.Fatalf("read build-all.ps1: %v", err)
		}
		text := string(raw)
		for _, want := range []string{
			"darwin-arm64",
			"./cli/armreconcile",
			"-trimpath",
			"-buildid=",
			"https://timestamp.sectigo.com",
			"https://timestamp.acs.microsoft.com",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("build-all.ps1 missing required token %q", want)
			}
		}
		if strings.Contains(text, "http://timestamp.") {
			t.Error("build-all.ps1 must not use plaintext http:// timestamp servers")
		}
	})

	t.Run("build-release.ps1 LF SHA256SUMS, HTTPS TSA, and dynamic version", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(root, "scripts", "build-release.ps1"))
		if err != nil {
			t.Fatalf("read build-release.ps1: %v", err)
		}
		text := string(raw)
		for _, want := range []string{
			"Write-Utf8LFFile",
			"core\\consensus.go",
			"https://timestamp.sectigo.com",
			"https://timestamp.acs.microsoft.com",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("build-release.ps1 missing required token %q", want)
			}
		}
		if strings.Contains(text, "http://timestamp.") {
			t.Error("build-release.ps1 must not use plaintext http:// timestamp servers")
		}
		if strings.Contains(text, "WriteAllLines") {
			t.Error("build-release.ps1 must write LF SHA256SUMS instead of platform-dependent WriteAllLines")
		}
	})

	t.Run("build.ps1 reproducible flags and HTTPS TSA", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(root, "scripts", "build.ps1"))
		if err != nil {
			t.Fatalf("read build.ps1: %v", err)
		}
		text := string(raw)
		for _, want := range []string{
			"-trimpath",
			"-buildid=",
			"https://timestamp.sectigo.com",
			"$LASTEXITCODE -ne 0",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("build.ps1 missing required token %q", want)
			}
		}
		if strings.Contains(text, "http://timestamp.") {
			t.Error("build.ps1 must not use plaintext http:// timestamp servers")
		}
	})
}

func TestGitignore_ProtectsSensitiveRuntimeAndKeyFiles(t *testing.T) {
	root := repoRootFromScripts(t)

	mustIgnore := []string{
		"armax.conf",
		"bans.json",
		"whitelist.json",
		"wallets_index.json",
		"wallets.json",
		"miner_wallet.json",
		"wallet_backup.json",
		"wallet.json.bak",
		"faucet_keystore.json",
		"gui.session",
		"gpg-revocation.asc",
		"release.rev",
		"build_temp_linux_amd64/armcoind",
	}

	cmd := exec.Command("git", "-C", root, "check-ignore", "--no-index", "--stdin")
	cmd.Stdin = strings.NewReader(strings.Join(mustIgnore, "\n") + "\n")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git check-ignore failed: %v", err)
	}
	ignored := make(map[string]bool)
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		line = strings.TrimSpace(strings.Trim(line, `"`))
		if line != "" {
			ignored[line] = true
		}
	}
	for _, p := range mustIgnore {
		if !ignored[p] {
			t.Errorf(".gitignore does not ignore sensitive path %q", p)
		}
	}

	mustNotIgnore := []string{"armax.conf.example", ".env.example"}
	cmdAllow := exec.Command("git", "-C", root, "check-ignore", "--no-index", "--stdin")
	cmdAllow.Stdin = strings.NewReader(strings.Join(mustNotIgnore, "\n") + "\n")
	allowOut, _ := cmdAllow.Output()
	if trimmed := strings.TrimSpace(string(allowOut)); trimmed != "" {
		t.Errorf(".gitignore unexpectedly ignores example template(s): %s", trimmed)
	}
}

func TestSnapshotScripts_InvariantsAndCustomCommitMessage(t *testing.T) {
	root := repoRootFromScripts(t)

	shRaw, err := os.ReadFile(filepath.Join(root, "scripts", "make_public_snapshot.sh"))
	if err != nil {
		t.Fatalf("read make_public_snapshot.sh: %v", err)
	}
	shText := string(shRaw)
	for _, want := range []string{
		"mktemp -d",
		"--commit-message",
		"core/consensus.go",
		"signing_keys",
		"wallets_index.json",
		"whitelist.json",
		"gpg-revocation.asc",
		"armax.conf",
		"bans.json",
		"*.so",
		"*.dylib",
	} {
		if !strings.Contains(shText, want) {
			t.Errorf("make_public_snapshot.sh missing required safeguard %q", want)
		}
	}

	psRaw, err := os.ReadFile(filepath.Join(root, "scripts", "make_public_snapshot.ps1"))
	if err != nil {
		t.Fatalf("read make_public_snapshot.ps1: %v", err)
	}
	psText := string(psRaw)
	for _, want := range []string{
		"$CommitMessage",
		"core\\consensus.go",
		"-Recurse -Force",
		"signing_keys",
		"wallets_index.json",
		"whitelist.json",
		"gpg-revocation.asc",
		"armax.conf",
		"bans.json",
		".so",
		".dylib",
	} {
		if !strings.Contains(psText, want) {
			t.Errorf("make_public_snapshot.ps1 missing required safeguard %q", want)
		}
	}

	if runtime.GOOS == "windows" {
		if psExe, err := exec.LookPath("powershell.exe"); err == nil {
			target := filepath.Join(t.TempDir(), "snap-ps-dry")
			cmd := exec.Command(psExe, "-NoProfile", "-ExecutionPolicy", "Bypass",
				"-File", filepath.Join(root, "scripts", "make_public_snapshot.ps1"),
				"-TargetDir", target,
				"-CommitMessage", "Custom Snapshot Message Test",
				"-DryRun")
			cmd.Dir = root
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("make_public_snapshot.ps1 -DryRun failed: %v\n%s", err, string(out))
			}
			if !strings.Contains(string(out), "Custom Snapshot Message Test") {
				t.Errorf("expected custom commit message in dry-run output:\n%s", string(out))
			}
		}
	}

	if bashExe := findBashForScriptTest(t); bashExe != "" {
		target := filepath.ToSlash(filepath.Join(t.TempDir(), "snap-sh-dry"))
		shPath := filepath.ToSlash(filepath.Join(root, "scripts", "make_public_snapshot.sh"))
		cmd := exec.Command(bashExe, shPath, "--dry-run", "--commit-message", "Custom Bash Snapshot Msg", target)
		cmd.Dir = root
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("make_public_snapshot.sh --dry-run failed: %v\n%s", err, string(out))
		}
		if !strings.Contains(string(out), "Custom Bash Snapshot Msg") {
			t.Errorf("expected custom commit message in bash dry-run output:\n%s", string(out))
		}
	}
}

func TestCheckSeedScript_ValidationAndTimeouts(t *testing.T) {
	root := repoRootFromScripts(t)
	shPath := filepath.Join(root, "scripts", "check-seed.sh")
	raw, err := os.ReadFile(shPath)
	if err != nil {
		t.Fatalf("read check-seed.sh: %v", err)
	}
	if bytes.Contains(raw, []byte{'\r'}) {
		t.Fatal("check-seed.sh must use LF line endings")
	}
	text := string(raw)
	for _, want := range []string{
		"run_with_timeout",
		"is_loopback_host",
		"probe_tcp_port",
		`-timeout "${PROBE_TIMEOUT}s"`,
		"Unsupported network",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("check-seed.sh missing required safeguard %q", want)
		}
	}

	bashExe := findBashForScriptTest(t)
	if bashExe == "" {
		t.Skip("bash executable not found")
	}

	t.Run("rejects unknown network argument", func(t *testing.T) {
		cmd := exec.Command(bashExe, filepath.ToSlash(shPath), "127.0.0.1", "mainet")
		cmd.Dir = root
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected invalid network to fail, got exit 0:\n%s", string(out))
		}
		if !strings.Contains(string(out), "Unsupported network") {
			t.Errorf("expected Unsupported network error, got:\n%s", string(out))
		}
	})

	t.Run("rejects non-positive ARMX_CHECK_SEED_TIMEOUT", func(t *testing.T) {
		cmd := exec.Command(bashExe, filepath.ToSlash(shPath), "127.0.0.1", "testnet")
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "ARMX_CHECK_SEED_TIMEOUT=0")
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected invalid timeout to fail, got exit 0:\n%s", string(out))
		}
		if !strings.Contains(string(out), "ARMX_CHECK_SEED_TIMEOUT") {
			t.Errorf("expected timeout validation error, got:\n%s", string(out))
		}
	})
}
