package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func repoRootFromScripts(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if filepath.Base(wd) == "scripts" {
		return filepath.Dir(wd)
	}
	return wd
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestShellScripts_LFAndSyntax(t *testing.T) {
	root := repoRootFromScripts(t)
	matches, err := filepath.Glob(filepath.Join(root, "scripts", "*.sh"))
	if err != nil {
		t.Fatalf("glob scripts/*.sh: %v", err)
	}
	if len(matches) == 0 {
		t.Fatal("expected shell scripts under scripts/")
	}

	bashPath := ""
	if runtime.GOOS != "windows" {
		if p, err := exec.LookPath("bash"); err == nil {
			bashPath = p
		}
	}

	for _, path := range matches {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if bytes.Contains(data, []byte{'\r'}) {
			t.Errorf("%s contains CRLF byte (\\r); shell scripts must use LF line endings", filepath.Base(path))
		}
		if bashPath != "" {
			cmd := exec.Command(bashPath, "-n", path)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("bash -n %s failed: %v\n%s", filepath.Base(path), err, string(out))
			}
		}
	}
}

func TestSigningKeygenScript_Invariants(t *testing.T) {
	root := repoRootFromScripts(t)
	raw, err := os.ReadFile(filepath.Join(root, "scripts", "generate-signing-keys.ps1"))
	if err != nil {
		t.Fatalf("read generate-signing-keys.ps1: %v", err)
	}
	text := string(raw)

	var nonCommentLines []string
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		nonCommentLines = append(nonCommentLines, trimmed)
	}
	code := strings.Join(nonCommentLines, "\n")

	if strings.Contains(code, "keygen.batch") {
		t.Error("generate-signing-keys.ps1 must not write keygen.batch to disk")
	}
	if strings.Contains(code, "--passphrase ") || strings.Contains(code, `"--passphrase"`) {
		t.Error("generate-signing-keys.ps1 must not pass --passphrase via CLI argv; use --passphrase-fd 0")
	}
	if !strings.Contains(code, "--passphrase-fd") {
		t.Error("generate-signing-keys.ps1 must supply GPG passphrase via --passphrase-fd")
	}
	if !strings.Contains(code, "SetAccessRuleProtection($true, $false)") {
		t.Error("generate-signing-keys.ps1 must restrict signing_keys/ NTFS ACL to the active user")
	}
	if !strings.Contains(code, "finally {") {
		t.Error("generate-signing-keys.ps1 must wrap temporary keyring and secret cleanup in try/finally")
	}
	if !strings.Contains(code, "ExitCode -ne 0") {
		t.Error("generate-signing-keys.ps1 must check exit codes on gpg invocations")
	}
}

func TestFreshMachineAndSmokeScripts_Invariants(t *testing.T) {
	root := repoRootFromScripts(t)

	goModBytes, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	tcRe := regexp.MustCompile(`(?m)^toolchain\s+go([0-9]+\.[0-9]+\.[0-9]+)`)
	tcMatch := tcRe.FindSubmatch(goModBytes)
	if tcMatch == nil {
		t.Fatal("could not find toolchain version in go.mod")
	}
	expectedGoVer := string(tcMatch[1])

	freshBytes, err := os.ReadFile(filepath.Join(root, "scripts", "fresh-machine-test.sh"))
	if err != nil {
		t.Fatalf("read fresh-machine-test.sh: %v", err)
	}
	fresh := string(freshBytes)

	if !strings.Contains(fresh, fmt.Sprintf(`GO_VERSION="%s"`, expectedGoVer)) {
		t.Errorf("fresh-machine-test.sh GO_VERSION does not match go.mod toolchain %s", expectedGoVer)
	}
	shaRe := regexp.MustCompile(`GO_SHA256="([0-9a-f]{64})"`)
	if !shaRe.MatchString(fresh) {
		t.Error("fresh-machine-test.sh must pin a 64-hex GO_SHA256 checksum")
	}
	for _, mustContain := range []string{
		`-v "$(pwd):/build:ro"`,
		`-o /tmp/go.tar.gz`,
		`sha256sum -c -`,
		`rm -f /tmp/go.tar.gz`,
		`-o /tmp/armcoind`,
		`-o /tmp/armminer`,
		`-o /tmp/armsend`,
		`-o /tmp/armwallet`,
		`-o /tmp/armreconcile`,
		`-o /tmp/armgui`,
	} {
		if !strings.Contains(fresh, mustContain) {
			t.Errorf("fresh-machine-test.sh missing required safeguard %q", mustContain)
		}
	}

	smokeBytes, err := os.ReadFile(filepath.Join(root, "scripts", "testnet-smoke.sh"))
	if err != nil {
		t.Fatalf("read testnet-smoke.sh: %v", err)
	}
	smoke := string(smokeBytes)

	if strings.Contains(smoke, "armwallet\" -create -wallet") {
		t.Error("testnet-smoke.sh must use -file instead of deprecated -wallet with armwallet")
	}
	for _, mustContain := range []string{
		`-network testnet -create -file`,
		`-daemon "${BASE_URL}"`,
		`-amount-armoids`,
		`-fee-armoids`,
		`-yes`,
	} {
		if !strings.Contains(smoke, mustContain) {
			t.Errorf("testnet-smoke.sh missing required updated CLI option %q", mustContain)
		}
	}
}

func TestVerifyReleaseScripts_Invariants(t *testing.T) {
	root := repoRootFromScripts(t)

	shBytes, err := os.ReadFile(filepath.Join(root, "scripts", "verify-release.sh"))
	if err != nil {
		t.Fatalf("read verify-release.sh: %v", err)
	}
	sh := string(shBytes)

	psBytes, err := os.ReadFile(filepath.Join(root, "scripts", "verify-release.ps1"))
	if err != nil {
		t.Fatalf("read verify-release.ps1: %v", err)
	}
	ps := string(psBytes)

	for name, content := range map[string]string{
		"verify-release.sh":  sh,
		"verify-release.ps1": ps,
	} {
		for _, forbidden := range []string{
			`"-port"`,
			` -port `,
			`"-p2p"`,
			` -p2p `,
			`-amount 100000000`,
			`"-amount", "100000000"`,
			`-fee 1000`,
			`"-fee", "1000"`,
		} {
			if strings.Contains(content, forbidden) {
				t.Errorf("%s must not contain deprecated or wrong-unit flag %q", name, forbidden)
			}
		}
		for _, required := range []string{
			`-rpcport`,
			`-p2pport`,
			`-noseeds`,
			`-amount-armoids`,
			`-fee-armoids`,
			`-yes`,
			`consensus.go`,
			`SHA256SUMS.asc`,
			`-restore-interactive`,
		} {
			if !strings.Contains(content, required) {
				t.Errorf("%s missing required safeguard %q", name, required)
			}
		}
	}

	if strings.Contains(sh, `-version 2>&1 || true`) {
		t.Error("verify-release.sh must not ignore non-zero -version exit codes")
	}
}

func TestVerifyReleasePowerShell_ChecksumsAndSignature(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("PowerShell verification tests require Windows")
	}
	psExe, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Skip("powershell.exe not found in PATH")
	}

	root := repoRootFromScripts(t)
	script := filepath.Join(root, "scripts", "verify-release.ps1")

	runVerify := func(dir string) (string, error) {
		cmd := exec.Command(psExe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script, "-BinDir", dir, "-ChecksumsOnly")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	t.Run("valid_checksums_pass", func(t *testing.T) {
		dir := t.TempDir()
		a := []byte("armax-release-artifact-a\n")
		b := []byte("armax-release-artifact-b\n")
		if err := os.WriteFile(filepath.Join(dir, "a.bin"), a, 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "b.bin"), b, 0644); err != nil {
			t.Fatal(err)
		}
		sums := fmt.Sprintf("%s  a.bin\n%s *b.bin\n", sha256HexBytes(a), sha256HexBytes(b))
		if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums), 0644); err != nil {
			t.Fatal(err)
		}
		if out, err := runVerify(dir); err != nil {
			t.Fatalf("expected valid SHA256SUMS to pass, got err=%v\n%s", err, out)
		}
	})

	t.Run("missing_file_fails_closed", func(t *testing.T) {
		dir := t.TempDir()
		a := []byte("present-file")
		if err := os.WriteFile(filepath.Join(dir, "a.bin"), a, 0644); err != nil {
			t.Fatal(err)
		}
		sums := fmt.Sprintf("%s  a.bin\n%s  missing.bin\n", sha256HexBytes(a), sha256HexBytes([]byte("absent")))
		if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums), 0644); err != nil {
			t.Fatal(err)
		}
		if out, err := runVerify(dir); err == nil {
			t.Fatalf("expected missing file in SHA256SUMS to fail, but succeeded:\n%s", out)
		}
	})

	t.Run("checksum_mismatch_fails", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "a.bin"), []byte("tampered"), 0644); err != nil {
			t.Fatal(err)
		}
		sums := fmt.Sprintf("%s  a.bin\n", sha256HexBytes([]byte("original")))
		if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums), 0644); err != nil {
			t.Fatal(err)
		}
		if out, err := runVerify(dir); err == nil {
			t.Fatalf("expected checksum mismatch to fail, but succeeded:\n%s", out)
		}
	})

	t.Run("malformed_line_fails", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte("not-a-valid-hash  a.bin\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if out, err := runVerify(dir); err == nil {
			t.Fatalf("expected malformed SHA256SUMS line to fail, but succeeded:\n%s", out)
		}
	})

	t.Run("empty_checksums_fails", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte("\n   \n"), 0644); err != nil {
			t.Fatal(err)
		}
		if out, err := runVerify(dir); err == nil {
			t.Fatalf("expected empty SHA256SUMS to fail, but succeeded:\n%s", out)
		}
	})

	t.Run("path_traversal_and_unsafe_paths_rejected", func(t *testing.T) {
		parent := t.TempDir()
		outside := []byte("outside-secret-file")
		if err := os.WriteFile(filepath.Join(parent, "escape.txt"), outside, 0644); err != nil {
			t.Fatal(err)
		}
		outsideHash := sha256HexBytes(outside)
		cases := []struct {
			name string
			path string
		}{
			{"unix_dotdot", "../escape.txt"},
			{"windows_dotdot", `..\escape.txt`},
			{"nested_dotdot", `sub\..\..\escape.txt`},
			{"absolute_path", filepath.Join(parent, "escape.txt")},
			{"drive_colon_ads", "escape.txt:stream"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				sub := filepath.Join(parent, "bin_"+tc.name)
				if err := os.MkdirAll(sub, 0755); err != nil {
					t.Fatal(err)
				}
				sums := fmt.Sprintf("%s  %s\n", outsideHash, tc.path)
				if err := os.WriteFile(filepath.Join(sub, "SHA256SUMS"), []byte(sums), 0644); err != nil {
					t.Fatal(err)
				}
				if out, err := runVerify(sub); err == nil {
					t.Fatalf("expected path %q to be rejected, but succeeded:\n%s", tc.path, out)
				}
			})
		}
	})

	t.Run("invalid_pgp_signature_fails", func(t *testing.T) {
		gpgFound := false
		if _, err := exec.LookPath("gpg"); err == nil {
			gpgFound = true
		} else if _, err := os.Stat(filepath.Join(os.Getenv("ProgramFiles"), "Git", "usr", "bin", "gpg.exe")); err == nil {
			gpgFound = true
		}
		if !gpgFound {
			t.Skip("gpg not installed on this Windows host")
		}
		dir := t.TempDir()
		a := []byte("signed-payload")
		if err := os.WriteFile(filepath.Join(dir, "a.bin"), a, 0644); err != nil {
			t.Fatal(err)
		}
		sums := fmt.Sprintf("%s  a.bin\n", sha256HexBytes(a))
		if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums), 0644); err != nil {
			t.Fatal(err)
		}
		forgedSig := "-----BEGIN PGP SIGNATURE-----\n\nINVALIDFORGEDSIGNATUREDATA\n-----END PGP SIGNATURE-----\n"
		if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS.asc"), []byte(forgedSig), 0644); err != nil {
			t.Fatal(err)
		}
		if out, err := runVerify(dir); err == nil {
			t.Fatalf("expected forged SHA256SUMS.asc to fail, but succeeded:\n%s", out)
		}
	})
}

func TestVerifyReleaseBash_ChecksumsAndVersionExit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("bash runtime tests run on Unix platforms")
	}
	bashExe, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not found in PATH")
	}

	root := repoRootFromScripts(t)
	script := filepath.Join(root, "scripts", "verify-release.sh")

	runChecksums := func(dir string) (string, error) {
		cmd := exec.Command(bashExe, script, "--checksums-only", dir)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	t.Run("valid_checksums_pass", func(t *testing.T) {
		dir := t.TempDir()
		a := []byte("unix-artifact-a\n")
		if err := os.WriteFile(filepath.Join(dir, "a.bin"), a, 0644); err != nil {
			t.Fatal(err)
		}
		sums := fmt.Sprintf("%s  a.bin\n", sha256HexBytes(a))
		if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums), 0644); err != nil {
			t.Fatal(err)
		}
		if out, err := runChecksums(dir); err != nil {
			t.Fatalf("expected valid SHA256SUMS to pass, got err=%v\n%s", err, out)
		}
	})

	t.Run("missing_malformed_empty_traversal_fail", func(t *testing.T) {
		parent := t.TempDir()
		outside := []byte("outside-unix-file")
		if err := os.WriteFile(filepath.Join(parent, "escape.txt"), outside, 0644); err != nil {
			t.Fatal(err)
		}
		outsideHash := sha256HexBytes(outside)
		badCases := map[string]string{
			"missing":   fmt.Sprintf("%s  absent.bin\n", outsideHash),
			"malformed": "not-a-hash  a.bin\n",
			"empty":     "\n\n",
			"traversal": fmt.Sprintf("%s  ../escape.txt\n", outsideHash),
			"absolute":  fmt.Sprintf("%s  %s\n", outsideHash, filepath.Join(parent, "escape.txt")),
		}
		for name, content := range badCases {
			t.Run(name, func(t *testing.T) {
				sub := filepath.Join(parent, "bin_"+name)
				if err := os.MkdirAll(sub, 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(sub, "SHA256SUMS"), []byte(content), 0644); err != nil {
					t.Fatal(err)
				}
				if out, err := runChecksums(sub); err == nil {
					t.Fatalf("expected %s case to fail, but succeeded:\n%s", name, out)
				}
			})
		}
	})

	t.Run("nonzero_version_exit_fails", func(t *testing.T) {
		dir := t.TempDir()
		for _, bin := range []string{"armcoind", "armminer", "armsend", "armwallet", "armreconcile"} {
			exitCode := 0
			if bin == "armcoind" {
				exitCode = 1
			}
			stub := fmt.Sprintf("#!/usr/bin/env bash\necho '%s v9.9.9'\nexit %d\n", bin, exitCode)
			if err := os.WriteFile(filepath.Join(dir, bin), []byte(stub), 0755); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command(bashExe, script, dir, "v9.9.9")
		if out, err := cmd.CombinedOutput(); err == nil {
			t.Fatalf("expected non-zero -version exit to fail verification, but succeeded:\n%s", string(out))
		}
	})
}

func TestGenerateSigningKeysPowerShell_EndToEnd(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("generate-signing-keys.ps1 tests require Windows")
	}
	psExe, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Skip("powershell.exe not found in PATH")
	}

	root := repoRootFromScripts(t)
	script := filepath.Join(root, "scripts", "generate-signing-keys.ps1")

	tmp := t.TempDir()
	secretDir := filepath.Join(tmp, "signing_keys")
	publicDir := filepath.Join(tmp, "certs")

	cmd := exec.Command(
		psExe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script,
		"-PublisherName", "Armaxcoin Test Publisher",
		"-PublisherEmail", "test-publisher@armax-coin.invalid",
		"-ValidityYears", "1",
		"-SecretDir", secretDir,
		"-PublicCertDir", publicDir,
		"-NonInteractiveTest",
	)
	outBytes, err := cmd.CombinedOutput()
	out := string(outBytes)
	if err != nil {
		t.Fatalf("generate-signing-keys.ps1 failed: %v\n%s", err, out)
	}

	if strings.Contains(out, "WINDOWS_PFX_PASSWORD") || strings.Contains(out, "GPG_PASSPHRASE") {
		t.Fatalf("NonInteractiveTest must not print passphrases:\n%s", out)
	}

	// Verify signing_keys/ NTFS ACL is locked down (inheritance disabled, single active-user ACE).
	aclCmd := exec.Command(psExe, "-NoProfile", "-Command",
		fmt.Sprintf(`$a = Get-Acl -LiteralPath '%s'; "$($a.AreAccessRulesProtected)|$($a.Access.Count)"`,
			strings.ReplaceAll(secretDir, "'", "''")))
	aclOut, err := aclCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("failed to inspect ACL: %v\n%s", err, string(aclOut))
	}
	if strings.TrimSpace(string(aclOut)) != "True|1" {
		t.Fatalf("expected owner-only protected ACL (True|1) on %s, got %q", secretDir, strings.TrimSpace(string(aclOut)))
	}

	// Verify PFX/CER outputs and zero leftover temporary GPG files.
	pfxBytes, err := os.ReadFile(filepath.Join(secretDir, "armax-code-signing.pfx"))
	if err != nil || len(pfxBytes) == 0 {
		t.Fatalf("missing or empty armax-code-signing.pfx: %v", err)
	}
	b64Bytes, err := os.ReadFile(filepath.Join(secretDir, "WINDOWS_PFX_BASE64.txt"))
	if err != nil {
		t.Fatalf("missing WINDOWS_PFX_BASE64.txt: %v", err)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b64Bytes)))
	if err != nil || !bytes.Equal(decoded, pfxBytes) {
		t.Fatalf("WINDOWS_PFX_BASE64.txt does not match armax-code-signing.pfx")
	}
	if _, err := os.Stat(filepath.Join(publicDir, "armax-code-signing.cer")); err != nil {
		t.Fatalf("missing public armax-code-signing.cer: %v", err)
	}
	if _, err := os.Stat(filepath.Join(secretDir, "gnupg_temp")); !os.IsNotExist(err) {
		t.Fatalf("gnupg_temp directory must not remain in %s", secretDir)
	}
	if _, err := os.Stat(filepath.Join(secretDir, "keygen.batch")); !os.IsNotExist(err) {
		t.Fatalf("keygen.batch must never be written to %s", secretDir)
	}

	// When gpg is present, verify armored public/private/revocation outputs.
	gpgPresent := false
	if _, err := exec.LookPath("gpg"); err == nil {
		gpgPresent = true
	} else if _, err := os.Stat(filepath.Join(os.Getenv("ProgramFiles"), "Git", "usr", "bin", "gpg.exe")); err == nil {
		gpgPresent = true
	}
	if gpgPresent {
		pubSecret, err := os.ReadFile(filepath.Join(secretDir, "ARMAX-PGP-KEY.asc"))
		if err != nil || !bytes.Contains(pubSecret, []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----")) {
			t.Fatalf("invalid ARMAX-PGP-KEY.asc in secret dir: %v", err)
		}
		pubPublic, err := os.ReadFile(filepath.Join(publicDir, "ARMAX-PGP-KEY.asc"))
		if err != nil || !bytes.Equal(pubSecret, pubPublic) {
			t.Fatalf("public ARMAX-PGP-KEY.asc mismatch: %v", err)
		}
		privSecret, err := os.ReadFile(filepath.Join(secretDir, "GPG_PRIVATE_KEY.txt"))
		if err != nil || !bytes.Contains(privSecret, []byte("-----BEGIN PGP PRIVATE KEY BLOCK-----")) {
			t.Fatalf("invalid GPG_PRIVATE_KEY.txt: %v", err)
		}
		revSecret, err := os.ReadFile(filepath.Join(secretDir, "gpg-revocation.asc"))
		if err != nil || !bytes.Contains(revSecret, []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----")) {
			t.Fatalf("invalid gpg-revocation.asc: %v", err)
		}
		if bytes.Contains(revSecret, []byte("\n:-----BEGIN PGP PUBLIC KEY BLOCK-----")) || bytes.HasPrefix(revSecret, []byte(":-----BEGIN PGP PUBLIC KEY BLOCK-----")) {
			t.Fatal("gpg-revocation.asc still has escaped leading colon before PGP header")
		}
	}
}
