# Armaxcoin Release, Build & Checksum Verification Guide

## 1. Toolchain & Go Version Requirements

Armaxcoin implements post-quantum cryptography conforming to NIST FIPS 204 (ML-DSA-65). It utilizes the standard library package `crypto/mldsa`.

- **Minimum Required Go Version:** **Go 1.27+** (build releases with **Go 1.27.5 or newer**: earlier 1.27.x toolchains are affected by `GO-2026-6809`, `GO-2026-6859`, `GO-2026-7038`, `GO-2026-7049`, `GO-2026-7051`, or `GO-2026-7052`). `go.mod` declares `go 1.27.0` and `toolchain go1.27.5`.
- **CGO Requirement:** `CGO_ENABLED=0` for pure Go deterministic cross-platform compilation of all 6 binaries (`armcoind`, `armminer`, `armsend`, `armwallet`, `armreconcile`, and `armgui`).
- **Platform Architecture Support:**
  - `linux/amd64` (Standard x86_64 servers and desktops)
  - `linux/arm64` (Single Board Computers, Raspberry Pi 4/5, Armbian, AWS Graviton)
  - `windows/amd64` (Windows 10/11, Windows Server 64-bit; includes `armgui.exe`)
  - `darwin/arm64` (macOS Apple Silicon M1/M2/M3/M4)

---

## 2. Compiling from Source

All local and cross-platform build commands (`linux/amd64`, `linux/arm64`, `windows/amd64`, `darwin/arm64`) are maintained in a single canonical guide: see **[Build & Compilation Guide](BUILD.md)** (or run `./scripts/build.sh` / `.\scripts\build.ps1`).

---

## 3. SHA256 Checksum Verification Procedure

Every official release tag (`v*`) publishes pre-compiled archive packages accompanied by a cryptographically canonical `SHA256SUMS` file.

### Verification on Linux / macOS
```bash
# Download archive and checksum file
curl -LO https://github.com/armaxcoincore/armax-coin/releases/download/v1.0.15/armax-v1.0.15-linux-amd64.tar.gz
curl -LO https://github.com/armaxcoincore/armax-coin/releases/download/v1.0.15/SHA256SUMS

# Verify integrity using sha256sum
sha256sum --check --ignore-missing SHA256SUMS
```
Expected output:
```text
armax-v1.0.15-linux-amd64.tar.gz: OK
```

### Verification on Windows (PowerShell)
```powershell
# 1. Compute SHA-256 hash of downloaded zip
Get-FileHash -Algorithm SHA256 .\armax-v1.0.15-windows-amd64.zip

# 2. Compare against the published hash in SHA256SUMS
Get-Content .\SHA256SUMS | Select-String "armax-v1.0.15-windows-amd64.zip"
```

---

## 4. Release Artifacts Policy

- **No unauthorized binary files are committed to Git:** All `.exe`, `blockchain.db`, `.cookie`, logs, and temporary build outputs are strictly blocked by `.gitignore`.
- **Intentional Windows Resource Object:** `gui/rsrc_windows_amd64.syso` is an intentional binary resource object embedding the manifest (`armgui.exe.manifest`) and icon (`armax_logo.ico`) required by the Go toolchain on Windows amd64. It can be reproducibly rebuilt using `rsrc` as documented in Section 2.
- **Reproducible Build Flags:** `-trimpath` removes file system paths from compiled binaries; `-ldflags="-s -w -buildid="` strips debug symbols and ensures reproducible output across build environments.

---

## 5. Official Release Status

- **Current Release (`v1.0.15` — 2027-01-02):** **Active Public Testnet Release** (published as **Latest**)
  - **Release Notes:** [`docs/releases/v1.0.15.md`](releases/v1.0.15.md)
  - **Status:** P2P JSON/inflate/intake/failover/address-book/TOFU/lifecycle hardening, RPC body/`/chain`/TLS 1.3/loopback cookie hardening, fork header pre-validation & stored undo across restarts, candidate tx simulation & coinbase key guards, cross-profile isolation & Mainnet override guards, locked balance/nonce reads & `BigIntToTarget` job/target guards, BLAKE2b-512 midstate in `V2JobHasher` (`*V2JobHasher, error`), Stratum credential isolation/post-auth gating/canonical targets/wrapped nonces `< 2^52`, ASERT solo timestamping & `V2JobHasher` benchmark, wallet PBKDF2/mnemonic/multi-wallet/multisig/`armwallet`/`armsend`/`armreconcile`/`armgui` hardening, and strict Authenticode/GPG/hygiene release gates
  - **Target Architectures:**
    - `armax-v1.0.15-linux-amd64.tar.gz` (Linux 64-bit x86; includes `armgui` Web GUI)
    - `armax-v1.0.15-linux-arm64.tar.gz` (Linux 64-bit ARM / Raspberry Pi / SBC; includes `armgui` Web GUI)
    - `armax-v1.0.15-windows-amd64.zip` (Windows 64-bit x86; includes `armgui.exe` WebView2 + System Tray)
    - `armax-v1.0.15-darwin-arm64.tar.gz` (macOS Apple Silicon ARM64; includes `armgui` Web GUI)

- **Previous Release (`v1.0.14` — 2026-12-12):**
  - **Release Notes:** [`docs/releases/v1.0.14.md`](releases/v1.0.14.md)
  - **Status:** Chain read-lock and ban/whitelist deadlock fixes, tracked sync/push workers and bounded gossip, bounded `PUSH_BLOCKS` staging and fork sync batches, RPC credentials only over `https://` or loopback, pinned inbound TLS identities, RPC route table and per-instance state, undo pruning + `-store-compact` + default record compression, keystore format version 2, network-aware send confirmations, Stratum nonce/`ntime` fixes, difficulty as expected hashes, canonical binary decoding, and ArmaxHash vectors with a Python reference and portability CI

- **Previous Release (`v1.0.13` — 2026-11-28):**
  - **Release Notes:** [`docs/releases/v1.0.13.md`](releases/v1.0.13.md)
  - **Status:** P2P DoS & slot isolation hardening (`38/12`, `8 MiB`/`32 MiB` budgets, strict `SeedHost` pins), per-peer expiring sync gate height claims & serialized `ResolveFork`, pre-snapshot block & per-account snapshot verification, ML-DSA-65 zeroization + NIST ACVP/Wycheproof/protocol golden vectors, `Option 1A` / `Option 2A-i` rolling Testnet compatibility, wallet/GUI/miner security, GUI peer IP privacy redaction & PoW/DAA display separation, reproducible `build.sh` flags, `go.mod` dependency pruning, SHA-pinned GitHub Actions & `golang.org/x` updates, and 8-scenario adversarial + `375`-tx benchmark verification

- **Previous Release (`v1.0.12`):**
  - **Release Notes:** [`docs/releases/v1.0.12.md`](releases/v1.0.12.md)
  - **Status:** Desktop Wallet GUI v2 (`"Waiting for Sync"`, WebView2, Minimize to System Tray, Multi-Wallet, `bbolt` Paged History, WSL Interop), Node Sync Gate (`HTTP 503`), integrated multi-thread CPU optimization (`armaxhash.V2JobHasher`, padded worker slots, physical-core default), Stratum TLS, additive Node RPC, and Go `1.27.4` (`GO-2026-6859`)

- **Previous Release (`v1.0.11`):**
  - **Release Notes:** [`docs/releases/v1.0.11.md`](releases/v1.0.11.md)
  - **Status:** Backward-Compatible Consensus Transition, Unified Block `#20,000` Activation (`C6` + `TxBinaryV1`), Adaptive C2/C6 Miner Margin, and Bounded ASERT Drift Cache
  - **Verification:** Full automated test suite passes (`go test -tags testhooks -race -count=1 ./...` 100% green).

- **Previous Release (`v1.0.10`):**
  - **Release Notes:** [`docs/releases/v1.0.10.md`](releases/v1.0.10.md)
  - **Status:** Armax-ASERT-AW DAA Consensus Hard Fork at Block #13,335, 4-Hour Surge Cap & TEDR Boost, Immutable MiningJob & 3-Tier P2P Policy

- **Previous Emergency Fork Release (`v1.0.9`):**
  - **Release Notes:** [`docs/releases/v1.0.9.md`](releases/v1.0.9.md)
  - **Status:** Testnet Anti-Stall Emergency Difficulty Adjustment (TEDR at Block #13,293), Zero-Allocation CPU Miner Optimization (`5.45x` Speedup), Linux GUI Embedded Daemon Auto-Start
  - **Target Architectures:**
    - `armax-v1.0.9-linux-amd64.tar.gz` (Linux 64-bit x86; includes Linux Web GUI)
    - `armax-v1.0.9-linux-arm64.tar.gz` (Linux 64-bit ARM / Raspberry Pi / SBC; includes Linux Web GUI)
    - `armax-v1.0.9-windows-amd64.zip` (Windows 64-bit x86; includes `armgui.exe`)
    - `armax-v1.0.9-darwin-arm64.tar.gz` (macOS Apple Silicon ARM64)

- **Previous Maintenance Release (`v1.0.8`):**
  - **Release Notes:** [`docs/releases/v1.0.8.md`](releases/v1.0.8.md)
  - **Status:** Desktop GUI Authentication & First-Time Onboarding, P2P Residential Peer Privacy Protection, Snapshot Safety Precedence

- **Previous Consensus Fork Release (`v1.0.7`):**
  - **Release Notes:** [`docs/releases/v1.0.7.md`](releases/v1.0.7.md)
  - **Status:** Testnet Consensus Hard Fork at Block 20,000 (10-minute future timestamp ceiling), Sync & Storage Optimization, Subsystem Hardening
  - **Target Architectures:**
    - `armax-v1.0.7-linux-amd64.tar.gz` (Linux 64-bit x86)
    - `armax-v1.0.7-linux-arm64.tar.gz` (Linux 64-bit ARM / Raspberry Pi / SBC)
    - `armax-v1.0.7-windows-amd64.zip` (Windows 64-bit x86; includes `armgui.exe`)
    - `armax-v1.0.7-darwin-arm64.tar.gz` (macOS Apple Silicon ARM64)
  - **Verification:** Full automated test suite passes (`go test -tags testhooks ./...` 100% green; `contracts/` npm test 11/11 passing).

- **Previous Maintenance Release (`v1.0.6`):**
  - **Release Tag:** [`v1.0.6`](https://github.com/armaxcoincore/armax-coin/releases/tag/v1.0.6)
  - **Status:** Public Open Testnet -- Node Maintenance, Data Race Hardening & Storage Isolation
  - **Target Architectures:**
    - `armax-v1.0.6-linux-amd64.tar.gz` (Linux 64-bit x86)
    - `armax-v1.0.6-linux-arm64.tar.gz` (Linux 64-bit ARM / Raspberry Pi / SBC)
    - `armax-v1.0.6-windows-amd64.zip` (Windows 64-bit x86; includes `armgui.exe`)
    - `armax-v1.0.6-darwin-arm64.tar.gz` (macOS Apple Silicon ARM64)
  - **Verification:** Validated with race detection, staticcheck, govulncheck, and cryptographic SHA256SUMS aggregation.

- **Previous Hard-Fork Release (`v1.0.5`):**
  - **Release Tag:** [`v1.0.5`](https://github.com/armaxcoincore/armax-coin/releases/tag/v1.0.5)
  - **Status:** Public Open Testnet -- Display Ticker (tARMX), CLI Hardening & Release Prep (C1/C2 Hard Fork at Block #8,000)
  - **Target Architectures:**
    - `armax-v1.0.5-linux-amd64.tar.gz` (Linux 64-bit x86)
    - `armax-v1.0.5-linux-arm64.tar.gz` (Linux 64-bit ARM / Raspberry Pi / SBC)
    - `armax-v1.0.5-windows-amd64.zip` (Windows 64-bit x86; includes `armgui.exe`)
    - `armax-v1.0.5-darwin-arm64.tar.gz` (macOS Apple Silicon ARM64)
  - **Verification:** Automatically validated via GitHub Actions with race detection, staticcheck, govulncheck, and cryptographic SHA256SUMS aggregation.

- **Previous Maintenance Release (`v1.0.4`):**
  - **Release Tag:** [`v1.0.4`](https://github.com/armaxcoincore/armax-coin/releases/tag/v1.0.4)
  - **Status:** Public Open Testnet -- Structured Diagnostics & Consensus Hardening

- **Previous Maintenance Release (`v1.0.3`):**
  - **Release Tag:** [`v1.0.3`](https://github.com/armaxcoincore/armax-coin/releases/tag/v1.0.3)
  - **Status:** Public Open Testnet -- ArmaxHash v2 Stream-Fast & Hardening

- **Previous Maintenance Release (`v1.0.1`):**
  - **Release Tag:** [`v1.0.1`](https://github.com/armaxcoincore/armax-coin/releases/tag/v1.0.1)
  - **Status:** Public Open Testnet -- BIP-35 Mempool Sync & Outbound NAT Support

- **Initial Open Testnet Release (`v1.0.0`):**
  - **Release Tag:** [`v1.0.0`](https://github.com/armaxcoincore/armax-coin/releases/tag/v1.0.0)
  - **Status:** Initial Public Open Testnet Release

---

## 6. Pre-Tagging Quality & Release Checklist

This checklist defines the formal verification gates required before tagging, packaging, and publishing an official release of `armax-coin`:

### 6.1 Codebase & Toolchain Verification
- [x] **Go Toolchain:** Verified building with Go 1.27.5+ (`go version`).
- [x] **Deterministic Formatting:** `gofmt -l .` reports zero unformatted files.
- [x] **Go Vet Analysis:** `go vet ./...` and `go vet -tags testhooks ./...` pass with 0 errors.
- [x] **Static Analysis:** `staticcheck -tags testhooks ./...` passes repository-wide with 0 diagnostics.
- [x] **Vulnerability Audit:** `govulncheck ./...` passes with 0 known vulnerabilities affecting code.
- [x] **Repository Hygiene:** `go test -v -run TestNoPersonalDataInTree .` passes (zero personal directories, emails, or credentials in tracked tree).

### 6.2 Test Suite & Concurrency Validation
- [x] **Core Test Suites:** `go test -tags testhooks -count=1 ./core ./miner ./node ./cli/armwallet ./cli/armsend ./wallet ./gui` all pass cleanly.
- [x] **Full Repository Suite:** `go test -tags testhooks ./...` passes 100% across all packages.
- [x] **Race Detection:** `go test -tags testhooks -race -count=1 ./...` passes with 0 data races.
- [ ] **Multi-Node Soak Tests:** `go test -tags "soak testhooks" -v -timeout 30m -count=1 ./node -run "TestSoak"` passes.

### 6.3 Cross-Platform Compilation
- [x] **Linux amd64:** `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build .` compiles cleanly.
- [x] **Linux arm64:** `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build .` compiles cleanly.
- [x] **Windows amd64:** `GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build .` compiles cleanly.
- [x] **macOS arm64:** `GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build .` compiles cleanly.
- [x] **Windows GUI Asset:** Verified `gui/rsrc_windows_amd64.syso` embeds updated `1.0.15.0` manifest and icon without compilation warning.
- [x] **Release Packaging:** Verified `build-all.ps1` / `build-release.ps1` or `.github/workflows/release.yml` produces stripped binaries with SHA256 checksums.

### 6.4 Documentation & Public Information Verification
- [x] **Canonical Module & Naming:** `go.mod` declares `module github.com/armaxcoincore/armax-coin` and documentation consistently refers to `armax-coin`.
- [x] **Documentation Set Present & Synchronized:** `README.md`, `docs/architecture/WHITEPAPER.md`, `SECURITY.md`, `CHANGELOG.md`, `docs/releases/RELEASE_NOTES.md`, `docs/releases/v1.0.15.md`, `docs/governance/TREASURY_MIGRATION_PLAN.md`, `docs/TESTNET.md`, `docs/MINING_GUIDE.md`, `docs/NODE_OPERATIONS.md`, and `docs/CONSENSUS_AND_NETWORK.md`.
- [x] **Experimental Disclaimers:** Visible notices that testnet coins (`tARMX`) have no current market value (planned Mainnet migration ratio/terms remain non-final TBA) and mainnet remains locked.

### 6.5 Seed Infrastructure & Live P2P Connectivity
- [ ] **Seed Nodes Active:** `testnet-seed1.armax-coin.cloud:19335`, `testnet-seed2.armax-coin.cloud:19335`, `testnet-seed3.armax-coin.cloud:19335` responsive to inbound TLS P2P handshakes.
- [ ] **RPC Isolation Enforced:** Verified RPC port 19333 strictly rejects external public connections on all seed nodes.
- [ ] **DNS Records:** TTL set to 300s for testnet seed domains.

### 6.6 Git & Release Publication Procedures
- [ ] Ensure local working tree is clean (`git status`).
- [ ] Tag the release commit using strict SemVer (`v1.0.15`).
- [ ] Trigger `.github/workflows/release.yml` with version tag.
- [ ] Binaries compiled and published for all 4 target platforms.
- [ ] Master `SHA256SUMS` and detached PGP signature `SHA256SUMS.asc` generated and verified.
- [ ] The workflow publishes the release as **Latest** with the title "Public Testnet Release" (releases up to `v1.0.13` stay Pre-release). A Latest Testnet release does not launch Mainnet: Mainnet stays locked until the `docs/MAINNET_READINESS.md` gates are satisfied.
- [ ] After the workflow finishes, confirm `gh release view <tag> --json isPrerelease` is `false` and `gh api repos/armaxcoincore/armax-coin/releases/latest --jq .tag_name` returns the new tag.
