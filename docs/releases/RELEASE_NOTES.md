# Armaxcoin Release Notes

## Armaxcoin v1.0.15

**Target Release:** Armaxcoin v1.0.15 — P2P/Sync/RPC Security Hardening, Consensus & State Validation Guards, ArmaxHash v2 Midstate & API Safety, Stratum/Miner Lifecycle Hardening, Wallet/CLI/GUI Security, and Build/Release Pipeline Integrity

**Release Date:** 2027-01-02

**Status:** Active Testnet Release, published on GitHub as **Latest** (100% rolling P2P & consensus backward compatible with `v1.0.10`–`v1.0.14` on `ARMX-TESTNET-1`; zero hard forks; `MainnetLaunched = false` — a Latest Testnet release does not launch Mainnet, and `tARMX` has no market value)

**Detailed Technical Specification:** [docs/releases/v1.0.15.md](v1.0.15.md)

### Highlights

1. **P2P, Sync & RPC Hardening (`node/`, `main.go` — PR `#84`, `#88`, `#89`, `#92`, `#93`, `#96`, `#101`):**
   - Bounded P2P JSON array allocations and sync inflate memory, added pre-hash intake checks, ranked sync peer failover with chainwork caps, address book and subnet limits, paced transaction relay, separate TOFU pin retention, lifecycle lock and idle RPC shutdown fixes, TLS 1.3 and loopback-only RPC cookies, `/chain` `64 MiB` response caps, and sync-gated built-in daemon mining.
2. **Core Validation, State Locking & ArmaxHash v2 Midstate (`core/`, `armaxhash/`, `internal/powjob/` — PR `#87`, `#91`, `#94`, `#95`, `#108`, `#109`, `#112`, `#113`):**
   - Canonical header binding and fork header pre-validation, stored undo persistence across restarts, candidate transaction recipient/maturity/nonce simulation, coinbase key/`SYSTEM` guards, isolated cross-profile validation and Mainnet override guards, locked balance/nonce reads (`*Locked`) and bounded tip loading, `armaxhash.BigIntToTarget` + nil-target guards, and BLAKE2b-512 midstate in `V2JobHasher` (**breaking Go API:** `NewV2JobHasher` returns `(*V2JobHasher, error)`).
3. **Miner, Stratum & PoWJob Hardening (`miner/`, `internal/powjob/` — PR `#86`, `#97`, `#98`, `#114`, `#115`):**
   - Isolated Stratum credentials from RPC cookies/secrets, ASERT solo template timestamping and daemon `X-Network-ID`/status/size checks, post-auth Stratum worker gating and queued share submission, canonical 64 lowercase hex Stratum targets, partition-bounded nonce wrapping (`< 2^52 - 1`), `V2JobHasher` benchmark after `core.SetNetwork`/`GetOptimalCPUWorkerThreads`, `powjob` delimiter checks, remote dial/TLS timeouts + HTTP `5xx` failover, and CPU SMT/`NaN` guards.
4. **Wallet, CLI, Reconciler & GUI Hardening (`wallet/`, `cli/`, `gui/` — PR `#99`, `#100`, `#103`–`#106`, `#110`):**
   - Stdlib `crypto/pbkdf2`, mnemonic/seed zeroization, read-only default wallet path lookup, multi-wallet import/rollback and symlink/junction guards, multisig spend/share/`-descriptor` hardening, centralized `armwallet` HTTP/backup/metadata checks, `armsend` fee-floor/self-transfer/`-yes`/`-dry-run`/`-wait` guards, `armreconcile` fee exclusion and policy checks, and GUI signing-lock/delegated-listener/path-redaction fixes.
5. **Release Pipeline, Scripts & Dependencies (`.github/`, `scripts/`, `go.mod` — PR `#80`, `#81`, `#102`, `#107`, `#111`):**
   - Strict Authenticode and clean-keyring GPG verification in `release.yml`, deterministic archives, stdin/ACL signing keygen, fail-closed `SHA256SUMS` verification, expanded `hygiene_test.go` and `.gitignore` rules, probe handshake timeouts, `go.etcd.io/bbolt` `v1.5.1`, and `golang.org/x` updates.

**Upgrade notes:** reverse proxies to RPC TLS must use TLS 1.3 and forward `X-Network-ID` for `armminer`; Stratum pools must send canonical 64 lowercase hex targets; `armsend` requires `-yes` or `-json` for non-interactive scripts; `armaxhash.NewV2JobHasher` returns `(*V2JobHasher, error)`. See [§3 of the release notes](v1.0.15.md#3-upgrading-from-v1014-to-v1015).

---

## Armaxcoin v1.0.14

**Target Release:** Armaxcoin v1.0.14 — Node Reliability (Deadlocks, Workers & Fork Sync), P2P/TLS/RPC Hardening, Storage Size Reduction, Keystore v2 & Network-Aware Sends, Module-Boundary Refactors, and ArmaxHash Vectors & Portability CI

**Release Date:** 2026-12-12

**Status:** Active Testnet Release, published on GitHub as **Latest** (100% rolling P2P & consensus backward compatible with `v1.0.10`–`v1.0.13` on `ARMX-TESTNET-1`; zero hard forks; `MainnetLaunched = false` — a Latest Testnet release does not launch Mainnet, and `tARMX` has no market value)

**Detailed Technical Specification:** [docs/releases/v1.0.14.md](v1.0.14.md)

### Highlights

1. **Node Reliability (`core/`, `node/` — PR `#48`, `#49`, `#66`, `#67`, `#68`):**
   - Fixed two deadlocks (chain read-lock re-entry during orphan and fork-point lookups; ban/whitelist locks at startup), guarded the store handle against use after `Close`, locked balance and nonce queries against block commits, made shutdown wait for every sync and push worker, bounded gossip fan-out, and let fork sync batches grow until they outweigh the local chain.
2. **P2P, TLS & RPC Hardening (`node/`, `internal/rpcauth/`, `scripts/` — PR `#51`, `#59`, `#60`, `#63`–`#66`):**
   - RPC credentials only over `https://` or loopback; rejected-block caching and orphan admission bound to header and witness; pinned inbound TLS identities (client certificates required on Mainnet); bounded `PUSH_BLOCKS` staging; RPC reads under the chain lock with a `16 KiB` header cap and per-instance state; measured TLS handshake sizes and a TLS identity step in `check-seed.sh`.
3. **Storage Size Reduction (`core/`, `main.go` — PR `#76`):**
   - Undo records outside the retention window are pruned, append-only buckets fill their pages, `-store-compact` reclaims free pages offline, and record compression is on by default (readable by every version since `v1.0.7`).
4. **Wallet, CLI, GUI & Miner (`wallet/`, `cli/`, `gui/`, `miner/` — PR `#52`–`#56`, `#75`):**
   - Keystore version 2 with authenticated metadata (earlier releases cannot open it), stricter keystore checks and passphrase policy in `armwallet`, network badge and ticker in every send confirmation, integer-only amount display, Stratum nonce partition and `ntime` fixes, more GUI redaction, and difficulty shown as expected hashes per block.
5. **Core Correctness, Refactors & Verification (`core/`, `armaxhash/`, `internal/`, `.github/` — PR `#50`, `#57`, `#58`, `#61`, `#62`, `#69`–`#74`, `#77`–`#79`):**
   - Cross-network chain replay, canonical-only binary decoding, experimental HTLC lock-time guardrails, an RPC route table, `internal/rpcauth` and `internal/powjob`, a private network profile, ArmaxHash known-answer vectors with an independent Python reference, portability CI on four platforms, releases published as Latest from tags on `main`, and the Go `1.27.5` toolchain (fixes `GO-2026-7038`, `GO-2026-7049`, `GO-2026-7051`, and `GO-2026-7052`).

**Upgrade notes:** the `-armaxhash-height` flag is removed; keystores written by `v1.0.14` need the recovery mnemonic to go back to `v1.0.13`; log lines show difficulty in a new format. See [§3 of the release notes](v1.0.14.md#3-upgrading-from-v1013-to-v1014).

---

## Armaxcoin v1.0.13

**Target Release:** Armaxcoin v1.0.13 — P2P DoS & Slot Isolation Hardening, Consensus/Storage Integrity, Wallet/Miner/GUI Security & Peer Privacy, `github.com/armaxcoincore/armax-coin` Migration, and Mainnet-Gated Multisig Custody, Treasury Split & Per-Network Addresses

**Release Date:** 2026-11-28

**Status:** Active Testnet Release (100% rolling P2P & consensus backward compatible with `v1.0.10`–`v1.0.12` on `ARMX-TESTNET-1`; zero hard forks; `MainnetLaunched = false` with Mainnet provisional and subject to change prior to launch freeze)

**Detailed Technical Specification:** [docs/releases/v1.0.13.md](v1.0.13.md)

### Highlights

1. **P2P DoS Resilience, Slot Isolation & Session Stability (`node/` — PR `#23`, `#26`, `#27`, `#29`, `#32`):**
   - Enforced separate `38` inbound / `12` outbound slot caps, heartbeat-agnostic non-seed LRU outbound eviction, `MaxInboundFingerprints = 2048` RAM FIFO cache, `8 MiB` `MaxIncomingPacketSize` + `32 MiB` large-frame lease budget, `MaxOrphanTxsPerPeer = 25` pre-verify reservations, strict `SeedHost` pin matching, 3-minute periodic runtime map GC, TLS 1.3 `VerifyConnection` SPKI checks, fail-closed `p2ptls.pem` loading, and unified 3-tier `FutureTimestampError` clock-skew parity.
2. **Crypto, Consensus & Storage Integrity (`core/`, `core/pqsig/` — PR `#29`, `#33`, `#36`):**
   - Added ML-DSA-65 key/seed zeroization, full pre-snapshot block (`validateBlockContext` + `tx.Verify()`) and per-account snapshot verification on `LoadFromFile`, reorg mempool sender-nonce ordering, `Option 1A` Mainnet strict canonical hex/coinbase/Genesis enforcement (preserving `v1.0.12` Testnet compatibility), `Option 2A-i` `MempoolBinaryFeeActivationHeight` separation, serialized `ResolveFork` for overlapping reorganizations, per-peer expiring sync gate height claims, and pinned NIST ACVP / Wycheproof / end-to-end protocol vectors for ML-DSA-65 in project CI.
3. **Wallet, GUI Peer Privacy, Miner, Build & Adversarial Verification (`wallet/`, `gui/`, `miner/`, `scripts/` — PR `#27`–`#31`, `#34`, `#35`):**
   - Enforced atomic `0600` keystore writes, `1 MiB` bounded reads, buffer zeroization, strict 24-word BIP-39 checksum validation, GUI localhost origin verification + constant-time session tokens, backend-level GUI peer IP & local username path redaction (`Public Node` / `[hidden-ip]` while keeping DNS seeds and CLI outputs intact), Overview Network card PoW Algorithm (`ArmaxHash v2`) vs. Difficulty Adjustment (`Armax-ASERT-AW`) separation, Stratum `256 KiB` line framing, `CGO_ENABLED=0` + `-trimpath -ldflags="-s -w -buildid="` in `scripts/build.sh`, PR concurrency & 1-day artifact retention, `go.mod`/`go.sum` dependency pruning, an 8-scenario adversarial + `375` ML-DSA-65 tx full-block benchmark suite (`393.50ms` verify, `215.27ms` TLS P2P E2E), and updated SHA-pinned GitHub Actions (`checkout` `v7.0.1`, `setup-go` `v7.1.0`, `upload-artifact` `v7.0.2`, `download-artifact` `v8.0.2`) plus the `golang.org/x` module group (`crypto` `v0.59.0`, `sys` `v0.50.0`, `term` `v0.48.0`, `text` `v0.44.0`).
4. **Mainnet-Gated Custody, Treasury, Migration & Network Isolation (`core/`, `node/`, `miner/`, `wallet/`, `cli/` — PR `#37`–`#46`):**
   - Per-network address prefixes (Mainnet `ax`, Regtest `axrt`, Soak `axsk`; Testnet keeps `armx`) with a recomputed, unlaunched Mainnet Genesis; wallet, CLI, and GUI refuse cross-network recipients, keystores, and daemons before signing; ML-DSA-65 M-of-N multisig custody (`sig_alg 0x02`) with an air-gapped `armwallet multisig` flow; the Mainnet dual-coinbase `80% / 20%` Treasury split for Blocks `#1..#108,000` (implemented, inactive until the Treasury address is published); Mainnet-only hybrid ML-KEM P2P TLS with ML-DSA-65 node identities and per-subnet pre-TLS rate limiting; the offline `armreconcile` migration toolkit; the preliminary `v1.3` Treasury plan; a CI `gofmt` gate; and test deflaking. Multisig and the Treasury split are disabled on Testnet, whose consensus, Genesis, and address prefix are unchanged.

---

## Armaxcoin v1.0.12

**Target Release:** Armaxcoin v1.0.12 — Desktop Wallet GUI v2 (`"Waiting for Sync"`, WebView2 & System Tray), Node Sync Gate (`HTTP 503`), Integrated Multi-Thread CPU Optimization, Stratum TLS, and Go `1.27.4`  
**Status:** Active Testnet Release (100% rolling P2P & consensus backward compatible with `v1.0.11` on `ARMX-TESTNET-1`; zero hard forks or activation-height changes; `MainnetLaunched = false` with Mainnet provisional and subject to change prior to launch freeze)  
**Detailed Technical Specification:** [docs/releases/v1.0.12.md](v1.0.12.md)

### Highlights

1. **Desktop Wallet GUI v2 (`armgui`), `"Waiting for Sync"` Mode & Windows System Tray (`gui/`):**
   - Pure-Go (`CGO_ENABLED=0`) Windows WebView2 window (`github.com/wailsapp/go-webview2 v1.0.23`), Light/Dark `armax_explorer` theme, 1-click embedded node startup, Multi-Wallet switcher, local `bbolt` paged history cache, accurate ML-DSA-65 fee estimator, WSL `~/.config/ArmaxCoin` fallback + browser interop, and startup lock / 15-minute idle auto-lock.
   - Added **`"Waiting for Sync"`** CPU miner queue (`#minerSyncBanner`, `WAITING FOR SYNC` badge, automatic mining transition once `/stats` reports `synced: true`, `v1.0.11` `peers_active` fallback compatibility, clean `POST /mine/stop` cancellation, and physical-core `optimal_threads` default) alongside Windows **Minimize-to-System-Tray** (`Shell_NotifyIconW`).
2. **Node Sync Gate (`HTTP 503`), Integrated Multi-Thread CPU Optimization & Stratum TLS (`armaxhash/`, `core/`, `miner/`, `node/`):**
   - Enforced `HTTP 503 Service Unavailable` sync gating on `POST /mine` and `GET /getblocktemplate` (`PeerServer.GetSyncStatus()`) with additive `/stats` sync telemetry, deterministic `POST /mine/stop` cancel-drain handoff, and orphan target slice correction (`AddOrphanBlock` -> `Chain[:b.Index]`).
   - Integrated `armaxhash.V2JobHasher` inline prefix caching (`0 B/op`, `0 allocs/op`, bit-identical with `HashV2`), 64-byte padded worker slots (`_ [56]byte`), 1s Sliding-EMA smoothing, sequential positive `1<<36` nonce partitions (`< 2^53` JSON safe), lock-free `atomic.Pointer[stratumTargetSnap]`, `HTTP 503` sync auto-wait, physical-core default thread selection, and TLS 1.2+ Stratum (`stratum+ssl://` / `stratum+tls://`).
   - Maintained strict Mainnet launch lock (`core.MainnetLaunched = false`) with `ARMX-MAINNET-1` updated solely as a **provisional pre-launch staging configuration** for isolated `-local-mainnet` testing (non-final and subject to change prior to Mainnet launch freeze).
3. **Go `1.27.4` Security Toolchain & Build Pipeline (`go.mod`, `.github/workflows/release.yml`, `scripts/*`):**
   - Updated to `toolchain go1.27.4` (`GO-2026-6859`), pruned unused `github.com/lxn/walk`, updated `gui/armgui.exe.manifest` + `.syso` to `1.0.12.0`, and fixed `./miner` & `armgui` release packaging/verification scripts.

---

## Armaxcoin v1.0.11

**Target Release:** Armaxcoin v1.0.11 — Backward-Compatible Consensus Transition, Unified Block `#20,000` Activation (`C6` + `TxBinaryV1`), Adaptive C2/C6 Miner Margin, and Bounded ASERT Cache  
**Status:** Active Testnet Release (100% rolling P2P & consensus backward compatible with `v1.0.10` on `ARMX-TESTNET-1` across `#15,967`–`#19,999`; `MainnetLaunched = false`)  
**Detailed Technical Specification:** [docs/releases/v1.0.11.md](v1.0.11.md)

### Highlights

1. **Unified Block `#20,000` Testnet Activation (`TxBinaryV1` Binary Size Accounting + C6, Block `#0` Mainnet):**
   - Introduces `BlockBinarySizeActivationHeight` (`20000` on `ARMX-TESTNET-1` aligned with `FutureTimestampLimitActivationHeight = 20000`, `0` on `ARMX-MAINNET-1`) via `EffectiveBlockSize` and `EffectiveTxSize`.
   - Below `#20,000`, `v1.0.11` continues validating and building templates using legacy JSON block sizes so running `v1.0.10` nodes experience zero chain splits or disconnects during rolling upgrades (`#15,967`–`#19,999`, ~5.6 days upgrade window).
   - From Block `#20,000` onward, `TxBinaryV1` (~`5,320 B` per signed ML-DSA-65 tx; `60 B` coinbase; `194 B` canonical block header) activates simultaneously with C6 and increases 2 MB block capacity from 185 to **375 user transactions + 1 coinbase = 376 total transactions** (`1,996,758` binary bytes vs `4,036,307` JSON bytes).
2. **Adaptive C2/C6 Inherited-Tip Margin in `armminer` (`Block #20,000+`):**
   - Adds `inheritedTipSafetyMargin = 5` seconds (`futureLimitWaitWithMinTime`) when a candidate block timestamp inherits `minTs` from a forward-stamped parent, eliminating 25–30s miner starvation under repeated C2 `dt = 0` near-`+600s` tips while keeping the `30s` `futureLimitSafetyMargin` for local clock skew.
3. **Bounded `globalASERTDriftCache` Pruning (`core/asert.go`):**
   - Caps cached ASERT drift entries at `maxASERTDriftCacheEntries = 10000`, pruning down to the newest `2048` blocks (`> MaxReorganizationDepth = 720`) to keep long-running full node memory bounded.
4. **Mainnet Lock Preserved:**
   - `core.MainnetLaunched` remains strictly `false`, while `ARMX-MAINNET-1` carries pre-configured readiness parameters (`BlockBinarySizeActivationHeight = 0`).

---

## Armaxcoin v1.0.10

**Target Release:** Armaxcoin v1.0.10 — Hybrid ASERT-TEDR Difficulty Consensus Hard Fork, Surge Cap & TEDR Boost, Immutable Thread-Safe Mining Engine, and 3-Tier P2P Policy  
**Status:** OFFICIAL RELEASE  
**Network:** `ARMX-TESTNET-1` (Public Testnet only). Mainnet is not launched (`core.MainnetLaunched = false`).  
**Activation Height:** **Testnet Block `#13,335`** (Armax-ASERT-AW Consensus Hard Fork)  
**Detailed Technical Specification:** [docs/releases/v1.0.10.md](v1.0.10.md)

---

### 1. Release Overview & Objective

Armaxcoin v1.0.10 introduces the **Armax-ASERT-AW (Absolutely-Scheduled Exponentially-Rising Targets with Anti-Windup)** consensus hard fork scheduled for **Block `#13,335`** on Testnet, paired with comprehensive non-consensus hardening for multi-threaded miners and P2P gossip nodes:

1. **Armax-ASERT-AW Consensus Hard Fork (Block `#13,335`):** Replaces LWMA-1 with canonical integer `aserti3-2d` starting at Block `#13,335` on Testnet (`ASERTActivationHeight = 13335`). Anchored to Block `#13,334` with Anti-Poisoning fallback (DA-03) that walks backward if `#13,334` was an emergency block, and Emergency Target Inversion Guard (DA-04).
2. **Surge Protection & Hashrate Crash Recovery:** 
   - **4-Hour Surge Cap (`MaxASERTBlockInterval = 14400s`):** Limits single-block drift injection to 14,280s (~15.63x target relaxation cap), preventing multi-day post-outage block stampedes.
   - **TEDR Boost (`TEDRBoostDriftSeconds = 7200s`):** Emergency blocks solved under TEDR inject 2 hours of synthetic solve time into the ASERT drift accumulator, relaxing target by ~3.91x per emergency block and enabling full recovery from a 200x hashrate crash within 3 emergency blocks.
3. **Immutable Thread-Safe `MiningJob` Engine & 4-Point Submission Gate:** Replaces shared goroutine state in `MineBlockContext` and `armminer` with immutable per-worker job snapshots. Atomic `JobVersion` increment synchronizes TEDR target rotations across the 1,200s boundary, enforced by a strict 4-point submission gate.
4. **Typed Clock Skew Error & 3-Tier P2P Policy:** Distinguishes temporary clock skew from malformed blocks via `*core.FutureTimestampError`, bypassing negative cache. Implements a 3-tier P2P peer score policy (0 score for $\le 30\text{s}$, strike tracking for $31\text{s}-600\text{s}$, and ban penalty for $> 600\text{s}$).
5. **True Parent-Context Target Validation for Orphans:** Fixes target verification for orphan blocks by evaluating expected targets along the true parent branch (`CalculateExpectedTargetWithParent`) rather than the active tip.
6. **Dual-Model Difficulty Display & Telemetry:** Dual-metric display providing both absolute work (`hashes_per_block`) and relative ratio (`difficulty_ratio`) across RPC, GUI, and logs with dynamic DAA engine labels.
7. **P2P Sync Hardening & Stale Peer Eviction (2-Hour Inactivity Rule):** Proactively evicts unresponsive public peers after 2 hours (`MaxPeerInactivityDuration = 2h`, `EvictedPeerCooldown = 2h`), purges them from `peers.json` and Kademlia DHT, filters out stale entries in `GET_PEERS`, and stops dialing dead addresses during periodic sync loops (`SyncBestPeer`).
8. **Lightened Ban Duration (12 Hours):** Reduced default misbehavior ban duration from 24 hours to 12 hours (`DefaultBanDuration = 12 * time.Hour`).
9. **Template Expiration Export:** Adds `"maxtime"` field to `/getblocktemplate` RPC response.

---

## Armaxcoin v1.0.9

**Target Release:** Armaxcoin v1.0.9 — Testnet Anti-Stall Emergency Difficulty Adjustment (TEDR), Zero-Allocation CPU Miner Optimization & Linux GUI Daemon Auto-Start  
**Status:** OFFICIAL RELEASE  
**Network:** `ARMX-TESTNET-1` (Public Testnet only). Mainnet is not launched (`core.MainnetLaunched = false`).  
**Activation Height:** **Testnet Block `#13,293`** (Anti-Stall TEDR Consensus Hard Fork)  
**Detailed Technical Specification:** [docs/releases/v1.0.9.md](v1.0.9.md)

---

### 1. Release Overview & Objective

Armaxcoin v1.0.9 is a consensus resilience, miner performance, and desktop GUI usability release that immediately unsticks the public testnet from **Block `#13,292`**, accelerates `armminer` CPU hashing by up to **5.45x**, and enables automatic embedded node startup in the Linux/Unix GUI (`armgui`).

1. **Testnet Anti-Stall Emergency Difficulty Adjustment (TEDR at Block `#13,293`):** Activates at **Block `#13,293`** on `ARMX-TESTNET-1` (`AntiStallActivationHeight = 13293`). When the elapsed time since the parent block exceeds **1,200 seconds (20 minutes)**, the candidate block qualifies for the emergency fallback target (`ArmaxHashPowLimitHex`, Difficulty 3). Model 3 Synthetic Target Normalization anchors the emergency block's LWMA weight to `720s` and the last normal target (`lastNormalTarget`), allowing the network to immediately break out of post-GPU difficulty stalls and smoothly step down to CPU difficulty without moving-average collapse. Permanently disabled on Mainnet (`AntiStallActivationHeight = -1`).
2. **Zero-Allocation CPU Miner (`armminer`) Hot-Path Optimization (`5.45x` Speedup):** Eliminates all 13 per-nonce heap allocations (`888 B/op` $\to$ `0 B/op`, `0 allocs/op`) across both HTTP (`getblocktemplate`) and Stratum v1 mining loops via pre-built header prefix/suffix byte slices, `strconv.AppendInt`, in-place `ArmaxHash v2` BLAKE2b streaming, 32-byte big-endian target comparisons, and batched Stratum mutex checks (once per 256 hashes). Increases 8-thread CPU throughput from `1.13 MH/s` to `6.16 MH/s` (`5.45x` speedup) while maintaining 100% bit-for-bit hash identity. Also fixes `armminer -benchmark` to benchmark `ArmaxHash v2` (`Index = 13052`) instead of Genesis `SHA-256d` (`Index = 0`).
3. **Linux/Unix Desktop GUI Embedded Daemon Auto-Start (`gui/main_unix.go`):** Launching `./armgui` on Linux or macOS now automatically starts an embedded background `armcoind` node when targeting a loopback RPC URL that is not yet running, matching the single-binary Windows desktop experience.

---

## Armaxcoin v1.0.8

**Target Release:** Armaxcoin v1.0.8 — Desktop GUI Authentication, First-Time Onboarding & Peer Privacy Hardening  
**Status:** OFFICIAL RELEASE  
**Network:** `ARMX-TESTNET-1` (Public Testnet only). Mainnet is not launched (`core.MainnetLaunched = false`).  
**Detailed Technical Specification:** [docs/releases/v1.0.8.md](v1.0.8.md)

---

### 1. Release Overview & Objective

Armaxcoin v1.0.8 resolves critical user-facing issues in the Linux/Unix Desktop GUI, implements automated first-time wallet onboarding when no keystore exists, protects residential peer privacy by filtering ephemeral client ports, and ensures snapshot script safety.

1. **Linux Desktop GUI Authentication Fix:** Eliminates the `{"error":"Unauthorized: Invalid or missing GUI session token"}` error when creating or restoring wallets. The session token is injected into browser HTML and set as a secure `HttpOnly` cookie with transparent `window.fetch` header injection.
2. **First-Time Wallet Onboarding:** Replaces the unhandled empty wallet state (`undefined` address and balance) with interactive `#noWalletCard` and `#setupWalletModal` dialogs prompting users to generate a 24-word BIP-39 mnemonic with ML-DSA-65 post-quantum keys or restore an existing keystore.
3. **P2P Peer Privacy Protection:** In both Windows GUI (`gui/main.go`) and Unix GUI (`gui/main_unix.go`), active peer listings filter out residential home node public IPs connecting on ephemeral ports. Only DNS seeds, domain names, and public nodes listening on the network P2P port (`19335`/`19334`) are displayed.
4. **Snapshot Tooling Precedence:** Prioritizes explicit `-SkipGitleaks` / `--skip-gitleaks` flags in snapshot scripts over local gitleaks detection.

---

## Armaxcoin v1.0.7

**Target Release:** Armaxcoin v1.0.7 — Testnet Consensus Fork & Optimization Release  
**Status:** OFFICIAL RELEASE (Released 2026-11-05, Tagged `v1.0.7`).  
**Network:** `ARMX-TESTNET-1` (Public Testnet only). Mainnet is not launched (`core.MainnetLaunched = false`).  
**Detailed Technical Specification:** [docs/releases/v1.0.7.md](v1.0.7.md)

> [!NOTE]
> **Known Issue in v1.0.7:** Linux and ARM GUI wallet creation encounters authentication errors in v1.0.7 due to session token handling. Linux and ARM users should upgrade to [v1.0.8](v1.0.8.md).

---

## 1. Release Overview & Objective

Armaxcoin v1.0.7 is a targeted consensus fork and stability release for the public testnet (`ARMX-TESTNET-1`). The release delivers four core objectives:

1. **Tightens Block Timestamp Rules (Proposal C6):** Enforces a maximum 10-minute future drift ceiling against the validator's local clock starting at block **20,000**, protecting difficulty adjustment from forward-timestamp manipulation.
2. **Sync & Storage Optimization:** Eliminates $O(N^2)$ disk write bottlenecks with incremental persistence, introduces optional BoltDB record compression, and optimizes initial block download (IBD).
3. **P2P & Transport Hardening:** Adds `PUSH_BLOCKS` for NAT-traversing branch propagation, negotiated DEFLATE wire compression, inbound slowloris connection timeouts, persistent ban storage, and SPKI certificate fingerprint pinning.
4. **Subsystem Security & Concurrency Safety:** Mitigates Web GUI DNS rebinding/CSRF vulnerabilities, adds masked CLI mnemonic input, eliminates `undoHistory` map data races during reorgs, and fixes circulating supply calculations across storage replays and reorganizations.

---

## 2. Scheduled Consensus Hard Fork (Testnet Block 20,000)

### Consensus Rule Change (Proposal C6)
- **Activation Height:** **Block 20,000** on network `ARMX-TESTNET-1`.
- **Validation Rule:** From block 20,000 onward, candidate block timestamps must not exceed **600 seconds (10 minutes)** ahead of the validating node's local clock (`FutureTimestampLimitActivationHeight = 20000`, `FutureTimestampLimitSeconds = 600`).
- **Legacy Era (Blocks 0 .. 19,999):** The legacy 7,200-second (2-hour) future timestamp limit remains active, ensuring 100% historical chain validity.
- **Historical Replay:** Stored blocks skip wall-clock validation during database replay and re-indexing.
- **Mainnet / Soak / Regtest Invariance:** Mainnet, soak, and regtest profiles have activation heights set to `-1` (disabled).

### Consensus Proposals Status Summary
- **C1 & C2 (MTP-55 & Monotonicity):** Active since Block 8,000 (v1.0.5).
- **C6 (10-Minute Future Timestamp Ceiling):** Active at **Block 20,000** (v1.0.7).
- **C3 (ML-DSA-65 Cryptographic Audit):** Completed in `core/tx_preimage_canonicality_test.go` (audit verification only; no consensus rule change required).
- **C4 (Transaction Time-To-Live / TTL) & C5 (Reorg Depth Policy):** Unimplemented design drafts; not active in code and not part of the block 20,000 fork.

### Operator & Miner Requirements
1. **[OPERATOR ACTION REQUIRED] Mandatory Upgrade Before Block 20,000:** All nodes, validators, and miners must upgrade to v1.0.7 before the chain tip reaches height 20,000.
2. **[OPERATOR ACTION REQUIRED] NTP Synchronization:** Maintain strict NTP time synchronization across all node, miner, and explorer hosts (`timedatectl set-ntp true` on Linux, `w32tm /resync` on Windows).
3. **Chain-Split Hazard:** After block 20,000, un-upgraded v1.0.6 nodes will accept blocks stamped up to 2 hours ahead that v1.0.7 nodes reject, resulting in an unrecoverable chain split.

---

## 3. Protocol Invariants (Unchanged Consensus Parameters)

All underlying cryptographic, tokenomic, and Proof-of-Work parameters remain identical and inviolate:

- **Genesis Block:** Hash (`0000000dc84202e63a340a2439625fbf9cea5cb7b84119f93d52cff39f63a68b`), Merkle root (`808a4007681dd123133bfe106b101d251ff0d2d023f600384394673bfc03768d`), timestamp (1710000001).
- **Network ID:** `ARMX-TESTNET-1`.
- **Proof-of-Work Schedule:** Double-SHA256 for $H < 520$, ArmaxHash v1 for $520 \le H < 2500$, ArmaxHash v2 Stream-Fast for $H \ge 2500$.
- **Target Block Cadence:** 120 seconds (2 minutes).
- **Difficulty Adjustment:** LWMA-1 ($N=60$ sliding window).
- **Historical Timestamp Rules:** MTP-11 for $H < 8000$, MTP-55 with non-decreasing parent timestamps for $H \ge 8000$.
- **Block Subsidy Schedule:** Initial reward of 60 tARMX, halving every 1,050,000 blocks.
- **Maximum Supply:** Hard ceiling of 126,000,000 ARMX ($10^8$ atomic Armoids).
- **Signatures:** NIST FIPS 204 (ML-DSA-65) post-quantum lattice signatures.
- **Max Reorg Depth:** 720 blocks (~24 hours at target cadence).

---

## 4. Key Improvements by Subsystem

### Consensus & Mining
- **Block 20,000 Timestamp Fork:** Implemented in `core/timestamp_rules.go` and `core/network.go`.
- **Miner Clock Skew Defense (`miner/miner.go`):** Aligns candidate timestamp to node template time when machine clock leads by > 60s (`ClockSkewWarnSeconds`); automatically pauses (up to 30s) instead of hashing candidate blocks that risk exceeding the future limit.
- **Immutable Activation Heights (`HIGH-02`):** PoW activation height environment overrides (`ARMX_ARMAXHASH_HEIGHT`, `ARMX_ARMAXHASH_V2_HEIGHT`) are restricted strictly to `regtest`, completely ignored on `testnet` and `mainnet`.
- **Stratum Float Guard (`HIGH-05`):** Protects Stratum `set_difficulty` RPC against `Inf` and `NaN` floats before integer conversion.

### P2P Networking & Transport
- **`PUSH_BLOCKS` (`node/fork_push.go`):** Enables non-dialable nodes behind NAT or firewalls to push competing block branches over existing outbound connections.
- **Multi-Chunk Staging Buffer (`HIGH-07`):** Staged in-memory session buffer (`pushBufferSession`, 30s TTL) accumulates multi-chunk competitor branches up to `MaxPushBlocks = 1000` until cumulative chainwork exceeds the local tip before triggering reorganization.
- **Wire DEFLATE Compression (`node/p2p_compress.go`):** Negotiated per-request compression for block ranges (`accept: ["deflate"]` / `enc: "deflate"`) with 32 MB inflation safety cap and 10% efficiency threshold. Disable with `ARMX_P2P_COMPRESSION=0`.
- **`PUSH_BLOCKS` Payload Expansion (`HIGH-08`):** Expands compressed blocks in pushed branches before validation.
- **Inbound Handshake Timeout (`node/p2p.go`):** Bounded 5-second timeout on initial message delivery from unauthenticated inbound connections.
- **Persistent Ban Store (`node/ban_store.go`):** Bans persist in `<dataDir>/<network>/bans.json` across node restarts.
- **SPKI Fingerprint Pinning (`node/seed_pins.go`):** Added optional `seed_fingerprints` config map and updated node identity generation (`CRIT-02`) to compute SPKI SHA-256 digests.
- **IBD Linkage Verification (`HIGH-09`):** Validates cryptographic hash continuity (`PrevHash == Blocks[i-1].Hash`) during initial block download chunks, applying 50 ban points and recording peer failures on broken segments.
- **Bounded Address Cache (`HIGH-03`):** Capped address-to-hex cache at 10,000 entries with 20% eviction.

### Blockchain State & Storage
- **Incremental Persistence (`core/storage.go`, `core/store.go`):** `ResolveFork` persists only blocks at or above the common fork point (`saveToFileFrom`), eliminating $O(N^2)$ disk write amplification.
- **Optional BoltDB Record Compression (`core/store_codec.go`, `core/store_rewrite.go`):** Compresses block, undo, and snapshot records with DEFLATE (default off, `-store-compression`, `ARMX_STORE_COMPRESSION=1`). Offline conversion tool: `-store-rewrite plain|compressed`.
- **Circulating Supply Parity (`HIGH-04`):** Fixed supply calculation during disk replay (`loadBlockchainFromPath`), state revalidation (`RebuildState`), live additions, and reorgs to accumulate `BlockMintedSubsidy` (`coinbase.Amount - totalFees`), maintaining exact supply parity even with underclaimed coinbase subsidies.
- **Explorer Compaction:** Added `Storage.Compact()` executing WAL checkpoints and conditional SQLite `VACUUM`.

### Subsystem Security & Reliability
- **Web GUI Authentication (`gui/main_unix.go`, `CRIT-01`):** Enforces loopback `Host` header validation (`127.0.0.1`, `localhost`, `::1`), requires cryptographically secure 32-byte session tokens (`X-Armx-GUI-Token`), and mandates wallet passphrase verification on `/api/send`.
- **Interactive Masked Mnemonic Input (`cli/armwallet/main.go`, `HIGH-06`):** Masked terminal passphrase prompt (`-restore-interactive`) to prevent seed exposure in process listings.
- **`X-Mine-Key` Priority Auth (`node/server.go`, `HIGH-10`):** Prioritizes `X-Mine-Key` matching before Basic Auth fallback, preventing miner IP lockouts.
- **Multisig Custody Separation (`bridge/evm_multisig_writer.go`, `HIGH-11`):** Decoupled threshold attestation signing across independent validator instances.
- **`undoHistory` Concurrency Protection (`HIGH-01`):** Dedicated `undoLock sync.RWMutex` on `core.Blockchain` and isolated record cloning eliminate map data races under parallel validation.

---

## 5. Storage Compatibility & Downgrade Warning

> [!CAUTION]
> **STORAGE COMPATIBILITY WARNING:**
> BoltDB record compression is **disabled by default**. Compressed records created by v1.0.7 **CANNOT be read by v1.0.6**.
> - If record compression is enabled, you **must not** downgrade to v1.0.6 without converting the database first.
> - **Always create a verified backup of `blockchain.db` before conversion.**
> - To safely convert a compressed database back to plain format:
>   ```bash
>   ./armcoind -network testnet -datadir <datadir> -store-rewrite plain
>   ```

---

## 6. Upgrade & Rollback Instructions

### Upgrading a Testnet Node (`armcoind`):
1. Verify the current node height:
   ```bash
   curl -s http://127.0.0.1:19333/status | jq .
   ```
2. Verify NTP clock synchronization:
   ```bash
   # Linux
   sudo timedatectl set-ntp true
   # Windows
   w32tm /resync
   ```
3. Stop the node daemon gracefully:
   ```bash
   kill -SIGINT <armcoind-pid>
   # or
   sudo systemctl stop armcoind-testnet
   ```
4. Back up `blockchain.db`:
   ```bash
   cp ~/.armax/testnet/blockchain.db ~/.armax/testnet/blockchain.db.pre-v107.bak
   ```
5. Replace binary with v1.0.7 and restart:
   ```bash
   ./armcoind -network testnet
   ```
6. Verify version output:
   ```bash
   curl -s http://127.0.0.1:19333/status | jq .version
   # Output must be: "1.0.7"
   ```

### Miner Upgrade (`armminer`):
- Update `armminer` to v1.0.7 on all mining hosts.
- Pool/Stratum operators building candidate headers must ensure their server clocks are synchronized with NTP.

### Emergency Rollback:
- **If compression was NOT enabled:** Replace binary with v1.0.6 and restart. Note that after block 20,000, v1.0.6 nodes risk following a split chain.
- **If compression WAS enabled:** Stop daemon, back up database, run `./armcoind -network testnet -store-rewrite plain`, then start v1.0.6.

---

## 7. Verification Status & Known Limitations

- **[VERIFIED] Automated Test Suite:** 100% pass rate (`go test -tags testhooks ./...` across all 15 packages).
- **[VERIFIED] Race Detection:** Core concurrency protections verified with `go test -race` (`TestUndoHistoryConcurrentReadWriteRace`).
- **[VERIFIED] Smart Contracts:** 100% pass rate (`npm test` in `contracts/`, 11/11 test suites passing).
- **[VERIFIED] Multi-Process Simulation:** Local multi-process regtest validated fork rehearsals across height boundaries, PUSH_BLOCKS reorg adoption, and skewed miner rejection.
- **[NOT VERIFIED] Live WAN / Multi-VPS Staging:** Rehearsal across live geographically separated VPS nodes and WAN network conditions has not yet been executed.
- **[KNOWN LIMITATION] Clock Non-Determinism:** The future-timestamp check relies on local wall-clock time; nodes with inaccurate clocks may temporarily reject valid blocks.
- **[KNOWN LIMITATION] Bridge Separation:** The cross-chain EVM bridge is an independent development workstream and is not included in the Layer-1 core release.

