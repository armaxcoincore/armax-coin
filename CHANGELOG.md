# Changelog

All notable changes to the **Armaxcoin** (`armax-coin`) project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [v1.0.15] - 2027-01-02

Rolling compatible with `v1.0.10`–`v1.0.14` on `ARMX-TESTNET-1`. No consensus rules, Genesis data, network IDs, or activation heights change; `core.MainnetLaunched` stays `false`. Details: [`docs/releases/v1.0.15.md`](docs/releases/v1.0.15.md).

### Changed
- **`armaxhash.NewV2JobHasher` Midstate & Breaking Go API (`armaxhash/`, `internal/powjob/` — PR `#112`):** Precomputes BLAKE2b-512 midstate (`0 allocs/op`) and returns `(*V2JobHasher, error)` with `noCopy` and fail-closed nil/uninitialized guards (`internal/powjob` updated in-tree).
- **Stratum Target, Daemon `X-Network-ID` & `armsend`/`armwallet` CLI Contracts (`miner/`, `cli/`, `docs/MINING_GUIDE.md` — PR `#97`, `#98`, `#105`, `#106`, `#114`):** `parseStratumNotify` requires canonical 64 lowercase hex non-zero targets; `armminer` requires `X-Network-ID` on daemon responses, refuses redirects, and exits `1` on query failures; `armsend` requires interactive `'send'` confirmation (unless `-yes` or `-json` is passed), enforces minimum relay fees, and emits exact decimal strings + `*_armoids` in `-json`; `armwallet -backup` refuses overwriting without `-force`.
- **Dependencies (`go.mod` — PR `#80`, `#81`):** Updated `golang.org/x` modules and `go.etcd.io/bbolt` to `v1.5.1`.

### Fixed
- **Core Validation, Target Conversion & State Locks (`core/`, `node/` — PR `#91`, `#94`, `#95`, `#108`, `#109`, `#113`):** Pre-validates fork headers before state copying, persists undo history across restarts, tracks recipient balances/immature rewards/nonces together in candidate selection, enforces coinbase key/`SYSTEM` checks before block size accounting, isolates cross-profile validation and Mainnet overrides, locks balance/nonce reads (`*Locked`), bounds stored `tip_height`, uses `armaxhash.BigIntToTarget` in `buildJobLocked`, and guards `HashMeetsTarget` against `nil`/negative targets.
- **Miner, Daemon Miner & CPU Optimizer (`miner/`, `main.go`, `internal/powjob/` — PR `#97`, `#101`, `#114`, `#115`):** Stamps solo ASERT blocks with node template time, validates daemon `X-Network-ID`/status/size and templates, wraps Stratum nonces below `2^52 - 1`, runs `runMinerBenchmark` with `V2JobHasher` after `core.SetNetwork` and `GetOptimalCPUWorkerThreads`, gates the built-in daemon miner on P2P sync with block relay and shutdown cancellation, validates `:` delimiters in `powjob`, adds remote dial/TLS timeouts and HTTP `5xx` failover, clamps `-delay >= 0`, and fixes SMT/`NaN` CPU optimizer edge cases.
- **Reconciler & GUI (`cli/armreconcile/`, `gui/` — PR `#99`, `#100`):** Excludes non-coinbase transaction fees from coinbase credits in `armreconcile` with embedded policy validation; coordinates `armgui` unlock locks across signing and fee estimation.

### Security
- **P2P, Sync, TLS & RPC Hardening (`node/` — PR `#84`, `#87`–`#89`, `#92`, `#93`, `#96`):** Enforces pre-allocation P2P JSON limits, sync inflate leases, intake pre-checks, canonical header binding, ranked sync failover and chainwork caps, address book/subnet limits, paced tx relay, separate TOFU pin retention, lifecycle lock and idle RPC shutdown fixes, `/chain` `64 MiB` response caps (`"truncated": true`), TLS 1.3 (including reverse proxies), loopback-only cookies, and IPv6 `/64` grouping.
- **Stratum, Wallet, Multisig, CLI & GUI Isolation (`miner/`, `wallet/`, `cli/`, `gui/` — PR `#86`, `#98`, `#100`, `#103`–`#106`, `#110`):** Isolates Stratum credentials from local RPC cookies/secrets, gates Stratum workers behind confirmed auth with a dedicated share queue, migrates BIP-39 PBKDF2 to `crypto/pbkdf2` with mnemonic/seed zeroization and read-only wallet path lookup, hardens multi-wallet import/rollback/symlink-junction checks and multisig share verification, replaces inline GUI click handlers with delegated listeners, validates `/api/addressbook`, and redacts wallet paths.
- **Release Signing, Scripts & Hygiene (`.github/`, `scripts/`, `.gitignore`, `hygiene_test.go` — PR `#102`, `#107`, `#111`):** Enforces strict Authenticode and clean-keyring GPG verification with deterministic archives, stdin/NTFS-ACL signing keygen, fail-closed `SHA256SUMS` verification, expanded `hygiene_test.go`/`.gitignore`/snapshot checks (`scripts/build-all.ps1` tracked, HTTPS TSA), and probe TLS handshake timeouts.

## [v1.0.14] - 2026-12-12

Rolling compatible with `v1.0.10`–`v1.0.13` on `ARMX-TESTNET-1`. No consensus rules, Genesis data, network IDs, or activation heights change; `core.MainnetLaunched` stays `false`. Details: [`docs/releases/v1.0.14.md`](docs/releases/v1.0.14.md).

### Added
- **Offline Store Compaction (`core/store_compact.go`, `main.go` — PR `#76`):** `-store-compact` (with `-store-compact-backup`, default `true`) packs a stopped node's `blockchain.db` into a new file, checks bucket key counts and the tip height, and swaps it in with a backup. `-store-rewrite` now compacts after rewriting.
- **Keystore Format Version 2 (`wallet/` — PR `#56`):** New and re-encrypted keystores bind version, network, address, public key, cipher, and KDF parameters to the sealed seed as AES-GCM associated data. Version 1 keystores still unlock and are never rewritten automatically.
- **Network Badge in Send Confirmations (`core/`, `cli/armsend/`, `cli/armwallet/`, `gui/` — PR `#52`):** Send summaries show the network (`MAINNET`, `TESTNET`, `REGTEST`, `SOAK`) and ticker next to every amount; the GUI asks for confirmation before signing and broadcasting.
- **Seed TLS Identity Check (`scripts/check-seed.sh`, `scripts/p2ptlsprobe/` — PR `#60`):** Prints the seed's key type, SPKI SHA-256 fingerprint, and negotiated key exchange, with a Go probe when OpenSSL older than 3.5 cannot handshake.
- **ArmaxHash Vectors & Portability CI (`armaxhash/`, `scripts/armaxhash_reference.py`, `.github/workflows/portability.yml` — PR `#77`, `#78`, `#79`):** v2 known-answer vectors, boundary, mutation, concurrency, and fuzz tests; a shared `vectors.json` (4 v1, 7 v2) recomputed by an independent Python reference in CI; and the proof-of-work tests on Linux amd64/arm64, Windows, and macOS.
- **Handshake Size Test (`node/p2p_handshake_size_test.go` — PR `#59`):** Records about `4 KB` (Testnet P-256) and about `21 KB` (Mainnet ML-DSA-65 with client certificate) per TLS handshake.

### Changed
- **Releases Published as Latest (`.github/workflows/release.yml`, `docs/RELEASE.md` — PR `#50`):** From `v1.0.14`, GitHub Releases are marked Latest instead of Pre-release, and a tag whose commit is not on `main` is refused. This does not launch Mainnet; Testnet coins remain `tARMX`.
- **Store Size (`core/` — PR `#76`):** Undo records outside the `1,440`-block retention window are pruned (an existing backlog is removed once on startup), append-only buckets fill pages to `90%`, and record compression is on by default (`-store-compression=false`, `"store_compression": false`, or `ARMX_STORE_COMPRESSION=0` disables it).
- **Difficulty Display (`core/`, `node/`, `miner/`, `main.go`, `gui/` — PR `#75`):** Logs, CLI output, and the GUI show expected hashes per block with an SI suffix (for example `Diff: 275.28 G`). Scripts that parse `diff: <number>` need adjusting; the RPC `difficulty` field keeps the bucket value, and `difficulty_hashes` / `difficulty_formatted` carry the new figure.
- **`-noseeds` Keeps Explicit Peers (`main.go` — PR `#51`):** Peers given with `-peers` are no longer cleared.
- **Module Boundaries (`node/rpc_routes.go`, `internal/rpcauth/`, `internal/powjob/`, `core/` — PR `#69`, `#72`, `#73`, `#74`):** RPC routes served from one table pinned by a contract test, the cookie path moved to `internal/rpcauth` (the miner no longer links `node`), shared PoW job hashing in `internal/powjob`, and a private active network profile.
- **ASERT Comments (`core/asert.go` — PR `#62`):** Corrected the linear coefficient comment and documented the timestamp model (comment only).
- **`armreconcile` Treasury Constant (`cli/armreconcile/` — PR `#61`):** Uses `core.TreasuryRewardSignature` (same value).

### Removed
- **`-armaxhash-height` Flag (`main.go`, `miner/` — PR `#51`):** Removed from `armcoind` and `armminer`; passing it fails as an unknown flag. Mainnet ignores PoW schedule overrides; Regtest keeps `ARMX_ARMAXHASH_HEIGHT`.

### Fixed
- **Chain Read-Lock Re-Entry Deadlock (`core/`, `node/p2p.go` — PR `#48`):** Orphan and `GET_FORKPOINT` lookups no longer take the read lock twice while a writer waits.
- **Ban/Whitelist Lock Deadlock (`node/` — PR `#49`):** A node with both `bans.json` and `whitelist.json` no longer blocks at startup or on whitelist edits.
- **Store Lifecycle, Query Locking & Shutdown Save (`core/` — PR `#67`):** Lookups never reopen the store after `Close`, balance and nonce queries are consistent with block commits, and a clean shutdown skips the full rewrite when the store is current.
- **Sync & Push Workers (`node/` — PR `#66`, `#68`):** Shutdown waits for every sync and chain push; fork sync batches grow until they outweigh the local chain, fixing stalls on forks of large blocks.
- **Cross-Network Chain Replay (`core/` — PR `#70`):** `IsChainValid` applies the rules of the chain's own network.
- **Stratum Nonce Partitions & `ntime` (`miner/` — PR `#54`):** Disjoint partitions per `extraNonce1`, hexadecimal-only `ntime`, and a plaintext TCP warning.
- **Experimental HTLC Lock Times (`core/htlc_experimental.go` — PR `#58`):** Height and timestamp locks are checked in their own domains; HTLC stays rejected by consensus.
- **V2 Job Hasher Size Limit (`armaxhash/` — PR `#77`):** Every header the job hasher builds now fits `HashV2`'s limit.
- **Soak Test Address (`node/soak_test.go` — PR `#57`):** Pays blocks to the Soak network's burn address.

### Security
- **RPC Credential Transport (`internal/rpcauth/`, `miner/`, `cli/`, `gui/`, `main.go` — PR `#51`):** Credentials are sent only over `https://` or to a loopback daemon; cleartext requests to remote hosts are refused before dialing.
- **Keystore Metadata & Passphrase Policy (`wallet/`, `cli/armwallet/` — PR `#53`, `#56`):** Keystores missing their address or public key are refused before the passphrase is used; `armwallet` create and restore require at least 12 characters and refuse the legacy default; version 2 keystores authenticate their metadata.
- **Relay Policy Binding (`core/`, `node/p2p.go` — PR `#64`):** Rejected-block caching and orphan admission are bound to the header and witness; orphan transactions face the mempool size and fee floor.
- **Inbound TLS Identity Gate (`node/` — PR `#65`):** Pinned addresses must present a pinned identity; Mainnet requires client certificates.
- **Bounded Fork Staging & Gossip (`node/` — PR `#66`, `#68`):** `PUSH_BLOCKS` staging limited by reorganization depth, sender IP, and a `64 MiB` budget; chain pushes and relay sends are capped.
- **RPC Server (`node/` — PR `#63`):** Chain reads under the read lock, loopback credentials during a lockout, a `16 KiB` header cap, at most eight resolved `/peers` addresses, and per-instance auth and mining state.
- **Canonical Binary Decoding (`core/` — PR `#71`):** Decoders accept only canonical `TxBinaryV1` / `BlockBinaryV1` encodings.
- **GUI Redaction (`gui/privacy_sanitizer.go` — PR `#55`):** More IP and path forms are redacted, and only default seeds are labelled "DNS Seed".
- **Go Toolchain `go1.27.5` (`go.mod`):** Release binaries are built with Go `1.27.5`, which fixes the standard-library issues `GO-2026-7038` (`encoding/json`), `GO-2026-7049` and `GO-2026-7051` (`net/http`), and `GO-2026-7052` (`net/http/httputil`) reported by `govulncheck` against `go1.27.4`.

## [v1.0.13] - 2026-11-28

### Added
- **Adversarial & Benchmark Verification Suite (`node/adversarial_scenarios_benchmark_test.go`):** Added 8-scenario adversarial & benchmark suite covering P2P partition/eclipse recovery, malformed/deflate-bomb storm survival, boundary `720`/`721` reorgs, C6 `+600s` clock-skew penalties, orphan-pool flood liveness, BoltDB corruption & tampered block+snapshot fail-closed checks, `v1.0.12 -> v1.0.13` rolling upgrade, and a `375` ML-DSA-65 tx full-block `TxBinaryV1` benchmark (`393.50ms` verify, `215.27ms` TLS P2P E2E).
- **Hardening Regression Suites:** Added domain-focused regression suites across `core/crypto_consensus_hardening_test.go`, `core/effective_size_fee_policy_test.go`, `core/tx_mempool_storage_hardening_test.go`, `node/p2p_dos_hardening_test.go`, `node/p2p_dos_hardening_testhooks_test.go`, `node/p2p_rpc_hardening_test.go`, `node/p2p_rpc_hardening_testhooks_test.go`, `wallet/multiwallet_and_fee_hardening_test.go`, `gui/wallet_auth_and_fee_hardening_test.go`, `gui/privacy_sanitizer_test.go`, and `miner/stratum_template_hardening_test.go`.

- **ML-DSA-65 Known-Answer & Protocol Vectors (`core/pqsig/pqsig_vectors_test.go`, `core/pqsig/testdata/`, `wallet/protocol_golden_vectors_test.go` — PR `#36`):** Added SHA-256-pinned NIST ACVP keyGen/sigVer and Wycheproof verify/deterministic-sign vectors (`354` cases) run through the consensus ML-DSA-65 verification path, and an end-to-end golden vector from BIP-39 mnemonic to verified mainnet/testnet transaction; `TestPQSig_GoldenDeterministicDerivation` now asserts its pinned public key hash and the former `TestPQSig_FIPS204_KnownAnswerVector` is renamed `TestPQSig_SignVerifyLengthBoundaries`. Tests only; no consensus change.
- **ML-DSA-65 Multisig Custody (`core/multisig.go`, `wallet/multisig.go`, `cli/armwallet/` — PR `#43`):** Added the `sig_alg 0x02` M-of-N account type (`2 <= M <= 3`, `M <= N <= 4`) for Treasury custody and an air-gapped `armwallet multisig` flow (`pubkey`, `create`, `propose`, `sign`, `combine`, `broadcast`). `MultisigActivationHeight` is `1` on Mainnet and Regtest and `-1` on Testnet and Soak.
- **Mainnet Dual-Coinbase Treasury Split (`core/`, `node/`, `miner/` — PR `#45`):** Implemented the `80% / 20%` subsidy split for Mainnet Blocks `#1..#108,000` (`tx[0]` miner, `tx[1]` Treasury), supply accounting, `/getblocktemplate` fields `treasury_active` / `treasury_address` / `treasury_value`, and `armminer` support. Inactive while the Mainnet `TreasuryAddress` is empty; a launch-gate test blocks `MainnetLaunched` without it. Disabled on Testnet and Soak.
- **Offline Migration Reconciler (`cli/armreconcile/`, `core/store_scan.go`, `core/pqsig/` — PR `#44`):** Added `armreconcile` (signed pool ledgers, ML-DSA-65 migration claims, deterministic manifest with an RFC 6962 Merkle root, staged Treasury tranches), a read-only canonical chain scan, and context-separated `SignWithContext` / `VerifyWithContext` that refuse the transaction context.
- **Treasury & Migration Plan `v1.3` (Docs — PR `#46`):** Preliminary, non-final two-stage open-launch and Testnet miner migration plan, and the dual-coinbase specification.

### Changed
- **BREAKING (Go Module Path) — GitHub Organization Migration (`go.mod`, `*.go`, `.github/`, `docs/` — PR `#22`):** Migrated canonical repository URLs and Go module path from `github.com/acxxcxx/armax-coin` to `github.com/armaxcoincore/armax-coin` following the official GitHub ownership transfer, and added `.github/CODEOWNERS`. Historical tags (`v1.0.0`–`v1.0.12`), binary compatibility, consensus rules, and original creator attribution (`@acxxcxx`) remain preserved. External Go consumers upgrading past `v1.0.12` must update `go.mod` and import paths to `github.com/armaxcoincore/armax-coin`.
- **Open Independent Security Review & Community Workflow (`SECURITY.md`, `CONTRIBUTING.md`, `docs/` — PR `#24`, `#25`):** Adopted open independent technical/security review gates for Mainnet readiness, clarified preliminary Testnet miner migration boundaries (`10:1` candidate remains non-final), opened community-first contribution workflow (retaining DCO `Signed-off-by`), and aligned Testnet Explorer (`19341`) and Turnstile `/faucet` documentation.
- **Network-Gated Consensus & Fee Compatibility (`Option 1A` & `Option 2A-i`, `core/` — PR `#29`):** Enforced strict canonical lowercase hex, coinbase `SigAlg`/extended-field checks, Genesis `TimeLock`/`Preimage` checks, and `6,000`-Armoid binary relay fees (`MempoolBinaryFeeActivationHeight = 0`) on `ARMX-MAINNET-1`, while preserving `v1.0.12` uppercase-hex block/mempool relay, legacy coinbase/Genesis compatibility, and `11,000`-Armoid JSON relay fees (`MempoolBinaryFeeActivationHeight = -1`) on `ARMX-TESTNET-1`.
- **Reproducible Build Flags, CI Concurrency & Dependency Pruning (`scripts/build.sh`, `.github/workflows/`, `go.mod` — PR `#27`, `#28`, `#29`):** Aligned `CGO_ENABLED=0` and `-trimpath -ldflags="-s -w -buildid="` across all 5 binary targets in `scripts/build.sh`, added PR concurrency cancellation (`ci.yml`) and 1-day intermediate matrix artifact retention (`release.yml`), and pruned 29 unused external module requirements from `go.mod` / `go.sum`.
- **CI Actions & `golang.org/x` Dependency Updates (`.github/workflows/`, `go.mod`, `go.sum` — PR `#34`, `#35`):** Updated SHA-pinned GitHub Actions `actions/checkout` (`v4.2.2` → `v7.0.1`), `actions/setup-go` (`v5.3.0` → `v7.1.0`), `actions/upload-artifact` (`v4.4.3` → `v7.0.2`), and `actions/download-artifact` (`v4.1.8` → `v8.0.2`), and the `golang.org/x` group `crypto` (`v0.58.0` → `v0.59.0`), `sys` (`v0.49.0` → `v0.50.0`), `term` (`v0.47.0` → `v0.48.0`), and `text` (`v0.43.0` → `v0.44.0`), with `sync` (`v0.24.0` → `v0.25.0`) in `go.sum`.
- **Per-Network Address Prefixes (`core/address.go`, `core/network.go`, `core/genesis.go` — PR `#40`):** Mainnet addresses use `ax`, Regtest `axrt`, and Soak `axsk`; Testnet keeps `armx`, and its Genesis and blocks are unchanged. The unlaunched Mainnet Genesis now burns to an `ax1` address and was recomputed. Regtest, Soak, and local Mainnet data from earlier versions must be recreated.
- **CI `gofmt` Gate (`.github/workflows/` — PR `#37`):** CI and the release quality gate fail when `gofmt -l .` reports any file; four drifted files were reformatted (no behaviour change).

### Fixed
- **P2P Persistent Session Recovery, Clock-Skew Parity & Disconnect Observability (`node/p2p.go`, `node/fork_push.go`, `node/ban_store_test.go` — PR `#26`, `#27`, `#29`, `#32`):** Added transparent single retry on stale reused sessions for idempotent read RPCs, skipped redundant secondary TOFU probes on timeouts, drained stale `MEMPOOL_RESPONSE` frames, unified 3-tier `FutureTimestampError` scoring across `ProcessIncomingBlock` and `handlePushedBlocks` (tip & reorg), aligned `1/8s` per-connection `GET_MEMPOOL` refill, removed duplicate `SyncBestPeer` mempool broadcast, filtered unreachable/stale peers from background gossip, enriched `[P2P][CONN]` debug logs with disconnect `reason` (`remote_eof`, `idle_timeout`, `handshake_timeout`, `peer_reset`, `banned`), `duration`, `msgs`, post-release `active` count, and slot-rejection diagnostics, and drained async ban persistence in ban store tests.
- **Reorg Mempool Ordering, `txindex` & CLI Height Lookup (`core/consensus.go`, `core/blockchain.go`, `core/storage.go`, `cli/armsend/main.go` — PR `#29`):** Preserved sender-nonce ordering (`Nonce N` before `Nonce N+1`) on reorg, enforced `MaxMempoolSize` after `CleanMempoolLocked()`, protected highest-nonce same-sender eviction and cross-height `txindex` entries, and updated `cli/armsend` to query `/stats` height before pre-sign balance checks.
- **PoW Algorithm vs. Difficulty Adjustment Display (`core/target.go`, `core/block.go`, `node/server.go`, `gui/web_ui.go`, `gui/main.go` — PR `#30`):** Added height-dispatched `GetCurrentPoWAlgo` and `GetCurrentPoWAlgoName` helpers (`ArmaxHash v2`, `ArmaxHash v1`, `SHA-256d`), exported `pow_algo` and `pow_algo_name` on `/stats`, `/getblocktemplate`, and `/getmininginfo`, and separated the Desktop GUI Overview Network card into distinct `Difficulty Adjustment` (`Armax-ASERT-AW`) and `Algorithm` (`ArmaxHash v2`) rows.
- **Documentation & CLI Usage Alignment:** Fixed broken relative links in `docs/architecture/WHITEPAPER.md` and `docs/governance/TREASURY_MIGRATION_PLAN.md`, updated Block `#20,000` fork labels from `Scheduled` to `Active`, updated `cli/armwallet` Testnet RPC port (`18340` -> `19333`), and replaced deprecated `-port`/`-p2p` flags with `-rpcport`/`-p2pport` in `main.go`.
- **Windows Snapshot Export & Test Reliability (`scripts/make_public_snapshot.ps1`, tests — PR `#38`, `#39`):** The snapshot export prefers the Windows system `tar.exe`, so a GNU `tar` on `PATH` no longer aborts it; P2P, `armsend`, `armminer`, and scanner integration tests no longer race on fixed sleeps or shared binary paths.

### Security
- **P2P DoS, Resource Bounds & Slot Hardening (`node/p2p.go`, `node/fork_push.go`, `node/seed_pins.go`, `node/p2p_crypto.go` — PR `#23`, `#26`, `#29`):** Enforced separate `38` inbound / `12` outbound slot limits with non-seed LRU eviction, `MaxInboundFingerprints = 2048` RAM FIFO cache, `8 MiB` `MaxIncomingPacketSize` + `32 MiB` large-frame lease budget, `MaxOrphanTxsPerPeer = 25` pre-verify reservations, strict `SeedHost` pin matching, 3-minute periodic runtime map GC, TLS 1.3 `VerifyConnection` SPKI validation, fail-closed `EnsureNodeTLSConfig` on corrupt `p2ptls.pem` when `RequireTLS` is enabled, keyed HMAC-SHA256 RPC auth comparison, bounded mining worker threads (`<= 256`), and `ResolveFork`/sync bounds.
- **Pre-Snapshot Block & Per-Account Snapshot Verification (`core/storage.go`, `core/pqsig/pqsig.go` — PR `#29`):** Verified pre-snapshot blocks (`validateBlockContext` + `tx.Verify()`) and per-account `Balance`/`Nonce` + immature coinbase state on `LoadFromFile` with automatic genesis replay fallback; added ML-DSA-65 seed/key zeroization (`ZeroizeBytes`), ASERT extreme-drift / negative-height reward guards, and `PreCheckBlock` script-field rejection.
- **Wallet, GUI & Miner Hardening (`wallet/`, `gui/`, `miner/` — PR `#29`, `#31`):** Enforced atomic `0600` keystore/multi-wallet writes, bounded `1 MiB` reads (`readBoundedFile`), buffer zeroization, strict 24-word BIP-39 checksum validation, GUI localhost origin verification + constant-time session token checks + `Secure: r.TLS != nil` cookies, backend-level GUI peer IP and local username path redaction (`RedactIPs` / `RedactLocalPaths` in `gui/privacy_sanitizer.go`, displaying public IP peers as `Public Node` / `Endpoint hidden` while keeping DNS seeds and CLI outputs untouched), Stratum `MaxStratumLineBytes` (`256 KiB`), adaptive C6 miner timestamp wait handling, and safe core affinity bitmask capping (`<= 62`).
- **Sync Gate & Fork Resolution Hardening (`node/p2p.go`, `core/consensus.go`, `core/blockchain.go` — PR `#33`):** Tracked unverified peer height claims per host with a 5-minute expiry, chainwork and plausibility checks, and removal when the claiming peer delivers no block, so the `/getblocktemplate` / `/mine` sync gate can no longer be held closed by a single peer; serialized `ResolveFork` with a dedicated reorganization lock so overlapping reorganizations cannot mix undo records from two branches.
- **Hybrid ML-KEM P2P TLS & Subnet Rate Limiting (`node/p2p_crypto.go`, `node/p2p.go` — PR `#41`):** Mainnet P2P TLS accepts only `X25519MLKEM768` / `SecP256r1MLKEM768` and new Mainnet node identities are ML-DSA-65 certificates; other networks keep Go defaults and ECDSA identities. Pre-TLS inbound connection attempts are rate-limited per subnet (`/24` IPv4, `/48` IPv6).
- **Wallet Network Send Guard (`wallet/`, `cli/armsend/`, `gui/` — PR `#42`):** Keystores record their network (additive `network` field), and wallet, CLI, and GUI refuse recipients, keystores, and daemons from another network before signing. Untagged legacy keystores are treated as Testnet keystores.

## [v1.0.12] - 2026-11-20

### Added
- **Desktop Wallet GUI v2 (`gui/`):**
  - Pure-Go (`CGO_ENABLED=0`) Windows WebView2 window (`github.com/wailsapp/go-webview2 v1.0.23`), Light and Dark (`armax_explorer`) themes, embedded assets (`gui/assets.go`), Convert menu placeholder, enlarged Diagnostics console, 1-click embedded node auto-start, Multi-Wallet switcher (`wallet/multiwallet.go`), local `bbolt` transaction history cache (`gui/history_store.go`, `gui/history_client.go`), and ML-DSA-65 fee estimator (`gui/fee_estimator.go`).
  - **GUI `"Waiting for Sync"` Queue & `v1.0.11` Fallback (`gui/server_app.go`, `gui/web_ui.go`, `gui/shared_test.go`):** Queues CPU mining in `"Waiting for Sync"` (`#minerSyncBanner`, `WAITING FOR SYNC` badge) until `/stats` confirms sync without dispatching `POST /mine`, auto-starts once synced, cancels cleanly on Stop, exposes additive sync/thread fields on `/api/mine/status` (`waiting_for_sync`, `node_synced`, `node_syncing`, `local_height`, `best_peer_height`, `sync_progress`, `sync_reason`, `optimal_threads`), and falls back cleanly via `computeLegacyV1011SyncStatus` against `v1.0.11` daemons (`peers_active >= 1` on `testnet`, exempt on `regtest`).
  - **Windows Minimize-to-System-Tray (`gui/native_window_windows.go`, `gui/gui_test.go`):** Native `Shell_NotifyIconW` (`winNotifyIconDataW` 976B ABI) hiding minimized windows (`WM_SYSCOMMAND`/`SC_MINIMIZE`) to the system tray with a one-time balloon notice, `"TaskbarCreated"` recovery, click restore with WebView2 repaint, dynamic popup menu (`Open`/`Minimize`, live `Node` & `Miner` status without secret leakage, `Exit`), and `NIM_DELETE` cleanup (`TestWindowsNotifyIconDataSize`, `TestWindowsTrayHelpers_UTF16CopyAndStatusText`).
  - Added `armgui -version` flag (`armgui v1.0.12`, verified by `TestArmGUIVersionString`).
- **Node Sync Gate (`HTTP 503`) & Cancellation API (`node/p2p.go`, `node/server.go`, `node/sync_gate_test.go`):**
  - Added `PeerServer.GetSyncStatus()` (`SyncStatus`, `MarkConfiguredSeeds`, `SetSeedPeers`, `updateObservedPeerTip`, `markSyncCaughtUp`, `computeSyncProgress`) gating `POST /mine` and `GET /getblocktemplate` with `HTTP 503 Service Unavailable` (`writeSyncUnavailableJSON`) until initial peer synchronization completes (exempting `regtest`, `-local-mainnet`, and seedless `-noseeds` setups) to prevent public-peer IP bans from unsynced block submissions.
  - Added `POST /mine/stop` (`CancelActiveMining`) plus graceful cancel-drain handoff (`activeMiningCtx`, `activeMiningDone`) on `POST /mine`.
  - Added `/history?format=paged&min_height=...` pagination and exported `ticker`, `coinbase_maturity`, `syncing`, `synced`, `initial_sync_done`, `best_peer_height`, `sync_progress`, and `sync_reason` on `/stats`.
- **Integrated Multi-Thread CPU Engine & Stratum TLS (`armaxhash/`, `core/blockchain.go`, `miner/`):**
  - Added stack-allocated `armaxhash.V2JobHasher` (`NewV2JobHasher`, `UpdatePrefix`, `HashNonce`) with inline `[768]byte` prefix caching (`0 B/op`, `0 allocs/op`, bit-identical to `HashV2`, verified by `TestV2JobHasherBitIdentical`) and integrated it alongside 64-byte cache-line padded worker slots (`_ [56]byte`), 1s Sliding-EMA smoothing (`alpha = 0.3`), sequential positive `1<<36` nonce partitions (`< 2^53` JSON safe), cache-line-isolated atomic `stopState`, lock-free `atomic.Pointer[stratumTargetSnap]` Stratum snapshots, `HTTP 503` sync auto-wait (`errNodeSyncing`), and physical-core default threads (`GetOptimalCPUWorkerThreads`).
  - Added TLS 1.2+ Stratum pool transport (`stratum+ssl://`, `stratum+tls://`, `ssl://`, `tls://` via `dialStratumEndpoint`, verified by `TestParseStratumTLSPoolAddresses`).

### Changed
- **Version, Manifest & Modules (`core/consensus.go`, `gui/armgui.exe.manifest`, `gui/rsrc_windows_amd64.syso`, `go.mod`):** Bumped `core.Version` to `"1.0.12"`, updated Windows manifest/resource to `1.0.12.0`, updated `toolchain go1.27.4` (`GO-2026-6859`), and pruned unused legacy `github.com/lxn/walk` and `github.com/lxn/win` via `go mod tidy`.
- **Provisional Locked Mainnet Staging Profile (`core/network.go`, `core/asert.go`, `core/target.go`, `core/block.go`, `core/consensus.go`, `node/fork_push.go`):** Maintained `core.MainnetLaunched = false` while updating `MainnetProfile` (`ARMX-MAINNET-1`) from legacy SHA-256d/LWMA-1 placeholders to a **provisional pre-launch staging configuration** (`ArmaxHashV2ActivationHeight = 1` over immutable SHA-256d Genesis `#0`, `ASERTActivationHeight = 0` anchored at `ArmaxHashPowLimitHex` Difficulty 5 via `IsAnyArmaxHashActive`, `TimestampRulesActivationHeight = 0`, `FutureTimestampLimitActivationHeight = 0`, `BlockBinarySizeActivationHeight = 0`, `AntiStallActivationHeight = -1`) with profile-isolated `validateBlockContext` checks. `v1.0.12` targets Public Testnet (`ARMX-TESTNET-1`) with zero consensus or activation-height changes (100% rolling-compatible with `v1.0.11`), and locked Mainnet parameters remain subject to revision prior to launch freeze.
- **Build & Release Pipeline (`.github/workflows/release.yml`, `scripts/*`):** Fixed `./miner` package path across CI and scripts (previously stale `miner/miner.go`), added `armgui` compilation in `scripts/build.sh` / `scripts/fresh-machine-test.sh` / `scripts/verify-release.sh`, updated defaults to `v1.0.12`, and parameterized `scripts/verify-release.ps1` for CLI `-version` + Windows GUI subsystem checks.
- **Repository Hygiene & GitHub Automation (`hygiene_test.go`, `.github/`):** Expanded `hygiene_test.go` to block runtime/keystore artifacts (`armax.conf`, `bans.json`, `p2ptls.pem`/`.pem`/`.key`, `*.session`, multi-wallet keystores, compiled binaries/archives, and encrypted keystore JSON content), removed the obsolete `v1.0.5` root `SHA256SUMS` file, synced CI/release/soak workflows to `go-version-file: go.mod`, added Dependabot grouping, fixed the broken issue-template link (`CONTRIBUTING.md`), and refreshed PR/bug templates.

### Fixed
- **Unsynced Mining Auto-Ban & `AddOrphanBlock` Branch Target Check (`node/p2p.go`, `node/server.go`, `gui/server_app.go`, `miner/miner.go`):** Blocked mining template/RPC execution before initial sync completion (`HTTP 503` + GUI `"Waiting for Sync"` queue) and fixed `AddOrphanBlock` to pass `p.Blockchain.Chain[:b.Index]` instead of the full active chain when validating orphan expected targets.
- **Cancelled Mining Job Leak / Spurious `HTTP 409` on Rapid Stop-Restart (`core/blockchain.go`, `node/server.go`, `gui/server_app.go`):** Added deterministic `POST /mine/stop` abort, cancel-drain handoff in `POST /mine`, and fast atomic `stopState` polling across `MineBlockContext` workers (`TestMineEndpoint_TimeoutAndCancellation`, `TestCPUMiner_StopCancelsInFlightRPCAndRestartsCleanly`).
- **WSL Desktop GUI Session Auth, Browser Launch & Keystore Paths (`gui/server_app.go`, `gui/main_unix.go`):** Enforced POSIX `0600` writability check (`isDirWritable`) falling back from `/mnt/*` to `~/.config/ArmaxCoin`, added WSL host browser interop + fallback URL logging, and fixed browser reload cookie reuse on `/auth/launch`.
- **GUI Diagnostics `getmempoolinfo` (`gui/server_app.go`, `gui/web_ui.go`):** Fixed `getmempoolinfo` and `/api/mempool` to query node `/mempool` instead of `/stats`.
- **Node & GUI Graceful Shutdown Synchronization (`node/p2p.go`, `node/ban_store.go`, `gui/server_app.go`):** Added `banPersistWg` wait on node stop so async ban persistence completes before directory teardown, and switched GUI shutdown signaling to mutex-guarded `appExitClosed` to eliminate test/shutdown data races.

### Security
- Enforced strict loopback binding, startup passphrase lock gate, 15-minute idle auto-lock across tray minimize states, single-use `/auth/launch` session tickets / WebView2 `X-Armx-Launch-Auth` header validation, CSP/Origin/Sec-Fetch-Site guards, and Go `1.27.4` (`GO-2026-6859`) upgrade.

## [v1.0.11] - 2026-11-14

### Added
- **Scheduled Binary Block Size Activation (`core/network.go`, `core/block.go`, `core/transaction.go`, `core/consensus.go`, `core/blockchain.go`, `node/server.go`):**
  - Added `BlockBinarySizeActivationHeight` to `NetworkProfile` (`20000` on `ARMX-TESTNET-1` unified with `FutureTimestampLimitActivationHeight`, `0` on `ARMX-MAINNET-1`, `-1` on `ARMX-SOAK-1` / `ARMX-REGTEST-1`), alongside `GetBlockBinarySizeActivationHeight`, `SetBlockBinarySizeActivationHeight`, `ResetBlockBinarySizeActivationHeightOverride`, and `IsBlockBinarySizeActive`.
  - Added height-gated `EffectiveTxSize(&tx, blockIndex...)` and `EffectiveBlockSize(&b)` helpers: prior to Block `#20,000` on Testnet, consensus and `/getblocktemplate` continue enforcing legacy JSON sizes (`181–185` user ML-DSA-65 txs per 2 MB block) for full backward compatibility with active `v1.0.10` nodes across `#15,967`–`#19,999`; from Block `#20,000` onward (activating alongside C6 `+600s`), compact `TxBinaryV1` size accounting expands 2 MB block capacity to **375 regular ML-DSA-65 txs + 1 coinbase = 376 total txs** (`1,996,758` binary bytes vs `4,036,307` JSON bytes).
- **Adaptive Inherited-Tip Margin in `armminer` (`miner/miner.go`):**
  - Added `inheritedTipSafetyMargin = 5` seconds and `futureLimitWaitWithMinTime`, keeping a compact `5s` buffer when `blockTs <= minTs` (inherited parent timestamp near the C6 `+600s` boundary at Block `#20,000+`) while preserving the `30s` `futureLimitSafetyMargin` when the miner's local clock advances past `minTs`.
- **Bounded ASERT Drift Cache Pruning (`core/asert.go`):**
  - Added `maxASERTDriftCacheEntries = 10000`, `prunedASERTDriftWindowSize = 2048`, and `ASERTDriftCacheLen()` so long-running nodes prune older ASERT drift entries while preserving a `2,048`-block tail above `MaxReorganizationDepth = 720`.
- **Unit & Compatibility Tests:**
  - Added `TestBlockBinarySizeActivation_BackwardCompatibility`, `TestMainnetRemainLocked_WithGenesisASERTAndBinaryReady` (`core/transaction_binary_test.go`), `TestASERT_DriftCachePruning` (`core/asert_test.go`), `TestMiner_AdaptiveInheritedTipWait` (`miner/miner_test.go`), and `TestV1011_BackwardCompatibilityAtBlock15967` (`node/v1011_block_size_compat_test.go`).

### Changed
- **Consensus Version Identifier (`core/consensus.go`, GUI, Release Scripts):** Updated canonical `core.Version` to `"1.0.11"`, Unix GUI footer metadata (`gui/main_unix.go`), and release packaging defaults (`scripts/build-release.ps1`, `scripts/verify-release.sh`).
- **Preimage Binary Encoding Guard (`core/transaction.go`):** Narrowed compact 32-byte preimage hex encoding in `MarshalBinary()` strictly to canonical 64-hex-char SHA-256 preimages (`len(tx.Preimage) == 64`), ensuring oversized non-canonical preimages remain raw-encoded (`0x02`) and trigger `MaxTxSize` validation cleanly.
- **Rolling Backward Compatibility (`ARMX-TESTNET-1` `#15,967+`):** Preserved existing TLS 1.3 TOFU P2P handshakes, JSON wire payloads (`NEW_BLOCK`, `BLOCK_RANGE_RESPONSE`, `NEW_TX`), and pre-launch `core.MainnetLaunched = false` guard.

## [v1.0.10] - 2026-11-10

> **Consensus Hard Fork: Pure Integer `aserti3-2d` Difficulty Adjustment at Block #13,335, 4-Hour Surge Cap & TEDR Boost, Immutable Thread-Safe MiningJob Engine, and 3-Tier P2P Clock Skew Policy.** Schedules the Armax-ASERT-AW difficulty adjustment hard fork at Block `#13,335` on Testnet anchored to Block `#13,334` with emergency block poisoning protection (DA-03) and emergency target inversion guard (DA-04). Introduces a 4-hour surge cap (`MaxASERTBlockInterval = 14400s`, ~15.63x drop per block) and TEDR Boost (`7200s` synthetic solve time, ~3.91x relaxation per emergency block) enabling complete 200x hashrate crash recovery in 3 emergency blocks. Fully hardens miner state isolation via immutable `MiningJob` and a 4-point submission gate across TEDR transitions, isolates clock skew via typed `*core.FutureTimestampError` and a 3-tier P2P scoring policy, fixes orphan target validation using true parent branch context (F-03), and exports `"maxtime"` in `/getblocktemplate`.

#### Added
- **Armax-ASERT-AW Difficulty Adjustment Algorithm (`core/asert.go`, `core/asert_test.go`, `core/network.go`):** Implemented the canonical pure integer `aserti3-2d` algorithm with 16-bit fixed-point fractional cubic approximation polynomial (`195766423245049*frac + 971821376*frac^2 + 5127*frac^3 + 2^47`), integer floor division `FloorDiv`, and half-life $\tau = 3600\text{s}$ (30 blocks). Verified bit-for-bit against all 17 canonical reference test vectors.
- **Surge Cap & TEDR Boost Crash Recovery (`core/asert.go`):** Added 4-hour surge cap (`MaxASERTBlockInterval = 14400s`) on single-block drift injection (~15.63x relaxation cap), bounding post-outage spam to 120 blocks. Added TEDR Boost (`TEDRBoostDriftSeconds = 7200s`), injecting 2 hours of synthetic solve time per emergency block to enable rapid 60x difficulty relaxation across 3 emergency blocks during severe hashrate crashes (e.g. 200x drop).
- **Anti-Poisoning Anchor Resolution & Inversion Guard (`core/asert.go`, `core/target.go`):** Added `ResolveASERTAnchor` anchoring to Block `#13,334` with DA-03 guard walking backward past emergency blocks to select the last legitimate normal target, and DA-04 emergency target inversion guard preventing ASERT normal target from exceeding emergency target under high drift.
- **Immutable `MiningJob` Engine & 4-Point Submission Gate (`core/blockchain.go`, `core/mining_job_test.go`, `miner/miner.go`):** Implemented immutable snapshot struct `MiningJob` per worker thread, eliminating goroutine state tearing. Implemented atomic `JobVersion` rotation across 1,200s TEDR boundary and a strict 4-point submission gate (matching `JobVersion`, valid header target, timestamp within `[Job.Timestamp, MaxTime]`, and meeting PoW target threshold).
- **Typed Clock Skew Error & 3-Tier P2P Policy (`core/timestamp_rules.go`, `node/p2p.go`, `node/fork_push.go`, `node/clock_skew_p2p_test.go`):** Added typed error `*core.FutureTimestampError` with exact `SkewSeconds`. Bypassed negative cache on future timestamp errors so blocks become valid once local clock advances. Added 3-tier P2P scoring (Tier 1 $\le 30\text{s}$: 0 ban score; Tier 2 $31\text{s}-600\text{s}$: strike tracking with penalty only upon 3 strikes in 10 minutes; Tier 3 $> 600\text{s}$: +10 ban score).
- **True Parent-Context Target Validation for Orphans (`core/target.go`, `node/p2p.go`):** Implemented `CalculateExpectedTargetWithParent` to evaluate candidate and orphan expected targets along their actual parent branch history rather than assuming active chain tip context.
- **Dual-Model Difficulty Display & Hashrate Telemetry (`core/target.go`, `node/server.go`, `gui/main.go`, `miner/miner.go`):** Added comprehensive difficulty telemetry exporting both absolute work (`hashes_per_block`, formatted as hashes/solves) and relative difficulty ratio (`difficulty_ratio`, relative to PoW limit) across RPC endpoints (`/stats`, `/getmininginfo`, `/getblocktemplate`), GUI dashboards, and miner logs with dynamic DAA engine labels (`ASERT` vs `LWMA`).
- **P2P Stale Peer Eviction & Sync Hardening (`node/p2p.go`, `node/dht.go`, `node/peer_eviction_sync_test.go`):** Added automated pruning of unresponsive public peers (`MaxPeerInactivityDuration = 2h`, `EvictedPeerCooldown = 2h`). Dead peers are cleanly removed from `triedPeers`, `newPeers`, `peers.json`, and the Kademlia DHT (`RoutingTable.Remove`). `SyncBestPeer` and `RequestChainSync` now skip unreachable and stale peers, preventing dial loops and connection timeouts against dead IPs. `GET_PEERS` filters out stale peers to halt gossip of offline nodes.
- **Lightened Ban Duration (`node/p2p.go`):** Reduced default misbehavior IP ban duration from 24 hours to 12 hours (`DefaultBanDuration = 12 * time.Hour`).
- **Template Expiration Timestamp Export (`node/server.go`, `miner/miner.go`):** Added `"maxtime"` field to `/getblocktemplate` RPC response and added `MaxTime` clamping in `armminer`.

#### Changed
- **Consensus Version Bumping (`core/consensus.go`):** Bumped canonical software version to `"1.0.10"`.
- **Testnet DAA Activation Schedule (`core/network.go`):** Set `ASERTActivationHeight = 13335` on Testnet (`MainnetProfile = -1`, `SoakProfile = -1`, `RegtestProfile = -1`).
- **Miner Target Change Detection (`miner/miner.go`):** Standalone miner poller now detects difficulty/target changes on identical heights without requiring daemon restart.

## [v1.0.9] - 2026-11-10

> **Testnet Anti-Stall Emergency Difficulty Adjustment (TEDR at Block `#13,293`), Zero-Allocation CPU Miner Optimization (`5.45x` Speedup) & Linux GUI Daemon Auto-Start.** Unsticks the public testnet from Block `#13,292` via Model 3 Synthetic Target Normalization when block intervals exceed 20 minutes (1,200s), eliminates per-nonce heap allocations and mutex contention in `armminer` (`0 B/op`, `0 allocs/op`), fixes `armminer -benchmark` to measure realistic `ArmaxHash v2` block headers, and enables automatic embedded background node startup in the Linux/Unix desktop GUI (`armgui`).

#### Added
- **Testnet Anti-Stall Emergency Difficulty Adjustment (`core/network.go`, `core/target.go`, `core/consensus.go`, `node/p2p.go`, `node/server.go`, `core/anti_stall_test.go`):** Implemented `AntiStallActivationHeight = 13293` on `TestnetProfile` (`MainnetProfile = -1`, permanently disabled on Mainnet). When $\Delta t = \text{Timestamp}_i - \text{Timestamp}_{i-1} > 1,200\text{s}$ at height $\ge 13,293$, candidate blocks qualify for `ArmaxHashPowLimitHex` (`Difficulty 3`). Implements Model 3 Synthetic Target Normalization (`maxSolveTime = 720s` and `lastNormalTarget` anchoring) within the 60-block LWMA-1 window so emergency blocks do not contaminate `sumTargets`.
- **Linux/Unix GUI Embedded Daemon Auto-Start (`gui/main_unix.go`, `gui/gui_unix_test.go`):** Added `isLoopbackRPC`, `waitForLocalNodeReady`, and automatic embedded daemon startup (`core.OpenBlockchain(3)` + `go node.StartServerWithConfig(bc, cfg)`) when launching `./armgui` against an offline local loopback RPC endpoint, matching Windows `armgui.exe` single-binary behavior.
- **Canonical Production-Header Benchmarks & Differential Miner Tests (`armaxhash/armaxhash_test.go`, `miner/miner_test.go`):** Added `BenchmarkHashV2CanonicalSingleCore` and `BenchmarkHashV2CanonicalParallel` (284-byte canonical header, 312-byte Stage-1 BLAKE2b preimage), `TestDifferentialOptimizedMinerHashEquivalence`, and before/after `BenchmarkMinerHotLoop_*` benchmarks.

#### Changed
- **Zero-Allocation CPU Miner Hot-Path (`miner/miner.go`):** Replaced per-nonce `Block.HeaderBytes()` (`fmt.Sprintf`), `armaxhash.HashV2` slice allocations, hex string conversions, and `big.Int` parsing with stack-buffered prefix/suffix assembly (`strconv.AppendInt`), in-place BLAKE2b hashing (`computeHeaderDigestBytes`), and direct 32-byte big-endian target comparisons (`hashBytesMeetTarget32`). Reduced Stratum v1 `stateMu.RLock()` frequency from every nonce to once per 256 hashes. Achieves `0 B/op` and `0 allocs/op` per nonce and delivers a **5.45x parallel speedup** (8 threads: `1.13 MH/s` $\to$ `6.16 MH/s`).

#### Fixed
- **Standalone Miner `--benchmark` PoW Algorithm Selection (`miner/miner.go`):** Updated `runMinerBenchmark()` from `Index: 0` (which benchmarked Genesis `SHA-256d`) to a realistic post-fork block height (`Index: 13052`) with canonical 64-hex hashes and Bech32 miner address so `armminer -benchmark` accurately measures `ArmaxHash v2` throughput.

## [v1.0.8] - 2026-11-07

> **Desktop GUI Authentication, First-Time Onboarding & Peer Privacy Hardening.** Resolves Linux/Unix Desktop GUI session authentication failure on wallet creation, implements automated first-time wallet setup and mnemonic restore dialogs when no keystore exists, protects residential peer privacy by filtering ephemeral client ports, and fixes snapshot script flag precedence.

#### Added
- **First-Time Wallet Onboarding Wizard (`gui/main_unix.go`):** Added `#noWalletCard` overview alert and automatic `#setupWalletModal` modal dialog prompting first-time users to create an encrypted keystore (minimum 12-character passphrase) or import an existing 24-word BIP-39 mnemonic phrase (`#restoreWalletModal`).
- **Transparent GUI Session Auth Injection (`gui/main_unix.go`):** Injected active session security token into Web UI HTML (`window.GUI_SESSION_TOKEN = "{{SESSION_TOKEN}}"`) and issued `HttpOnly`, `SameSite=Strict`, `Path=/` session cookie (`armax_gui_token`). Client-side JavaScript automatically attaches `X-Armx-GUI-Token` to all API fetch requests.
- **P2P Peer Privacy Filter (`gui/main.go`, `gui/main_unix.go`):** Added `isSafeP2PDisplayPeer` and `filterSafePeersJSON` helper functions. Restricts displayed peers in active peer lists, `/peers` diagnostics, and `getpeerinfo` CLI outputs to DNS seeds, domain names, and public IPs listening on open P2P ports (`19335`/`19334`), masking home nodes on ephemeral client sockets.
- **Unit Test Coverage for Peer Filtering & Unix GUI (`gui/gui_test.go`, `gui/gui_unix_test.go`):** Added comprehensive test suites verifying ephemeral port filtering, DNS seed preservation, session token validation, and first-time wallet setup flow.

#### Fixed
- **Linux GUI Wallet Creation 401 Unauthorized Error (`gui/main_unix.go`):** Fixed authentication failure where `/api/wallet/create` was rejected with `{"error":"Unauthorized: Invalid or missing GUI session token"}` due to missing client-side credential injection.
- **Undefined Active Address State (`gui/main_unix.go`):** Handled missing keystore state in `/api/wallet/info` (`"address": "", "initialized": false`), preventing DOM elements from evaluating to `undefined`.
- **Public Snapshot Tooling Precedence (`scripts/make_public_snapshot.ps1`, `scripts/make_public_snapshot.sh`):** Prioritized `-SkipGitleaks` / `--skip-gitleaks` checks ahead of local `gitleaks` executable detection, ensuring test runs and automated snapshot tools bypass synthetic test fixtures cleanly.

## [v1.0.7] - 2026-11-05

> **Consensus fork at testnet block 20,000.** All nodes and miners must upgrade to v1.0.7 before the tip reaches 20,000. From that height, a block timestamp may be at most **10 minutes (600 seconds)** ahead of the validating node's clock (previously 2 hours / 7,200 seconds). Below 20,000, the 2-hour rule is unchanged, so existing blocks stay valid. Mainnet, soak, and regtest profiles keep the 2-hour rule (activation height `-1`). All consensus invariants (PoW schedule, 120s block target, LWMA-1 $N=60$, halving schedule, and 126,000,000 ARMX supply cap) remain strictly preserved.

#### Added
- **Future-Timestamp Consensus Fork (`core/timestamp_rules.go`, `core/network.go`):** Implemented `FutureTimestampLimitActivationHeight` (Testnet block 20,000) and 600-second future-limit validation via `validateFutureTimestamp` across both block validation paths. Wall-clock validation is skipped during historical replay.
- **Miner Clock Skew Defense & Safety Pausing (`miner/miner.go`):** Added automatic local clock alignment against node template time when clock leads by > 60 seconds (`ClockSkewWarnSeconds`), with rate-limited warnings. Added `futureLimitWait` logic to pause hashing up to 30s when candidate blocks risk exceeding future limits.
- **NAT Chain Synchronization via `PUSH_BLOCKS` (`node/fork_push.go`):** Enables nodes operating behind non-dialable NAT or firewalls to push competitor branch blocks directly to public peers over existing outbound connections.
- **Multi-Chunk Push Staging Session Buffer (`node/fork_push.go`, `HIGH-07`):** Implemented `pushBufferSession` (30-second TTL) per peer to accumulate sequential partial chunks of competitor branches up to `MaxPushBlocks = 1000` until cumulative chainwork exceeds the local tip before triggering reorg execution.
- **Negotiated Wire DEFLATE Compression (`node/p2p_compress.go`, `node/p2p_sync.go`):** Added optional per-request DEFLATE compression in `GET_BLOCK_RANGE` requests (`accept: ["deflate"]`) and responses (`enc: "deflate"`, base64 `z`). Governed by a 32 MB inflation safety cap and minimum 10% bandwidth savings threshold. Can be disabled via `ARMX_P2P_COMPRESSION=0`.
- **Persistent Ban Storage (`node/ban_store.go`):** Saves active peer bans to `<dataDir>/<network>/bans.json` with TTL timestamps, surviving node restarts.
- **Pinned Seed Certificate SPKI Fingerprints (`node/seed_pins.go`):** Added optional `seed_fingerprints` configuration map (`host:port` -> 64-hex SHA-256 SPKI fingerprint) to reject seed connections that do not match pinned cryptographic public keys.
- **Optional BoltDB Record Compression (`core/store_codec.go`, `core/store_rewrite.go`):** DEFLATE compression for block, undo, and snapshot database records (config `store_compression`, flag `-store-compression`, env `ARMX_STORE_COMPRESSION=1`). Includes offline conversion utility `-store-rewrite plain|compressed`. Default is disabled.
- **Interactive Masked Mnemonic Input (`cli/armwallet/main.go`, `HIGH-06`):** Added `-restore-interactive` flag utilizing `golang.org/x/term` masked password input with standard input fallback for automation.
- **Explorer Database Compaction (`armax_explorer/internal/storage/storage.go`):** Added `Storage.Compact()` performing WAL checkpointing and conditional `VACUUM` when >= 20% of SQLite pages are free.
- **Accepted Block Telemetry:** Added `ahead: Ns` field to accepted block log output for operator visibility into forward-stamped blocks.

#### Fixed
- **Incremental Persistence Performance (`core/storage.go`, `core/store.go`):** Replaced whole-chain rewrites in `ResolveFork` with `saveToFileFrom(ancestorHeight)`, eliminating the O(N²) disk persistence bottleneck during sync.
- **Circulating Supply Parity on Disk Replay and Reorgs (`core/storage.go`, `core/blockchain.go`, `core/consensus.go`, `HIGH-04`):** Replaced static theoretical subsidy accumulation with `BlockMintedSubsidy` (`coinbase.Amount - totalFees`) across `loadBlockchainFromPath`, `RebuildState`, `ValidateAndAddBlock`, and `ResolveFork`, ensuring identical mathematical supply calculation between live nodes and restarted nodes even when miners underclaim subsidies.
- **Data Race on `undoHistory` Reorg Map (`core/blockchain.go`, `core/store.go`, `core/consensus.go`, `core/storage.go`, `HIGH-01`):** Added dedicated `undoLock sync.RWMutex` to `core.Blockchain` and implemented deep-copy cloning (`cloneBlockUndoRecord()`), eliminating Go runtime `concurrent map read and map write` panics during concurrent block validation and fork resolution.
- **`PUSH_BLOCKS` DEFLATE Payload Decompression (`node/p2p.go`, `HIGH-08`):** Added payload expansion to unpack compressed block batches in `PUSH_BLOCKS` before forwarding to `handlePushedBlocks`.
- **IBD Cryptographic Hash Continuity & Ban Scoring (`node/p2p.go`, `HIGH-09`):** Added `PrevHash == Blocks[i-1].Hash` checks during initial block download chunk processing; applies immediate 50-point ban scoring and records peer failures upon receiving non-contiguous segments.
- **Inbound Handshake Slowloris Defense (`node/p2p.go`):** Requires unauthenticated inbound connections to deliver their first valid P2P message within 5 seconds (`InboundHandshakeTimeout`).
- **Stratum Infinite/NaN Difficulty Arithmetic Guard (`miner/miner.go`, `HIGH-05`):** Guarded `set_difficulty` RPC against non-finite float inputs before integer conversion, preventing thread crashes.
- **`X-Mine-Key` Priority Auth & False IP Lockout Prevention (`node/server.go`, `HIGH-10`):** Checks `X-Mine-Key` prior to falling back to HTTP Basic Auth and records authentication success to prevent legitimate miners from being banned by the IP lockout tracker.
- **Local Bridge Deployment Fixtures (`contracts/scripts/deploy-local.cjs`, `CRIT-04`):** Updated constructor parameters for `WrappedArmaxcoin.sol` from 4 arguments to 6 arguments, restoring clean local EVM testing.

#### Security
- **Local Web GUI Authentication & Host Validation (`gui/main_unix.go`, `CRIT-01`):** Added loopback `Host` header enforcement (`127.0.0.1`, `localhost`, `::1`), generated random 32-byte hexadecimal session tokens (`X-Armx-GUI-Token`) saved to a 0600 `.session` file, and mandated wallet passphrase verification on `/api/send` to prevent DNS rebinding and cross-origin wallet draining.
- **P2P Node Identity SPKI Fingerprint Alignment (`node/p2p_crypto.go`, `CRIT-02`):** Changed `InitNodeIdentity` fingerprint computation to SHA-256 hash `RawSubjectPublicKeyInfo` (SPKI) instead of the whole X.509 certificate, ensuring alignment with `seed_pins.go` pinning format.
- **Immutable Consensus Height Overrides (`core/network.go`, `HIGH-02`):** Restricted `ARMX_ARMAXHASH_HEIGHT` and `ARMX_ARMAXHASH_V2_HEIGHT` environment variable overrides strictly to `regtest`. Overrides are completely ignored on `mainnet` and `testnet`.
- **Bounded Core Address-to-Hex Cache (`core/address.go`, `HIGH-03`):** Replaced unbounded `sync.Map` with a 10,000-entry capacity-capped, mutex-protected cache with 20% eviction to eliminate heap exhaustion risks under address flooding.
- **Bridge Multisig Key Custody Separation (`bridge/evm_multisig_writer.go`, `HIGH-11`):** Designed `RemoteValidatorClient` and `MultisigAggregator` interfaces for threshold attestation collection across separate validator hosts; documented that `LocalEVMWriter` is strictly a local test harness.

#### Compatibility & Upgrade Notices
- **Storage Downgrade Warning:** Compressed BoltDB records are **not readable by v1.0.6**. Before downgrading a v1.0.7 node to v1.0.6, operators must stop the daemon, back up `blockchain.db`, and run `./armcoind -network testnet -store-rewrite plain`.
- **Wire Compatibility:** Older v1.0.6 nodes ignore the new `PUSH_BLOCKS` message and `accept: ["deflate"]` field, answering with uncompressed block ranges. However, after block 20,000, un-upgraded v1.0.6 nodes will accept blocks that v1.0.7 nodes reject if timestamps exceed 10 minutes, causing a network fork. All testnet operators must upgrade before height 20,000.

## [v1.0.6] - 2026-10-31

> **Release Status:** Official Release (Tagged: `v1.0.6`).
> Core node test suites, race detection, and binary compilations are validated under local CI pipelines. Maintenance release for active Testnet; no hard fork, no soft fork, no consensus alterations. Existing genesis, PoW, chainwork, and block timestamps remain unchanged.

### Added
- **Additive RPC Response Headers & Telemetry:**
  - Added additive `X-Network-ID` HTTP response header to mining endpoints (`/getmininginfo`, `/getblocktemplate`).
  - Added `peers_seeds` and `peers_candidates` telemetry fields to `/stats` and `/status` RPC endpoints.
  - Added `/peers?filter=active` query parameter to return strictly active verified P2P sessions.
- **Node Diagnostic Subsystem:**
  - Added node diagnostic CLI flags: `-getblockchaininfo`, `-getnetworkinfo`, `-getpeerinfo`, `-getmempoolinfo`, and `-checkhealth`.

### Fixed
- **Daemon Graceful Shutdown & Fail-Closed BoltDB Safety (`node/server.go`):** Implemented exported `ShutdownServerSafely(server, peerServer, limiter, bc, timeout)` which terminates HTTP listeners, P2P network cycles, and rate limiters. If HTTP shutdown times out or fails, BoltDB close/flush is explicitly ABORTED (fail-closed), guaranteeing that in-flight HTTP handlers cannot access a closed BoltDB instance or cause panics and corruption.
- **Background Goroutine Lifecycle in IP Rate Limiter (`node/server.go`):** Added `stopChan chan struct{}`, `doneChan chan struct{}`, `stopOnce sync.Once`, and `Close()` method to `IPRateLimiter`. `Close()` blocks on `doneChan`, guaranteeing that the background cleanup goroutine has completely terminated before `Close()` returns.
- **Concurrent Serialized Size Cache & Invalidation (`core/block.go`, `core/transaction.go`):** Converted `cachedSize` to `int32` synchronized with atomic load/store operations (`atomic.LoadInt32`, `atomic.StoreInt32`). Added `InvalidateCache()` on `Block` and `Transaction` and integrated cache clearing into `tx.Sign()`. Eliminates data race detected by `go test -race` during concurrent mempool admission, RPC queries, and P2P block validation.
- **P2P Heartbeat Session Pointer Identity (`node/p2p.go`):** In `startPeerSessionHeartbeat()`, captured exact session instance pointer `targetSess` into the heartbeat goroutine and passed it directly to `p.dropOutboundSession(targetAddr, targetSess)`, preventing dead session teardown from erroneously dropping replacement sessions registered under the same address.
- **P2P Outbound Work Admission & NAT Node Relay (`node/p2p.go`):** Added `registerOutboundWork() (done func(), admitted bool)` synchronized under `lifecycleLock.RLock()` to track outbound broadcasts and relays on the active cycle's `WaitGroup` while running, and reject work immediately once the server is stopping or stopped. Nodes without an active inbound listener cycle (`activeCycle == nil`, e.g. behind NAT or client nodes) safely admit work without panicking, enabling reliable block broadcast and transaction relay.
- **RPC Auth Tracker Memory Bounds & Prioritized Lockout Eviction (`node/auth.go`):** Added timestamp tracking (`lastFail time.Time`) and a 3-pass prioritized eviction policy: expired entries first, non-locked failure records (1-4 attempts) second (preserving actively failing IP), and an emergency cap at 5,000 entries. Strictly protects active unexpired lockouts from being flushed by high-volume IP flood scans while bounding memory usage.
- **P2P Dashboard & Seed Telemetry Deduplication (`node/p2p.go`, `node/server.go`, `gui/main.go`, `gui/main_unix.go`):** Fixed double-counting where configured DNS seeds and their resolved physical IPs were stored and displayed as separate entries. Added endpoint normalization (`seedHostToIPs`, `seedIPToHosts`), active verified session tracking (`activeInboundConns`, `GetPeersActive()`), and differentiated endpoints in `/stats`, `/status`, and `/peers?filter=active`.
- **P2P Endpoint IPv6 Normalization (`node/p2p.go`):** Preserved IPv6 bracket notation `[::1]:port` in `normalizePeerEndpoint` to prevent incorrect port stripping and collision with IPv4 loopback `127.0.0.1:port`.
- **Peer Store Migration Non-Destructive Invariant (`node/p2p.go`):** Migrated legacy peer store `<dataDir>/peers.json` into network-isolated `<dataDir>/<network>/peers.json` non-destructively with `0600` permissions. The legacy file is left intact and unmodified for safe downgrade compatibility.
- **Fail-Closed Peer Store Corruption Handling (`node/p2p.go`):** If a peer store file is corrupted or schema-invalid, it is preserved at `<path>.corrupt` (with timestamped forensic fallback), TOFU auto-pinning is disabled, and `savePeers()` aborts to prevent overwriting disk state.
- **Miner RPC Auth Cookie Path Resolution (`miner/miner.go`):** Updated `cookieCandidates` to query `node.GetRPCAuthCookiePath()` first, supporting both isolated `<dataDir>/<network>/armax.cookie` and legacy working directory locations.
- **Genesis Merkle Root Calculation Isolation (`core/genesis.go`):** Explicitly specified network profiles for Regtest and Soak genesis Merkle roots (`CalculateMerkleRootForNetwork`), preventing global network state mutation during parallel unit tests from altering consensus genesis identities.
- **GUI Pre-Sign Bounds Validation & Error Formatting (`gui/main.go`, `gui/gui_test.go`):** Added pre-sign validation bounds check in `queryNonceAndSignGUITransaction` rejecting non-positive amounts, out-of-bounds fees, or sums exceeding `MaxSupply` before contacting RPC or signing. Decoupled internal Go error string from UI modal alerts, returning lowercase `errors.New("transaction amount or fee exceeds permitted bounds")` per Go ST1005 convention.

### Security
- **Post-Quantum Cryptographic Integrity Audit (`core/pqsig/pqsig.go`, `core/transaction.go`):** Audited transaction signature and validation pipeline. Confirmed 100% adherence to NIST FIPS 204 (ML-DSA-65), SigAlg identifier `0x01` (`SigAlgMLDSA65`), Context `ARMX-TX-V1`. Confirmed zero ECDSA exists in transaction signing or validation logic.
- **TOFU Pinning Fail-Closed Protection:** Peer store corruption triggers immediate fail-closed state, disabling unpinned trust-on-first-use adoption.

### Tests
- **Test Hooks & Concurrency Validation (`core/testhooks.go`):** Added `SetTxCachedSizeForTesting` and deferred mainnet network unlocking in `LockNetworkForTesting()`.
- **Miner Flow In-Process Test Suite (`node/miner_compat_test.go`):** Added automated regression tests verifying mining info, block template structure, `X-Mine-Key`, and Basic auth flow.
- **P2P Exchange & Verification Suites (`node/p2p_block_exchange_test.go`, `node/p2p_peer_validation_test.go`):** Added in-depth validation of chunked block exchange, chainwork reorganization, and loopback address boundary checks.
- **Cross-Chain Bridge & EVM Contracts:** Baseline evidence records a 100% pass rate for local EVM smart contract tests (`npm test` in `contracts/`, 11/11 tests recorded passed) and Stage P3-A Go multisig relayer offline unit tests (7/7 suites passed). Full Go bridge package execution (`go test ./bridge`) is blocked by legacy fixture subprocess failures (`TestLocalGoRelayerE2E` and `TestSignedEVMWriter*`) caused by a 4-argument deployment fixture against the 6-argument `WrappedArmaxcoin` Revision 6.1.1 constructor and obsolete role checks. Full end-to-end bridge test suite re-execution has not been independently run with attached logs, and bridge publication readiness is tracked independently from Core Node v1.0.6.

### Documentation
- Consolidated and audited technical documentation across `README.md`, `CHANGELOG.md`, `WHITEPAPER.md`, `docs/CONSENSUS_AND_NETWORK.md`, `docs/NODE_OPERATIONS.md`, `docs/MINING_GUIDE.md`, and `docs/releases/v1.0.6.md`.

### Known Issues & Compatibility Notes
- **Live Mixed-Version Operation:** P2P wire framing remains backward-compatible between v1.0.5 and v1.0.6 nodes. Upgrading operators are advised to follow standard rolling restart procedures.
- **Mining Daemon Architecture:** The core daemon (`armcoind`) does not host a Stratum server; it provides HTTP RPC block templates. `armminer` includes a Stratum v1 TCP client for external pools, but pool infrastructure is operated independently.
- **Windows Test Suite I/O Cadence:** The full `node` test suite under Windows may require ~250 seconds due to bbolt database creation and teardown overhead under local antivirus filesystem hooks; full execution of this suite has not been independently re-run or verified with logs in this review cycle.

## [v1.0.5] - 2026-10-27

> **Note:** `v1.0.2` was never released or tagged. The release sequence is `v1.0.0`, `v1.0.1`, `v1.0.3`, `v1.0.4`, `v1.0.5`.
> Release v1.0.5 tagged with artifact checksums and verification notes.

### Version
- Bumped the protocol/software version to `1.0.5` (`core/consensus.go`, GUI footer, Windows manifest, `scripts/build-release.ps1`). `scripts/verify-release.sh` now takes the expected version as an optional second argument (default `v1.0.5`) and strips the surrounding quotes from the printed recovery phrase, which previously made its mnemonic-restore step fail.
- **HARD FORK at block 8,000 (testnet): all nodes and miners MUST upgrade to v1.0.5 before the tip reaches 8,000.** Implements C1 (block timestamp must exceed the median of the last 55 blocks, MTP-55) and C2 (timestamp must not be earlier than the parent). Below height 8,000 the legacy MTP-11 rule applies, so existing testnet blocks stay valid and sync from genesis is unchanged. The activation height must not be changed once the tip has passed it. Genesis, NetworkID, and hashing are unchanged. Miner and `/getblocktemplate` now use max(now, minimum valid timestamp). C3–C5 remain design-only; C4 stays at 25,000 and C5 is local policy.

### Fixed
- **P2P block synchronization past block #4000 (IEEE-754 float64 precision loss).** Fixed `node/p2p_sync.go` and `node/p2p.go` where 64-bit integer nonces exceeding 2^53 suffered precision loss when deserialized into generic `interface{}` payloads, causing `calculated hash mismatch` errors on candidate blocks. Added custom `UnmarshalJSON` preserving raw JSON bytes via `json.RawMessage`.
- **Stratum v1 TCP Pool Client (`armminer`).** Implemented native Stratum v1 protocol client (`stratum+tcp://`) supporting difficulty target negotiation, per-thread nonce partitioning, clean job handling, and multi-endpoint failover.
- **Windows Defender false positive mitigation.** Stripped symbol tables and debug paths (`-trimpath -ldflags="-s -w -buildid="`) across all Windows PE executables to eliminate machine learning heuristic flags (`Bearfoos.A!ml`).
- **Node never rejoined after a connectivity loss.** After an outage of ~45 s every peer (including the configured seeds) was evicted from the address book after 3 failed sync rounds and marked unreachable for 15 minutes; seeds were only read at startup, so the node stayed isolated and could mine a private branch until restarted. Now: seeds are never evicted and are re-dialed (DNS re-resolved) every ~60 s and immediately whenever the address book is empty; if every peer fails in the same round (local link down) no peer is penalized.
- Seed re-resolution runs silently; only the startup resolve prints `[DNS Seed]` lines, so `armcoind.log` is no longer flooded every minute.
- A node on a stale branch more than `MaxReorganizationDepth` (720) blocks deep now logs an explicit error (rate-limited) telling the operator to restart with `-resync`, instead of silently refusing.
- **Unix/macOS Web GUI wallet persistence (`gui/main_unix.go`).** Removed silent unencrypted session wallet fallback (`EncryptAndSaveKeystore` with empty passphrase), added `/api/wallet/create` with passphrase validation and 24-word recovery phrase display, implemented `executeCreateWallet()` and `executeRestoreWallet()` in the Web UI, and aligned `wallet.json`/`addressbook.json` path resolution and CLI flags with the Windows GUI.
- **`armwallet -rescan` history parsing.** Fixed `rescanWallet` to unmarshal the `[]TxRecord` JSON array returned by `/history` (with legacy object fallback).
- **RPC mining endpoints & standalone miner.** `/getmininginfo` now reports `"armaxhash-v2"` when active and includes `"generate"`; `/getblocktemplate` filters candidate mempool transactions through `SelectCandidateTransactionsLocked` state/nonce overlay simulation and includes `"mintime"`; `armminer` clamps candidate timestamps to `mintime` and advances timestamps during long mining rounds.
- **`IsChainValid()` full consensus verification.** Extended `IsChainValid` (`armcoind -verifychain`) to verify block/tx size limits, miner-coinbase address matching (`[C-26]`), duplicate transactions (`[C-18]`), MTP-11/MTP-55 timestamp rules (`validateBlockTimestampRules`), checkpoints, and full state/signature execution from genesis.
- **Release verification script (`scripts/verify-release.ps1`).** Updated version check to `v1.0.5` and stats supply field to `circulating_supply`.

### Security
- Pinned `toolchain go1.27.3` in `go.mod` to remediate `GO-2026-6809` (`crypto/x509`) reported by `govulncheck`.

### Changed
- Added `core.OpenBlockchain` and `node.RunServerWithConfig`, which return errors instead of panicking. `armcoind` and the GUI now exit with a clear message on database or startup failures. `core.NewBlockchain` and `node.StartServerWithConfig` keep their panicking behavior for existing callers and tests.
- Clarified why the P2P client TLS config skips chain verification (peer authentication is done by TOFU pinning).
- `go mod tidy` now lists direct imports as direct requirements.
- Documentation: Go 1.27.3+ guidance, mainnet-readiness gate status table, and cross-references between overlapping testnet/release guides.
- Testnet display ticker is now `tARMX` in the daemon, miner, and GUI banners and messages (via `core.ActiveTicker()`). The ticker change itself is display-only: NetworkID, genesis, hashing, and serialization are unchanged, so existing testnet blocks remain valid (the separate C1/C2 timestamp hard fork is described under Version). `ARMX` remains the mainnet ticker.
- The miner's fee line in the daemon self-test now shows base units (`Armoids`) instead of `ARMX`, because the value is in Armoids.

### CLI
- `armwallet` commands exit non-zero (1) on errors; previously failures printed `[-]` and exited 0.
- `armsend -json` prints fatal errors as `{"status":"error","error":"..."}` on stdout.
- Deprecation and note warnings (`[!]`) go to stderr, so stdout stays clean for scripts. Progress lines use `[~]` consistently.
- Legacy aliases still work but print a deprecation notice naming the replacement (`armwallet`: `-newaddress`, `-getbalance`, `-getmempool`, `-getmempoolinfo`, `-wallet`; `armsend`: `-amount-armx`, `-getmempoolinfo`, `-file`).
- `-h` and `--help` show grouped usage, environment variables, and examples, and exit 0.

### Tests
- Added in-process tests for the miner RPC helpers (`fetchBlockTemplate`, `submitSolvedBlock`), `armwallet` balance rendering, and `RunServerWithConfig` error handling.

## [v1.0.4] - 2026-10-27

### Added
- **Structured Categorized Logging Subsystem (`core/logger.go`):**
  - Implemented categorized logging (`net`, `sync`, `mempool`, `validation`, `rpc`, `miner`) with configurable log levels (`DEBUG`, `INFO`, `WARN`, `ERROR`).
  - Added rolling `debug.log` persistence with automatic size-based rotation and file-backed error diagnostic capture.
- **Node CLI Diagnostic Suite:**
  - Added CLI diagnostic flags to the daemon binary: `-getblockchaininfo`, `-getnetworkinfo`, `-getpeerinfo`, `-getmempoolinfo`, and `-checkhealth`.
  - Supports live RPC query with offline database fallback inspection when the daemon process is stopped.

### Fixed
- **Transaction Pre-Validation Before Signature Cache Insertion:**
  - Hardened `core/transaction.go` to strictly validate transaction fields (amounts, nonces, addresses, and bounds) prior to querying or writing to the signature verification cache, preventing cache poisoning vectors.
- **Competing Fork Discovery & Automatic Fork Recovery (`core/consensus.go`, `node/p2p.go`):**
  - Resolved chain stalling when competing fork blocks are received at equal or lower heights by triggering automated fork synchronization and reorganization evaluations.
- **P2P Rate-Limiter Tuning for Continuous IBD:**
  - Stabilized peer connection throughput under heavy network synchronization, ensuring reliable Initial Block Download without false-positive peer throttling.

### Changed
- **Documentation Parity & Accuracy Alignment:**
  - Aligned all documentation across `README.md`, `WHITEPAPER.md`, `docs/CONSENSUS_AND_NETWORK.md`, `docs/MINING_GUIDE.md`, and `docs/security/consensus-proposals.md` to reflect active v1.0.4 specifications and consensus proposal statuses.

---

## [v1.0.3] - 2026-10-24

### Added
- **ArmaxHash v2 Stream-Fast PoW Consensus (Hard Fork at Block #2500):**
  - Activated high-efficiency two-stage Chained BLAKE2b Proof-of-Work:
    - Stage 1: `D1 = BLAKE2b-512("ARMX-POW-V2\0" || 0x02 || byte(len(NetworkID)) || NetworkID || Header)`
    - Stage 2: `BlockHash = BLAKE2b-256(D1)`
  - The fixed-header `HashV2` benchmark reports 0 allocations/op. This does not establish zero allocations or a fixed verification time for the full block/miner path.
  - 100% backward verification compatibility preserving historical block eras (Blocks 0..519 on Double-SHA256, Blocks 520..2499 on ArmaxHash v1 Argon2id).
- **Consensus Improvement Proposals (C1-C5):**
  - Published formal consensus enhancement specifications (`docs/security/consensus-proposals.md`) addressing reorg finality boundaries, timestamp clamping, and mempool DoS mitigation.

### Fixed
- **Storage Replay Future Wall-Clock Check [T13]:** Bypassed future drift wall-clock check during historical storage replay and node re-indexing so valid past blocks are never rejected during initial block download.
- **Bitcoin/Litecoin Standard Token-Bucket Rate Limiter & Continuous IBD Sync:** Replaced rigid 5-req/min rolling window for `GET_BLOCK_RANGE` and `GET_FORKPOINT` with a token-bucket rate limiter (Burst: 120 chunks / 30,000 blocks, Refill: 20 chunks/s), eliminated false-positive ban score penalization during block history synchronization, and enabled pipelined continuous Initial Block Download with automatic multi-peer failover.
- **Production Database Fail-Fast Guard [T12]:** Prevented silent fallback to in-memory database on database open failures; node terminates immediately to protect against state loss.
- **Keystore Overwrite Protection & Auto-Backup [T15]:** Hardened CLI (`armwallet`) and GUI against accidental keystore overwrites by automatically creating timestamped `.bak` files when new keys are generated.
- **HTTP RPC Error Schema Standardization:** Standardized `writeJSONError` across node endpoints to consistently return `error`, `message`, and `status` fields for robust GUI, mobile, and explorer client interoperability.

### Changed
- **Mining Profile Transparency:** Refined documentation and whitepaper to remove unprovable "ASIC-resistant" marketing claims in favor of accurate, scientifically sound "accessible commodity CPU mining profile".
- **Documentation Alignment:** Synchronized documentation across all guides to reflect active ArmaxHash v2 consensus while maintaining full historical records of v1.

---

## [v1.0.1] - 2026-10-23

### Added
- **BIP-35 Mempool Synchronization Protocol:** Implemented P2P `GET_MEMPOOL` command and `MEMPOOL_RESPONSE` handler allowing nodes, newly connected peers, and miners to instantly synchronize unconfirmed transactions upon connection.
- **NAT & Private Subnet Outbound Sync:** Supported outbound synchronization for nodes operating behind NAT or dynamic IPs without public listening ports, enabling full block/mempool catch-up and block submission over established outbound TCP sessions.
- **Periodic Mempool Rebroadcast:** Added background worker loop periodically broadcasting local mempool transactions to active peers to prevent transaction starvation.
- **Rate-Limiting & Memory Guards:** Bounded `GET_MEMPOOL` requests per peer (10 requests/minute) and enforced size limits (max 1,000 transactions per response) to eliminate mempool flooding amplification vectors.

### Fixed
- **Mempool Transaction Propagation:** Resolved transaction isolation where unmined transactions submitted to non-mining daemons were not relayed to miners that joined the network later.
- **Unit Test Coinbase Maturity:** Fixed test mocks in P2P sync suites to explicitly account for coinbase maturity constraints during mock generation.

---

## [v1.0.0] - 2026-10-22

### Added
- **Post-Quantum Cryptography:** Full implementation and consensus enforcement of NIST FIPS 204 ML-DSA-65 digital signatures for all transactions and addresses via Go standard library `crypto/mldsa`.
- **ArmaxHash v1 Proof-of-Work:** Testnet blocks from height 520 use a network/header-derived BLAKE2b-512 prehash, Argon2id (2048 KiB, $t=2$, $p=1$), and BLAKE2b-256 finalization (see `docs/CONSENSUS_AND_NETWORK.md`).
- **Dynamic Difficulty Retargeting:** Real-time Linear Weighted Moving Average (LWMA-1) algorithm with $N=60$ sliding window and 120-second target block time.
- **P2P Transport Security:** Mandatory TLS 1.3 encryption across all peer-to-peer gossip connections with Trust On First Use (TOFU) certificate fingerprint pinning in `peers.json`.
- **Concurrency & Concurrency Hardening:** Lockless chainwork queries (`GetTotalChainworkUnsafe`), deadlock elimination in P2P sync loops, and batch commit optimizations during initial block download.
- **Multi-Node Chaos Testing:** Automated 5-node network soak and chaos test suite (`TestSoak_FiveNodesChaos`) validating network partition healing, reorg resolution, and ML-DSA-65 transaction throughput.
- **Cross-Platform Tooling:**
  - `armcoind`: Core node daemon and P2P validator.
  - `armminer`: Multi-threaded CPU mining engine with thread auto-tuning.
  - `armwallet`: CLI wallet supporting 24-word BIP-39 recovery mnemonics and Argon2id encrypted keystores.
  - `armsend`: Lightweight offline client transaction generator and sender.
  - `armgui`: Windows 64-bit desktop graphical wallet with embedded manifest and icons.
- **Open Testnet Documentation:** Complete English documentation suite including Testnet Guide, Mining Guide, Node Operations Guide, Consensus Specifications, Contributor Recognition, and Release Checklists.

### Changed
- **Repository Migration:** Standardized canonical project repository and module path to `github.com/acxxcxx/armax-coin`.
- **RPC Daemon Security:** Enforced strict loopback binding (`127.0.0.1:19333` on testnet) and ephemeral cookie authentication (`armax.cookie`).
- **Release Automation:** Hardened GitHub Actions release workflow with strict SemVer enforcement, automated test gates, `gitleaks` secret audits, and reproducible stripped cross-compilation.

### Deprecated
- Legacy SHA-256d mining on testnet deprecated from block #520 in favor of ArmaxHash.

### Security
- Eliminated all default passphrases and development credentials.
- Bounded maximum reorganization depth (`MaxReorganizationDepth = 720` blocks) to prevent deep historical 51% reorganization attacks.
- Implemented automated repository hygiene tests (`TestNoPersonalDataInTree`) guaranteeing zero personal file paths, emails, or credentials in tracked git trees.
