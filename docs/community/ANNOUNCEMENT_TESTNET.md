[center]
[size=24pt][b]ARMAXCOIN TESTNET (tARMX)[/b][/size]
[size=14pt][b]Proof-of-Work Layer-1 Blockchain with Post-Quantum Signatures (NIST FIPS 204, ML-DSA-65)[/b][/size]
[size=12pt][b]Experimental Public Open Testnet Release Announcement (v1.0.15)[/b][/size]
[/center]

[hr]

[b]Release Highlights & Active Consensus Milestones (v1.0.15 / v1.0.14 / v1.0.13 / v1.0.12 / v1.0.11 / v1.0.10 / v1.0.9):[/b]
[list]
[*] [b]v1.0.15 P2P/Sync/RPC Hardening, Core Validation, ArmaxHash v2 Midstate & Wallet/Miner Security:[/b] Hardens P2P JSON/inflate bounds, block intake, sync failover, TOFU pin retention, lifecycle locks, TLS 1.3 and loopback-only RPC cookies; adds fork header pre-validation, stored undo persistence, locked balance/nonce reads, [tt]BigIntToTarget[/tt] guards, BLAKE2b-512 midstate in [tt]V2JobHasher[/tt], Stratum credential isolation, post-auth worker gating, canonical 64-hex targets and wrapped nonces below [tt]2^52[/tt], BIP-39 [tt]crypto/pbkdf2[/tt] with zeroization, multi-wallet/multisig/[tt]armwallet[/tt]/[tt]armsend[/tt]/[tt]armreconcile[/tt]/[tt]armgui[/tt] security, and strict Authenticode/GPG/hygiene release gates. Published on GitHub as [b]Latest[/b]; this does not launch Mainnet.
[*] [b]v1.0.14 Node Reliability, P2P/TLS/RPC Hardening, Storage Size Reduction & Keystore v2:[/b] Fixes two node deadlocks (chain read-lock re-entry, ban/whitelist locks), makes shutdown wait for every sync and push worker, bounds [tt]PUSH_BLOCKS[/tt] staging and lets fork sync batches grow until they outweigh the local chain, sends RPC credentials only over [tt]https://[/tt] or loopback, checks inbound TLS identities against pins, prunes old undo records with an offline [tt]-store-compact[/tt] command and compression on by default, introduces keystore format version 2 with authenticated metadata, shows the network badge in every send confirmation, displays difficulty as expected hashes per block, and pins ArmaxHash with known-answer vectors checked by an independent Python reference on four platforms. First release published on GitHub as [b]Latest[/b]; this does not launch Mainnet.
[*] [b]v1.0.13 P2P DoS & Slot Isolation, Consensus/Storage Integrity & Security Hardening:[/b] Enforces separate [tt]38[/tt] inbound / [tt]12[/tt] outbound P2P slot limits with non-seed LRU eviction, [tt]8 MiB[/tt] packet / [tt]32 MiB[/tt] large-frame lease budgets, strict per-[tt]SeedHost[/tt] TLS pin matching, fail-closed [tt]p2ptls.pem[/tt] & TLS 1.3 SPKI validation, unified 3-tier clock-skew parity, full pre-snapshot block & per-account snapshot verification, ML-DSA-65 key/seed zeroization, atomic [tt]0600[/tt] wallet/GUI/miner hardening, and reproducible build flags—while preserving [b]100% rolling compatibility[/b] with [tt]v1.0.10[/tt]–[tt]v1.0.12[/tt] on [tt]ARMX-TESTNET-1[/tt].
[*] [b]v1.0.12 Desktop Wallet GUI v2 ("Waiting for Sync"), Sync Gate, Multi-Thread CPU Optimization & Go 1.27.4:[/b] Delivers a standalone pure-Go Windows WebView2 window ([tt]armgui.exe[/tt]) with [b]Minimize-to-System-Tray[/b], Dark & Light [tt]armax_explorer[/tt] themes, 1-click embedded daemon auto-start, Multi-Wallet switcher, local [tt]bbolt[/tt] paged transaction cache, ML-DSA-65 fee estimator, [b]CPU Miner[/b] tab with [b]"Waiting for Sync"[/b] anti-ban protection, WSL [tt]~/.config/ArmaxCoin[/tt] fallback + browser interop, an [b]HTTP 503[/b] node pre-sync gate preventing unsynced public-node IP bans, deterministic [tt]POST /mine/stop[/tt] cancellation, integrated multi-thread CPU optimization ([tt]armaxhash.V2JobHasher[/tt] inline prefix cache, 64-byte padded worker slots, physical-core default), encrypted Stratum TLS ([tt]stratum+ssl://[/tt]), additive Node RPC telemetry, and Go [tt]1.27.4[/tt] security updates ([tt]GO-2026-6859[/tt]).
[*] [b]Block 20,000 Unified Activation (v1.0.11+ — Active):[/b] Enforces the C6 10-minute future block timestamp limit ([tt]FutureTimestampLimitActivationHeight = 20000[/tt] with adaptive 5s inherited-tip / 30s local-clock miner margins) and canonical binary block/transaction size accounting ([tt]BlockBinarySizeActivationHeight = 20000[/tt] on Testnet, [tt]0[/tt] on Mainnet), expanding 2 MB block capacity from 185 to [b]375 regular ML-DSA-65 user transactions[/b] (+1 coinbase = 376 total).
[*] [b]Block 13,335 Activation (v1.0.10 — Armax-ASERT-AW DAA, Active):[/b] Activates the canonical pure integer [tt]aserti3-2d[/tt] difficulty adjustment algorithm ([tt]ASERTActivationHeight = 13335[/tt]), anchored to Block #13,334 with Anti-Poisoning fallback (DA-03), 4-hour surge cap ([tt]14400s[/tt]), TEDR Boost ([tt]7200s[/tt]), and bounded drift cache pruning ([tt]10,000 -> 2,048[/tt]).
[*] [b]Block 13,293 Activation (v1.0.9 — Anti-Stall TEDR, Active):[/b] Activates Testnet Anti-Stall Emergency Difficulty Adjustment ([tt]AntiStallActivationHeight = 13293[/tt]) under Model 3 Synthetic Target Normalization.
[*] [b]Operator & User Action:[/b] Full nodes, miners, and wallet users can upgrade cleanly from [b]v1.0.10–v1.0.14[/b] to [b]v1.0.15[/b] while keeping system clocks NTP-synchronized ([tt]timedatectl set-ntp true[/tt] / [tt]w32tm /resync[/tt]). Reverse proxies to RPC TLS must use TLS 1.3 and forward [tt]X-Network-ID[/tt], Stratum pools must send canonical 64 lowercase hex targets, and [tt]armsend[/tt] scripts require [tt]-yes[/tt] or [tt]-json[/tt]. Keystores written by v1.0.14+ cannot be opened by v1.0.13 or earlier, so keep your recovery mnemonic before rolling back below v1.0.14.
[/list]

[b]Official Links:[/b]
[list]
[*] [b]Official Website & Web Portal:[/b] [url=https://armax-coin.cloud]https://armax-coin.cloud[/url]
[*] [b]Testnet Blockchain Explorer:[/b] [url=https://armax-coin.cloud/explorer]https://armax-coin.cloud/explorer[/url]
[*] [b]Testnet Mining Pool:[/b] [url=https://pool.armax-coin.cloud]https://pool.armax-coin.cloud[/url]
[*] [b]Source Code Repository:[/b] [url=https://github.com/armaxcoincore/armax-coin]https://github.com/armaxcoincore/armax-coin[/url]
[*] [b]Releases & Assets:[/b] [url=https://github.com/armaxcoincore/armax-coin/releases]https://github.com/armaxcoincore/armax-coin/releases[/url]
[*] [b]Git Tag Reference:[/b] [url=https://github.com/armaxcoincore/armax-coin/tree/v1.0.15]refs/tags/v1.0.15[/url]
[*] [b]v1.0.15 Release Notes:[/b] [url=https://github.com/armaxcoincore/armax-coin/blob/main/docs/releases/v1.0.15.md]docs/releases/v1.0.15.md[/url]
[*] [b]v1.0.14 Release Notes:[/b] [url=https://github.com/armaxcoincore/armax-coin/blob/main/docs/releases/v1.0.14.md]docs/releases/v1.0.14.md[/url]
[*] [b]v1.0.13 Release Notes:[/b] [url=https://github.com/armaxcoincore/armax-coin/blob/main/docs/releases/v1.0.13.md]docs/releases/v1.0.13.md[/url]
[*] [b]v1.0.12 Release Notes:[/b] [url=https://github.com/armaxcoincore/armax-coin/blob/main/docs/releases/v1.0.12.md]docs/releases/v1.0.12.md[/url]
[*] [b]v1.0.11 Release Notes:[/b] [url=https://github.com/armaxcoincore/armax-coin/blob/main/docs/releases/v1.0.11.md]docs/releases/v1.0.11.md[/url]
[*] [b]v1.0.10 Release Notes:[/b] [url=https://github.com/armaxcoincore/armax-coin/blob/main/docs/releases/v1.0.10.md]docs/releases/v1.0.10.md[/url]
[*] [b]v1.0.9 Release Notes:[/b] [url=https://github.com/armaxcoincore/armax-coin/blob/main/docs/releases/v1.0.9.md]docs/releases/v1.0.9.md[/url]
[*] [b]v1.0.8 Release Notes:[/b] [url=https://github.com/armaxcoincore/armax-coin/blob/main/docs/releases/v1.0.8.md]docs/releases/v1.0.8.md[/url]
[*] [b]v1.0.7 Release Notes:[/b] [url=https://github.com/armaxcoincore/armax-coin/blob/main/docs/releases/v1.0.7.md]docs/releases/v1.0.7.md[/url]
[*] [b]Documentation Suite:[/b] [url=https://github.com/armaxcoincore/armax-coin#authoritative-documentation-index]Documentation Index[/url]
[*] [b]License:[/b] MIT Open Source License
[/list]

[hr]

[b][size=14pt]1. Testnet Purpose & Scope[/size][/b]
The Armaxcoin Public Testnet ([tt]ARMX-TESTNET-1[/tt]) is an open, decentralized testing network for node operators, miners, developers, and security researchers to test and validate:
[list]
[*] Quantum-resistant digital signatures ([b]NIST FIPS 204 ML-DSA-65[/b]) in Layer-1 consensus transactions.
[*] High-efficiency CPU Proof-of-Work mining ([b]ArmaxHash v2 Stream-Fast[/b]) activated at block #2500 (historical v1 Argon2id active blocks 520..2499).
[*] Responsive difficulty retargeting via [b]Armax-ASERT-AW[/b] (Anchor-Weighted ASERT [font=monospace]aserti3-2d[/font] with $\tau = 3600\text{s}$ half-life, 14,400s per-block surge cap, and 7,200s TEDR Boost active at block #13,335+; historical Anti-Stall TEDR at #13,293 and LWMA-1 N=60 below #13,335) plus unified Block #20,000 [b]Proposal C6 (+600s)[/b] & [b]TxBinaryV1[/b] (375 user ML-DSA-65 txs / 2 MB block).
[*] P2P mesh transport encrypted with mandatory [b]TLS 1.3[/b], [b]TOFU certificate pinning[/b], optional SPKI seed fingerprint pinning, and [b]PUSH_BLOCKS[/b] NAT propagation.
[*] Scalable initial sync with [b]incremental persistence[/b] (O(1) batch write instead of O(N^2) rewrite).
[/list]

[color=red][b]CRITICAL EXPERIMENTAL TESTNET DISCLAIMER:[/b][/color]
[list]
[*] [b]Testnet Status & Planned Migration:[/b] Testnet coins ([tt]tARMX[/tt]) currently have [b]no market value[/b] and carry no guarantee of exchange listing or financial return; verified external testnet mining rewards are planned for a future Mainnet migration program (final conversion ratio and terms TBA).
[*] [b]Experimental Testnet:[/b] The consensus engine, ArmaxHash implementation, and cryptographic integration are active testnet implementations focused on verification and protocol stabilization.
[*] [b]State Reset Possibility:[/b] As an active development testnet, blockchain state may be reset if critical protocol flaws are discovered.
[*] [b]Mainnet Status:[/b] Mainnet is [b]locked in source[/b] ([tt]core.MainnetLaunched = false[/tt]). Invoking [tt]-network mainnet[/tt] is strictly rejected by all binaries.
[/list]

[hr]

[b][size=14pt]2. Technical Specifications[/size][/b]
[list]
[*] [b]Network Identifier:[/b] [tt]ARMX-TESTNET-1[/tt] (isolated from mainnet)
[*] [b]Wire Magic:[/b] [tt]ARMX_TEST[/tt]
[*] [b]P2P Port:[/b] [b]19335[/b] (Public TCP peer gossip mesh)
[*] [b]RPC Daemon Port:[/b] [b]19333[/b] (Bound strictly to loopback [tt]127.0.0.1[/tt] by default)
[*] [b]Block Header PoW Algorithm Timeline:[/b]
[list]
[*] [b]Blocks 0 .. 519:[/b] Double-SHA256 (SHA-256d bootstrap phase)
[*] [b]Blocks 520 .. 2499:[/b] ArmaxHash v1 (Argon2id 2,048 KiB + Blake2b-512)
[*] [b]Blocks 2500+ (Active):[/b] [b]ArmaxHash v2 Stream-Fast[/b] (domain-separated chained BLAKE2b; the fixed-header hash benchmark reports 0 allocations/op)
[/list]
[*] [b]Digital Signatures:[/b] NIST FIPS 204 (ML-DSA-65) Post-Quantum Module-Lattice Signatures (pure, non-hybrid)
[*] [b]Target Block Time:[/b] 120 seconds (2 minutes)
[*] [b]Difficulty Retargeting:[/b] Armax-ASERT-AW ([font=monospace]aserti3-2d[/font], $\tau = 3600\text{s}$, active from Block #13,335+; historical LWMA-1 N=60 for Blocks 0..13,334)
[*] [b]Initial Block Reward:[/b] 60.00000000 tARMX (6,000,000,000 Armoids)
[*] [b]Halving Interval:[/b] Every 1,050,000 blocks (~4.0 years on 120s cadence)
[*] [b]Maximum Hard Cap:[/b] 126,000,000 tARMX (12,600,000,000,000,000 Armoids, 8 decimal places)
[*] [b]Mainnet Tokenomics Status:[/b] Mainnet has not launched. Verifiable consensus parameters in source are: 126,000,000 ARMX maximum supply, 60 ARMX initial block reward, 1,050,000-block halving interval, and 120-second target block time. Planned developer early-mining details are disclosed in the repository README (section: Core Network & Consensus Parameters); full details will be announced in a separate thread.
[*] [b]Genesis Block Allocation:[/b] 60 tARMX burned to unspendable zero address ([tt]armx1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqplwcdd[/tt])
[*] [b]Genesis Block Hash:[/b] [tt]0000000dc84202e63a340a2439625fbf9cea5cb7b84119f93d52cff39f63a68b[/tt]
[*] [b]Genesis Merkle Root:[/b] [tt]808a4007681dd123133bfe106b101d251ff0d2d023f600384394673bfc03768d[/tt]
[*] [b]Genesis Timestamp:[/b] 1710000001 (Nonce: 40,272,237)
[*] [b]ArmaxHash Target Ceiling (Testnet):[/b] [tt]000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff[/tt] (Difficulty 3 bootstrap)
[*] [b]Coinbase Maturity:[/b] 10 confirmations on Testnet (100 confirmations on Mainnet)
[*] [b]Max Reorganization Depth:[/b] 720 blocks (~24 hours at target cadence; local reorganization limit, not transaction finality)
[*] [b]Active DNS Seed Nodes:[/b]
[code]
testnet-seed1.armax-coin.cloud:19335
testnet-seed2.armax-coin.cloud:19335
testnet-seed3.armax-coin.cloud:19335
[/code]
[/list]

[hr]

[b][size=14pt]3. Measured Transaction & Wire Sizes[/size][/b]
Armaxcoin incorporates NIST FIPS 204 (ML-DSA-65) post-quantum signatures for every user transaction:
[list]
[*] [b]Public Key Size:[/b] 1,952 bytes (3,904 hex characters)
[*] [b]Signature Size:[/b] 3,309 bytes (6,618 hex characters)
[*] [b]Combined Public Key and Signature:[/b] 5,261 raw bytes per transaction (before addresses and transaction fields)
[*] [b]Legacy JSON Wire Format (Pre-#20,000):[/b] ~10,761 bytes per transaction (185 user transactions per block, ~1.54 TPS)
[*] [b][tt]TxBinaryV1[/tt] Size Accounting (Block #20,000+ / Mainnet #0+):[/b] ~5,320 bytes per signed ML-DSA-65 transaction (`60` bytes coinbase, `194`-byte canonical header + 4-byte tx framing)
[*] [b]Block Size Limit:[/b] 2,000,000 bytes (2 MB)
[*] [b]Measured Block Capacity (Block #20,000+):[/b] Up to [b]375 user transactions per block[/b] (+1 coinbase = 376 total, 1,996,758 binary bytes)
[*] [b]Transaction Throughput (Block #20,000+):[/b] ~3.13 transactions per second (at 120s block time)
[/list]

[hr]

[b][size=14pt]4. Release Verification[/size][/b]
Official pre-compiled release packages and archives are accompanied by cryptographic checksum manifests and detached OpenPGP signatures. Always verify the authenticity and integrity of downloaded files before execution:

[list]
[*] [b]Checksum Manifest:[/b] [tt]SHA256SUMS[/tt]
[*] [b]Detached Signature File:[/b] [tt]SHA256SUMS.asc[/tt]
[*] [b]Release Signing Public Key:[/b] [tt]ARMAX-PGP-KEY.asc[/tt] (available in release assets and [tt]scripts/certs/ARMAX-PGP-KEY.asc[/tt])
[*] [b]Official Release Key Fingerprint:[/b]
[code]
C857 E67F 3FC6 3BE3 5125  C3D3 2ACE 863E D4BF 1460
[/code]
[*] [b]Verification Commands (Linux / macOS):[/b]
[code]
# 1. Import official PGP release key & verify fingerprint
gpg --import ARMAX-PGP-KEY.asc
gpg --fingerprint dev@armax-coin.cloud

# 2. Verify detached signature on SHA256SUMS
gpg --verify SHA256SUMS.asc SHA256SUMS

# 3. Verify downloaded archive checksum
sha256sum --check --ignore-missing SHA256SUMS
[/code]
[*] [b]Verification Commands (Windows PowerShell):[/b]
[code]
# Compute SHA-256 hash of archive
Get-FileHash -Algorithm SHA256 .\armax-v1.0.15-windows-amd64.zip

# Match against published SHA256SUMS manifest
Get-Content .\SHA256SUMS | Select-String "armax-v1.0.15-windows-amd64.zip"
[/code]
[/list]

[hr]

[b][size=14pt]5. Quickstart: Building from Source & Running on Testnet[/size][/b]

[b]Prerequisites:[/b]
[list]
[*] [b]Go Compiler:[/b] Go 1.27.5 or higher (required for native [tt]crypto/mldsa[/tt] standard library package and security remediation)
[*] [b]Git[/b]
[/list]

[b]Step 1 -- Clone the Repository & Compile:[/b]
[code]
git clone https://github.com/armaxcoincore/armax-coin.git
cd armax-coin

# Verify Go toolchain
go version

# Compile all 6 binaries
go build -o armcoind .
go build -o armwallet ./cli/armwallet
go build -o armsend ./cli/armsend
go build -o armreconcile ./cli/armreconcile
go build -o armminer ./miner
CGO_ENABLED=0 go build -o armgui ./gui
[/code]
[i]On Windows, run: [tt].\scripts\build-all.ps1[/tt] or [tt].\scripts\build.ps1[/tt][/i]

[b]Step 2 -- Create an Encrypted Post-Quantum Wallet:[/b]
[code]
./armwallet -create -wallet testnet_wallet.json
[/code]
Enter a strong passphrase and securely record your 24-word recovery phrase.

[b]Step 3 -- Run the Testnet Node Daemon:[/b]
[code]
./armcoind
[/code]
By default, [tt]armcoind[/tt] starts in testnet mode, discovers peers via DNS seeds, binds P2P to [tt]0.0.0.0:19335[/tt] with TLS 1.3, and binds RPC strictly to loopback [tt]127.0.0.1:19333[/tt].

[b]Step 4 -- Mine Testnet Blocks (Multi-Threaded CPU Engine):[/b]
[code]
# Launch miner with 4 CPU worker threads
./armminer -miner <YOUR_ARMX_ADDRESS> -threads 4
[/code]
[i]Active blocks (height >= 2500) use ArmaxHash v2 Stream-Fast (domain-separated chained BLAKE2b). The fixed-header hash benchmark reports 0 allocations/op; actual mining throughput depends on hardware and workload. Hashrate is reported in real time in H/s, kH/s, and MH/s.[/i]

[b]Step 5 -- Check Balance & Transfer Testnet Coins:[/b]
[code]
# Query spendable and confirmed balance
./armwallet -balance <YOUR_ARMX_ADDRESS>

# Send testnet coins (e.g. 10.0 tARMX with 0.00015 tARMX fee)
./armsend -to <RECIPIENT_ADDRESS> -amount 10.0 -fee 0.00015 -wallet testnet_wallet.json
[/code]
[i]Note: Freshly mined coinbase rewards require 10 confirmations to mature before becoming spendable.[/i]

[hr]

[b][size=14pt]6. Security Disclosures & Known Limitations[/size][/b]
[list]
[*] [b]Active Testnet Stabilization:[/b] The network is operating under continuous peer validation, multi-node synchronization testing, and consensus verification.
[*] [b]P2P Transport Security (TOFU):[/b] TLS 1.3 and Trust On First Use (TOFU) pinning are active by default. While TOFU prevents ongoing passive surveillance and subsequent tampering, initial contact remains vulnerable to active in-path MITM adversaries without out-of-band seed pins.
[*] [b]RPC Isolation:[/b] RPC daemon binds strictly to [tt]127.0.0.1[/tt]. Mutating endpoints require local cookie authentication ([tt]armax.cookie[/tt]) or HTTP Basic Auth. Binding to external interfaces requires explicit TLS certificates and credentials.
[*] [b]Low Bootstrap Hashrate & 51% Risk:[/b] During early testnet testing with few active miners, the network is susceptible to 51% hashrate spikes. Reorganizations are bounded by consensus to 720 blocks (~24 hours).
[*] [b]ARM Single-Board Computers:[/b] ML-DSA-65 modular polynomial arithmetic introduces measurable verification latency on low-power ARM single-board computers (Raspberry Pi 3/4).
[*] [b]No Investment Promises:[/b] The ARMX protocol is an experimental open-source protocol and [tt]tARMX[/tt] currently has no market value. While verified external testnet mining rewards are planned for a preliminary Mainnet migration framework (final ratio TBA), there is no promise of exchange listing, market price, or financial return.
[/list]

[hr]

[b][size=14pt]Community & Contributions[/size][/b]
We invite node operators, miners, developers, and security researchers to join and test the experimental testnet. Contributions are voluntary and credited in [url=https://github.com/armaxcoincore/armax-coin/blob/main/docs/community/CONTRIBUTORS.md]docs/community/CONTRIBUTORS.md[/url]. Verified external testnet mining rewards are planned under a non-final Mainnet migration framework (ratio TBA), while code contributions remain voluntary with no airdrops or guaranteed financial rewards.
[list]
[*] [b]Responsible Security Reporting:[/b] Please report security vulnerabilities responsibly via GitHub Private Vulnerability Reporting on the repository ([b]Security[/b] -> [b]Advisories[/b] -> [b]Report a vulnerability[/b]).
[/list]
