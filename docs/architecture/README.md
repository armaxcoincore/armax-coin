# Armaxcoin Architecture Documentation

This directory provides the authoritative reference structure for the engineering architecture of Armaxcoin (`armax-coin`). It establishes clear boundaries between active software implementations, completed release documentation, verified testnet baselines, historical architectural proposals, and future Mainnet designs.

---

## 1. Architectural Taxonomy

To prevent conflation between speculative design iterations and production-ready software, all engineering materials are classified into distinct tiers:

### Tier 1: Active Software Implementation
- **Scope:** The Go codebase actively running on full nodes, miners, desktop GUI v2 (`armgui`), and CLI tools in this repository.
- **Source Version Metadata:** `v1.0.15` (Official Public Testnet Release, `core.Version = "1.0.15"`).
- **Core Principle:** Safety, reliability, sync-gated mining (`HTTP 503` / GUI `"Waiting for Sync"`), zero-alloc multi-thread CPU execution (`V2JobHasher`, padded slots), clean shutdown & deterministic job cancellation, post-quantum cryptography, consensus fork coordination, pure-Go desktop execution, and storage efficiency.

### Tier 2: Existing Testnet Compatibility Baseline
- **Network ID:** `ARMX-TESTNET-1` (Display ticker: `tARMX`).
- **Proof-of-Work:** Dual-pass SHA-256d (H < 520), ArmaxHash v1 (520 <= H < 2500), ArmaxHash v2 Stream-Fast (H >= 2500).
- **Target Block Time:** 120 seconds.
- **Difficulty Adjustment:** Armax-ASERT-AW (canonical pure integer `aserti3-2d` active from Block #13,335; previously TEDR anti-stall at #13,293 and legacy LWMA-1 $N=60$) with bounded drift cache (`10,000 -> 2,048` entries).
- **Block Reward Schedule:** Initial subsidy of 60 tARMX, halving every 1,050,000 blocks, total supply cap 126,000,000 ARMX, atomic base unit $10^8$ Armoids.
- **Binary Block Size Transition (`BlockBinarySizeActivationHeight`):** Active on Testnet at Block `#20,000` (`0` on `ARMX-MAINNET-1`) alongside Rule C6 via `EffectiveBlockSize` / `EffectiveTxSize`, expanding 2 MB capacity from 185 to **375 user ML-DSA-65 transactions** (`TxBinaryV1`). `v1.0.13` remains 100% consensus-identical and rolling-compatible with `v1.0.10`–`v1.0.12`.
- **Timestamp Rules:** MTP-11 below block 8,000; MTP-55 with non-decreasing parent timestamps from block 8,000 onward. From block 20,000, the maximum allowed future-timestamp limit narrows from 7,200 seconds (2 hours) to 600 seconds (10 minutes). Under `v1.0.11`, minor skew ($\le 30\text{s}$) incurs 0 peer score penalty, severe skew ($> 600\text{s}$) triggers immediate ban, and `armminer` enforces an adaptive `5s` inherited-tip margin (`inheritedTipSafetyMargin`) vs `30s` local-clock margin (`futureLimitSafetyMargin`).
- **Persistent Storage:** Key-value storage in BoltDB (`bbolt`) with standard bucket hierarchy (`blocks`, `hashindex`, `txindex`, `chainwork`, `snapshots`, `undo`, `meta`). Record compression supported in v1.0.7+ (on by default since v1.0.14; disabled with `-store-compression=false`).
- **Signatures:** NIST FIPS 204 post-quantum ML-DSA-65.
- **Status:** **Immutable.** Any change to these rules forks or partitions running Testnet nodes and is strictly prohibited without explicit network coordination.

### Tier 3: Future Mainnet Architecture Work
- **Scope:** Locked `ARMX-MAINNET-1` profile (`core/network.go`, `core.MainnetLaunched = false`) holding a **provisional pre-launch staging configuration** (`ArmaxHashV2ActivationHeight = 1` over immutable SHA-256d Genesis `#0`, `ASERTActivationHeight = 0` anchored to `ArmaxHashPowLimitHex` Difficulty 5, `TimestampRulesActivationHeight = 0`, `FutureTimestampLimitActivationHeight = 0`, `BlockBinarySizeActivationHeight = 0`, `MempoolBinaryFeeActivationHeight = 0`, `AntiStallActivationHeight = -1`), alongside dedicated network ports (Mainnet RPC: 19332, P2P: 19334, Stratum: 19338).
- **Status:** **Locked & Provisional (Not Finalized by `v1.0.15`).** Mainnet remains strictly locked in source (`core.MainnetLaunched = false`) pending `docs/MAINNET_READINESS.md` gates; all staged Mainnet parameters remain provisional and subject to revision prior to official Mainnet launch freeze. Local Mainnet testing requires `-local-mainnet` in isolated environments with distinct data directories and ports.

### Tier 4: Archived Historical Plans & Bridge Designs
- **Scope:** Exploratory implementation plans (v1.0.27 through v1.0.45), bridge relayer specifications, and internal coordination logs.
- **Status:** **Archived.** All developmental bridge specifications and legacy planning iterations are securely archived in the private repository (`armax_coin_private_archive`).

---

## 2. Current Implementation Boundary

```text
+-------------------------------------------------------------------------+
|                  ARMAXCOIN ARCHITECTURAL BOUNDARY                       |
+-------------------------------------------------------------------------+
| [ACTIVE TESTNET PROTOCOL & SOFTWARE - v1.0.13 / v1.0.12 / v1.0.11 CONSENSUS BASELINE] |
| - Armax-ASERT-AW pure integer DAA at block 13,335 (tau=3600s, anchor #13,334)|
| - Bounded ASERT drift cache (max 10,000 entries -> prune latest 2,048)    |
| - 4-Hour Surge Cap (14,400s) & TEDR Boost (7,200s drift injection)       |
| - Testnet Anti-Stall TEDR emergency fallback at block 13,293             |
| - Unified Block #20,000 fork (C6 +600s & TxBinaryV1 size; Mainnet #0)    |
| - Adaptive miner inherited-tip margin (5s inherited vs 30s local skew)   |
| - Immutable thread-safe MiningJob engine & 4-point submission gate       |
| - Dual-model difficulty telemetry (work units and difficulty ratio)      |
| - 3-tier P2P clock skew policy (<=30s free, strike tracking, >600s ban)  |
| - P2P sync hardening with 2-hour unresponsive peer eviction             |
| - NIST FIPS 204 ML-DSA-65 post-quantum digital signatures                |
| - P2P transport TLS 1.3 with TOFU certificate pinning                    |
+-------------------------------------------------------------------------+
                                    |
                                    | STRICT SEPARATION
                                    v
+-------------------------------------------------------------------------+
| [DEFERRED ARCHITECTURE / EXPERIMENTAL WORK]                             |
| - Mainnet launch (remains locked: core.MainnetLaunched = false)         |
| - Bridge activation (remains IN DEVELOPMENT - NOT PRODUCTION READY)     |
| - Draft proposals C4 (Tx TTL) and C5 (Reorg depth limit)                |
|   (Note: C3 audited without fork; C6 + TxBinaryV1 activate at #20,000)   |
+-------------------------------------------------------------------------+
```

---

## 3. Directory Navigation

- **[`../governance/TREASURY_MIGRATION_PLAN.md`](../governance/TREASURY_MIGRATION_PLAN.md):** Preliminary (non-final `v1.3`) two-stage open-launch & `1,296,000 ARMX` (`108,000`-block / `~150`-day `80%/20%` subsidy split) conservative treasury, staged testnet miner migration, and conditional reserve framework (subject to ongoing evaluation and separate Founder approval).
- **[`tokenomics/mining-accumulation-plan.md`](tokenomics/mining-accumulation-plan.md):** Preliminary (non-final) two-stage open-launch `80% / 20%` block subsidy split draft (staging first -> public Mainnet from Block `#1`, `48/12 ARMX` across `#1..#108,000`).
- **[`tokenomics/migration-reconciler.md`](tokenomics/migration-reconciler.md):** Offline `armreconcile` toolkit — signed pool ledgers, ML-DSA-65 migration claims, final-snapshot manifest, and staged treasury tranches.
- **[`consensus/mainnet-pow-activation.md`](consensus/mainnet-pow-activation.md):** Proposal and analysis for future Mainnet PoW activation.
- **[`consensus/mainnet-treasury-subsidy-split.md`](consensus/mainnet-treasury-subsidy-split.md):** Dual-coinbase `tx[0]`/`tx[1]` consensus contract for the Mainnet `80%/20%` subsidy split (implemented, inactive until the Treasury address is published), supply accounting, mining interfaces, and per-network address prefixes.
- **[`consensus/mldsa65-multisig-custody.md`](consensus/mldsa65-multisig-custody.md):** ML-DSA-65 M-of-N multisig custody (`sig_alg` `0x02`): descriptor, witness, activation, and the air-gapped `armwallet multisig` flow.
- **[`../CONSENSUS_AND_NETWORK.md`](../CONSENSUS_AND_NETWORK.md):** Canonical Layer-1 mathematical consensus specification.
- **[`../NODE_OPERATIONS.md`](../NODE_OPERATIONS.md):** Operational guidance for running Testnet nodes.
- **[`../releases/v1.0.15.md`](../releases/v1.0.15.md):** Release notes for Core v1.0.15 (P2P/sync/RPC security hardening, core validation & state locks, ArmaxHash v2 midstate, Stratum/miner lifecycle hardening, wallet/CLI/GUI security, and release pipeline integrity).
- **[`../releases/v1.0.14.md`](../releases/v1.0.14.md):** Release notes for Core v1.0.14 (deadlock fixes and tracked workers, bounded fork staging and sync batches, RPC credential transport and inbound TLS identity checks, storage size reduction, keystore format version 2, canonical binary decoding, and ArmaxHash vectors with portability CI).
- **[`../releases/v1.0.13.md`](../releases/v1.0.13.md):** Release notes for Core v1.0.13 (P2P DoS & slot isolation hardening, pre-snapshot storage verification, `Option 1A` / `Option 2A-i` Testnet compatibility, wallet/GUI/miner security, and Track 6 adversarial benchmarks).
- **[`../releases/v1.0.12.md`](../releases/v1.0.12.md):** Release notes for Core v1.0.12 (Desktop GUI v2 `"Waiting for Sync"`, WebView2, System Tray, Node Sync Gate `HTTP 503`, integrated CPU multi-thread optimization, Stratum TLS, additive Node RPC, and Go `1.27.4`).
- **[`../releases/v1.0.11.md`](../releases/v1.0.11.md):** Release notes for Core v1.0.11 (Unified Block #20,000 C6 + `TxBinaryV1` activation, adaptive miner margin & `v1.0.10` compatibility).
- **[`../releases/v1.0.10.md`](../releases/v1.0.10.md):** Release notes for Core v1.0.10.
- **[`../releases/v1.0.9.md`](../releases/v1.0.9.md):** Release notes for Core v1.0.9.
- **[`../releases/v1.0.8.md`](../releases/v1.0.8.md):** Release notes for Core v1.0.8.
- **[`../releases/v1.0.7.md`](../releases/v1.0.7.md):** Release notes for Core v1.0.7.
- **[`../releases/v1.0.6.md`](../releases/v1.0.6.md):** Release notes for Core v1.0.6.
