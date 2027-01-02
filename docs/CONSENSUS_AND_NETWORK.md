# Armaxcoin Consensus, Cryptography & Network Specification

This document provides the technical specification of the Armaxcoin consensus engine, cryptographic primitives, difficulty retargeting algorithm, reorganization rules, and peer-to-peer wire protocol.

---

## 1. Cryptographic Primitives

### 1.1 Post-Quantum Digital Signatures (NIST FIPS 204 ML-DSA-65)
Armaxcoin is built from the ground up for the post-quantum era. All user transactions, coinbase recipient addresses, and transaction verification logic strictly enforce the **ML-DSA-65** lattice-based signature scheme (formerly known as Dilithium3) as standardized by NIST in FIPS 204:

- **Key Parameters:**
  - Public Key Size: `1,952 bytes`
  - Private Seed / Key Size: `32 bytes` (seed) / `4,032 bytes` (expanded private key)
  - Signature Size: `3,309 bytes`
  - Security Category: Level 3 (equivalent to AES-192 against quantum adversaries)
- **Standard Library Implementation:**
  Implemented using the official Go standard library package `crypto/mldsa` introduced in Go 1.27+.
- **Address Encoding:**
  Public keys are hashed and formatted as human-readable Bech32 addresses with the human-readable prefix:
  - Mainnet: `ax1...`
  - Testnet: `armx1...` (unchanged; bound into Testnet transaction hashes and Genesis)
  - Regtest: `axrt1...`
  - Soak: `axsk1...`
  - Each node and wallet accepts only its own network's prefix, so an address from another network is rejected before signing or validation. Transaction hashes also commit to the Network ID, which prevents cross-network transaction replay.
- **M-of-N Multisig Custody (`sig_alg` `0x02`):**
  Mainnet and Regtest accept ML-DSA-65 multisig spends from block `#1` (`2 <= M <= 3`, `M <= N <= 4`). Testnet and Soak reject them. The account address is `SHA-256(0x02 || descriptor)`, and spends are always sized in `TxBinaryV1`. See [ML-DSA-65 Multisig Custody](architecture/consensus/mldsa65-multisig-custody.md).
- **Mainnet Treasury Subsidy Split:**
  On Mainnet, blocks `#1..#108,000` carry a second protocol coinbase, `tx[1]` (`TREASURY_REWARD_SIG`). It pays exactly 20% of the subsidy (`12 ARMX`) to `TreasuryAddress`, and the miner's `tx[0]` gets the remaining `48 ARMX` plus all fees. The split stays inactive while `TreasuryAddress` is empty, and a launch-gate test blocks Mainnet launch until it is published. It is disabled on Testnet and Soak. On Regtest it is off by default and is enabled with `ARMX_TREASURY_SPLIT_END_HEIGHT`, using a public 2-of-3 fixture multisig.

### 1.2 Hashing Functions
- **Block Hashing (Testnet, Blocks 0..519):** Double-SHA256 (`SHA-256d`).
- **Block Hashing (Testnet, Blocks 520..2499):** **ArmaxHash v1** (network/header-derived BLAKE2b-512 input, Argon2id 2048 KiB, then BLAKE2b-256 finalization).
- **Block Hashing (Testnet, Blocks 2500+):** **ArmaxHash v2 Stream-Fast** (chained BLAKE2b-512 + BLAKE2b-256 with domain separation).
- **Block Hashing (Mainnet — Locked Provisional Staging):** Provisional pre-launch configuration sets ArmaxHash v2 Stream-Fast (chained BLAKE2b-512 + BLAKE2b-256) from Block `#1+` while preserving immutable SHA-256d Genesis `#0` (subject to revision prior to Mainnet launch freeze).
- **Transaction ID & Merkle Trees:** SHA-256 hashing.
- **Address Derivation:** SHA-256(SigAlg || PublicKey) followed by BIP-173 Bech32 encoding.

---

## 2. Canonical Proof-of-Work Specification

Armaxcoin Proof-of-Work (PoW) consensus logic is implemented in `core/blockchain.go`, `core/target.go`, `core/network.go`, and the `armaxhash/` package. The algorithm in effect is strictly determined by the active network profile and current block height.

### 2.1 Public Testnet Profile (`ARMX-TESTNET-1`)

On the public testnet, PoW consensus evolves across three distinct height eras to preserve 100% backward compatibility:

#### Era 1: Legacy Double-SHA256 (Blocks 0 .. 519)
- **Algorithm:** Standard Bitcoin-style double-SHA256 (`SHA-256d`).
- **Parameters:** Two iterations of SHA-256 over serialized block header.
- **Status:** Historical bootstrap era. All historical blocks remain permanently valid.

#### Era 2: ArmaxHash v1 (Blocks 520 .. 2,499)
- **Algorithm:** Memory-oriented hybrid using Argon2id (`armaxhash.VersionV1 = 1`).
- **Code Parameters (`armaxhash/armaxhash.go`):**
  - Memory cost: `MemoryKiB = 2048` (2 MiB / 2,048 KiB)
  - Time cost: `TimeCost = 2` iterations
  - Parallelism: `Threads = 1` lane
  - Salt: 16 bytes derived from the BLAKE2b-512 prehash; it is not copied directly from the block header.
  - Key length: 32 bytes (`OutputSize = 32`)
- **Formula:**
  $$D = \text{BLAKE2b-512}(\text{"ARMX-POW\\0"} \parallel 0x01 \parallel \text{byte}(\text{len(NetID)}) \parallel \text{NetID} \parallel H)$$
  $$A = \text{Argon2id}(D[0:32], \text{salt}=D[32:48], t=2, m=2048\text{ KiB}, p=1, \text{out}=32\text{ bytes})$$
  $$\text{ArmaxHash}_{v1}(H) = \text{BLAKE2b-256}(D[0:32] \parallel A)$$
- **Hardware Profile & Limitations:** 2 MiB memory cost provides CPU cache affinity (fitting within L3 cache), but 2 MiB is modest by modern memory-hardness standards. Resistance to specialized hardware has not been evaluated; it serves as an architectural deterrent rather than permanent ASIC immunity.

#### Era 3: ArmaxHash v2 Stream-Fast (Blocks 2,500+)
- **Algorithm:** Dual-stage chained BLAKE2b (`armaxhash.VersionV2 = 2`), active from block #2500 on testnet (`core.TestnetProfile.ArmaxHashV2ActivationHeight = 2500`).
- **Code Specification (`armaxhash/armaxhash.go:87-118`):**
  - **Stage 1 (BLAKE2b-512):**
    $$\text{D}_1 = \text{BLAKE2b-512}\Big(\text{"ARMX-POW-V2\x00"} \parallel \text{byte}(2) \parallel \text{byte}(\text{len}(\text{NetID})) \parallel \text{NetID} \parallel H\Big)$$
  - **Stage 2 (BLAKE2b-256):**
    $$\text{ArmaxHash}_{v2}(H) = \text{BLAKE2b-256}\Big(\text{D}_1\Big)$$
- **Technical Properties:**
  - **Hash Primitive Allocation:** The fixed-header `HashV2` benchmark reports 0 allocations/op. Header construction and the complete mining loop are outside that benchmark and may allocate.
  - **Microsecond Verification:** Blocks verify in microseconds on commodity processors.
  - **Memory Hardness:** **ArmaxHash v2 is NOT memory-hard.** It is computationally intensive and designed for commodity CPU execution, but does not saturate DRAM. Resistance to specialized hardware (ASIC/FPGA) or high-end GPU acceleration has not been evaluated.

#### ArmaxHash Test Vectors
Known-answer vectors for both versions are in [`armaxhash/testdata/vectors.json`](../armaxhash/testdata/vectors.json) (exact header bytes as hex, Network ID, version, and digest). The Go tests and the standalone Python reference [`scripts/armaxhash_reference.py`](../scripts/armaxhash_reference.py) both check this file. The Python script follows the formulas above without using the Go code: v2 needs only the standard library, v1 also needs `argon2-cffi`.

Canonical header used below (277 bytes, ASCII):
`1:1710000100:0000000dc84202e63a340a2439625fbf9cea5cb7b84119f93d52cff39f63a68b:808a4007681dd123133bfe106b101d251ff0d2d023f600384394673bfc03768d:armx1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqplwcdd:12345:0000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff`

| Network ID | ArmaxHash v1 | ArmaxHash v2 |
|---|---|---|
| `ARMX-MAINNET-1` | `67a90bb986f7a6e1bf32c4f178956aea138aef97a55654364caef74d33151355` | `741d7d6a214407277615cc209886ec61dcccedccc90410e5e35d2f362cf53217` |
| `ARMX-TESTNET-1` | `53db64a3ae40c2ca99a4ba88c6eaa16a59b00bcee67ab8938282ec5038b50b85` | `f4636eb5181bfe10ed0df22f0eef45a1a1bba2cd28a5603e248007e537c7e2be` |
| `ARMX-REGTEST-1` | `f4dd187e00eb9e199b08dfaeaf0402bec6cf3c6ecbb0d36275abcbfb464222f3` | `31c0bc23f9d898c526f30c0fa4b024178bcfce7177caa8c39efa0a8f3bb2d187` |

These vectors pin the hash function only. Which version applies at a given height is set by the network profile (Era 2 and Era 3 above).

### 2.2 Mainnet Profile (`ARMX-MAINNET-1` — Locked Provisional Staging)

In `core/network.go`, `core.MainnetLaunched` remains strictly `false` (invoking `-network mainnet` fails closed across all binaries). The current `MainnetProfile` uses a **Double-SHA256 (`SHA-256d`)** Genesis `#0` (`GenesisHash = "0ffbf057..."`, burn address under the Mainnet `ax` prefix) and holds a **provisional pre-launch staging configuration** for isolated `-local-mainnet` dry runs — **it is not a finalized Mainnet launch specification and remains subject to revision prior to official Mainnet launch freeze**:
- **Proof-of-Work (Provisional):** `ArmaxHashActivationHeight = -1`, `ArmaxHashV2ActivationHeight = 1` (**ArmaxHash v2 Stream-Fast**, chained BLAKE2b-512 + BLAKE2b-256, with Difficulty 5 bootstrap limit `ArmaxHashPowLimitHex = "00000fff..."`).
- **Difficulty Adjustment (Provisional):** `ASERTActivationHeight = 0` (**Armax-ASERT-AW**, anchored to Genesis `#0` at `ArmaxHashPowLimitHex`), `AntiStallActivationHeight = -1` (TEDR disabled).
- **Timestamps & Block Sizing (Provisional):** `TimestampRulesActivationHeight = 0` (C1/C2 MTP-55 non-decreasing), `FutureTimestampLimitActivationHeight = 0` (C6 10-minute `+600s` limit), `BlockBinarySizeActivationHeight = 0` (`TxBinaryV1` binary block/tx size accounting from Genesis `#0`), and `MempoolBinaryFeeActivationHeight = 0` (compact binary relay fee sizing).
- *Hardware Profile:* SHA-256d (Genesis `#0`) is immutable; ArmaxHash v2 is computation-bound chained BLAKE2b designed for commodity CPUs without memory-hardness or claims of ASIC/GPU resistance.

### 2.3 Regtest & Soak Profiles
The `regtest` and `soak` profiles have ArmaxHash activation heights set to `-1`, so they use Double-SHA256 (`SHA-256d`).

---

## 3. Difficulty Adjustment & Block Capacity Evolution

For historical Testnet Blocks `0..13,334`, Armaxcoin adjusted mining difficulty using the **Linear Weighted Moving Average (LWMA-1)** algorithm over a sliding window of $N=60$ blocks. Starting at Testnet Block `#13,335`, **Armax-ASERT-AW (`aserti3-2d`, Section 3.4)** supersedes LWMA-1 as the active difficulty adjustment algorithm.

### 3.1 Mathematical Specification (LWMA-1, Historical Testnet Blocks 0..13,334)
Let $N = 60$ and target block time $T = 120$ seconds.

$$\text{Weight}_i = i \quad \text{for } i \in [1, N]$$

$$\text{WeightedSolveTime} = \sum_{i=1}^{N} \Big(\text{SolveTime}_i \times i\Big)$$

$$\text{SolveTime}_i = \text{Clamp}\Big(\text{Timestamp}_i - \text{Timestamp}_{i-1}, -6T, 6T\Big)$$

The target is then adjusted proportionally:

$$\text{NextTarget} = \text{AvgTarget} \times \frac{\text{WeightedSolveTime}}{\text{TargetSolveTime}}$$

Where:
$$\text{TargetSolveTime} = T \times \frac{N \times (N + 1)}{2} = 120 \times \frac{60 \times 61}{2} = 219,600 \text{ seconds}$$

### 3.2 Safety Bounds & Damping
- **Weighted Solve-Time Bound:** The weighted solve-time sum is clamped to $[E/4, 4E]$ before target adjustment, where $E$ is the expected weighted solve time. This is not a direct factor-of-two bound on the final target, which also depends on the average target in the window.
- **Target Ceiling:** The next target is capped at the active profile's applicable floor. During ArmaxHash operation on testnet, the maximum target is `DifficultyToTarget(1)`; before that activation, the genesis/network target ceiling applies.

### 3.3 Testnet Anti-Stall Emergency Difficulty Adjustment (TEDR - Block 13,293+)
Active from Block `#13,293` on Testnet (`core.TestnetProfile.AntiStallActivationHeight = 13293`), TEDR prevents network stalling during severe hashrate crashes:
- **Emergency Threshold:** If $\Delta t = \text{Timestamp}_i - \text{Timestamp}_{i-1} > 1,200\text{ seconds}$ (20 minutes, or $10 \times T$), the block candidate qualifies for an emergency fallback target:
  $$\text{Target}_{\text{emergency}} = \text{ArmaxHashPowLimitHex} \quad (\text{Difficulty 3 / 4,096 expected hashes})$$
- **Model 3 Synthetic Target Normalization:** When an emergency block enters the 60-block LWMA window:
  - Its solve time is normalized to $720\text{s}$ (the maximum allowable loosening step).
  - Its target is normalized to the target of the most recent non-emergency block before the stall.
  - This prevents low-difficulty emergency targets from contaminating `sumTargets`, enabling the network to smoothly step down difficulty towards commodity CPU levels without crashing moving-average stability.
- **Mainnet Isolation:** Permanently disabled on Mainnet (`MainnetLaunched = false`, `AntiStallActivationHeight = -1`).

### 3.4 Armax-ASERT-AW Consensus Engine (Block 13,335+)
Active from Testnet Block `#13,335` (`core.TestnetProfile.ASERTActivationHeight = 13335`), the **Armax-ASERT-AW (Absolutely-Scheduled Exponentially-Rising Targets with Anti-Windup)** consensus hard fork upgrades the testnet DAA from moving-average calculations to the canonical integer `aserti3-2d` algorithm:
- **Anchor Block:** Anchored to Block `#13,334` (`ResolveASERTAnchor`). Anti-Poisoning fallback (DA-03) ensures that if Block `#13,334` was mined under emergency conditions (TEDR), the anchor resolver walks backward to find the last valid non-emergency target, preventing emergency target contamination from corrupting the anchor target.
- **Half-Life ($\tau$):** `ASERT_TAU = 3600` seconds (30 blocks $\times 120\text{s}$). Difficulty doubles or halves every 30 blocks (1 hour) of accumulated schedule drift.
- **4-Hour Surge Cap:** `MaxASERTBlockInterval = 14400` seconds (4 hours). Single-block drift injection is capped at $\le 14,280\text{s}$ (~15.63x target relaxation limit), preventing multi-day post-outage stampedes.
- **TEDR Boost:** `TEDRBoostDriftSeconds = 7200` seconds (2 hours). Emergency blocks solved under TEDR inject 2 hours of synthetic solve time into the ASERT drift accumulator, relaxing difficulty by ~3.91x per emergency block and enabling recovery from a 200x hashrate crash within 3 emergency blocks.
- **Emergency Inversion Guard (DA-04):** Guarantees that nominal ASERT targets never become more lenient than the emergency `powLimit` threshold.
- **Bounded Drift Cache (`v1.0.11`):** `globalASERTDriftCache` enforces `maxASERTDriftCacheEntries = 10000` and prunes to the newest `prunedASERTDriftWindowSize = 2048` blocks (`> MaxReorganizationDepth = 720`), keeping long-running node memory bounded without losing recent reorg coverage.
- **Locked Pre-Launch Staging Status:** `core.MainnetLaunched` keeps Mainnet strictly locked (`false`). Current `MainnetProfile` values in `core/network.go` (ArmaxHash v2 from `#1`, Genesis-anchored Armax-ASERT-AW `0` at Difficulty 5, C1/C2/C6 `0`, `TxBinaryV1` `0`, `MempoolBinaryFeeActivationHeight = 0`, TEDR `-1`) serve solely as a provisional pre-launch staging profile for isolated `-local-mainnet` verification; they are not bound to `v1.0.13` as a final Mainnet baseline and may change before launch freeze.

### 3.5 Binary Block Size Accounting (`TxBinaryV1`, Testnet Block 20,000+ / Provisional Mainnet Staging)
To eliminate JSON hex-encoding overhead on NIST FIPS 204 ML-DSA-65 public keys (`1,952 B`) and signatures (`3,309 B`), `v1.0.11` schedules `BlockBinarySizeActivationHeight`:
- **Activation Schedule:** `20000` on `ARMX-TESTNET-1` (unified with Rule C6 `+600s` at Block `#20,000`, giving full backward compatibility with `v1.0.10` across `#15,967`–`#19,999`, ~4,033 blocks / ~5.6 days of rolling upgrade window), `0` on `ARMX-MAINNET-1` (ready for Genesis launch once `MainnetLaunched` is enabled), and `-1` on `Soak`/`Regtest`.
- **Height-Gated Consensus Size Helpers:** `EffectiveBlockSize(b)` and `EffectiveTxSize(&tx, blockIndex)` continue evaluating legacy JSON `Size()` prior to activation (`MaxBlockSize - 50000` template ceiling) and transition to canonical binary `BinarySize()` (`TxBinaryV1` + `194 B` canonical block header + 4-byte tx length framing, full `MaxBlockSize = 2,000,000` template ceiling) from activation onward.
- **2 MB Block Capacity:** Increases 2 MB block capacity from **185** user transactions (JSON, ~`10,761 B/tx`) to **375** regular ML-DSA-65 transactions + 1 coinbase = **376** total transactions (`1,996,758` binary bytes vs `4,036,307` JSON bytes, ~`5,320 B` per standard signed tx, `60 B` coinbase).
- **Preimage Guard:** `MarshalBinary()` restricts compact 32-byte preimage hex encoding strictly to 64-hex-character SHA-256 preimages (`len(tx.Preimage) == 64`), ensuring non-canonical or oversized arbitrary preimages remain raw-encoded (`0x02`) and subject to `MaxTxSize = 20,000` validation.
- **Coinbase Fields:** A coinbase never carries `sender_pub`, and only a coinbase has the `SYSTEM` sender. Block pre-checks enforce both rules before size accounting, and `MarshalBinary()` returns an error for a coinbase with a key, because `TxBinaryV1` has no field for it.
- **Adaptive C2/C6 Inherited-Tip Margin (`v1.0.11`):** In `miner/miner.go`, `futureLimitWaitWithMinTime` applies `inheritedTipSafetyMargin = 5` seconds when a template inherits `blockTs <= minTs` from a forward-stamped parent tip (preventing miner starvation after Block `#20,000` if competing miners produce `dt = 0` tips near `+600s`), while preserving `futureLimitSafetyMargin = 30` seconds when local clock advances past `minTs`.

---

## 4. Cumulative Chainwork & Fork Resolution

Armaxcoin follows Nakamoto consensus using **cumulative Proof-of-Work (Chainwork)** rather than simple block count:

$$\text{Work}(B) = \left\lfloor \frac{2^{256}}{\text{Target}(B) + 1} \right\rfloor$$

$$\text{Chainwork} = \sum_{B \in \text{Chain}} \text{Work}(B)$$

### Fork Choice Rule
When two valid competing branches exist:
1. The node selects the branch with the **strictly higher cumulative chainwork**.
2. If chainwork is identical, the node retains the currently accepted active tip (first-seen rule).

---

## 5. Maximum Reorganization Depth (`MaxReorganizationDepth`)

In `core/consensus.go`:
```go
const MaxReorganizationDepth = 720
```

- **Definition:** A node will strictly reject any reorganizing branch that attempts to fork the chain at a depth greater than **720 blocks** behind the current tip.
- **Time Equivalent:** At a 120-second target block time, 720 blocks corresponds to:
  $$720 \times 120\text{ seconds} = 86,400\text{ seconds} = 24\text{ hours}$$
- **Security Rationale:** Limits the depth of reorganizations accepted by a node. This is not protocol finality: shallower reorganizations remain possible, and users should not treat any fixed confirmation count as irreversible settlement.

---

## 6. Audit & Technical Evaluation of the 720-Block Proposal

### 6.1 The Maintainer Proposal
The project maintainers are considering internally or privately mining 720 blocks prior to or during the transition to mainnet.

### 6.2 Disambiguation of "720"
It is critical to distinguish between two distinct concepts:
1. **`MaxReorganizationDepth = 720`:** An active security limit in code preventing chain reorganizations exceeding 720 blocks in depth.
2. **Proposed Internal Mining of 720 Blocks:** A launch tactic discussed in this document, not an implemented consensus rule or confirmed project decision.

> **Timestamp rules (v1.0.5):** Below the activation height (testnet 8,000) a block timestamp must exceed MTP-11. From the activation height (mainnet: from genesis, activation height 0) it must exceed MTP-55 and must not be earlier than its parent. The 2-hour future limit applies throughout and is skipped when replaying stored blocks. See `docs/security/consensus-proposals.md`.
>
> **Unified Block 20,000 Consensus Fork (`ARMX-TESTNET-1`, Active):** From testnet block 20,000, Proposal C6 tightens the future-timestamp limit from 2 hours to 10 minutes (`FutureTimestampLimitActivationHeight = 20000`; paired with `v1.0.11+` adaptive `5s`/`30s` miner inherited-tip safety margins) **simultaneously** with canonical `TxBinaryV1` binary block size accounting (`BlockBinarySizeActivationHeight = 20000`, raising 2 MB capacity from `185` to `375` user ML-DSA-65 transactions). These are provisionally staged at `0` in locked `MainnetProfile` (subject to change prior to launch freeze) and set to `-1` on soak and regtest. The C6 check is node-local wall-clock based, so nodes and miners need NTP; it is skipped for historical replay. See proposal C6 in [`security/consensus-proposals.md`](security/consensus-proposals.md) and [`releases/v1.0.11.md`](releases/v1.0.11.md).

### 6.3 Technical Implications & Security Analysis

Mining 720 blocks privately **does NOT** guarantee mainnet security, and introduces substantial operational and economic risks:

1. **Chainwork & Fork Vulnerability:**
   - Proof-of-Work networks derive security entirely from verifiable, cumulative chainwork produced under open competition.
  - Whether a competing branch can exceed the private branch's chainwork depends on the targets and work accumulated on both branches; block count and the phrase "modest hashrate" are insufficient to estimate the time or outcome.
2. **Difficulty Misalignment:**
  - If private blocks are produced faster than target under a staged DAA (such as Genesis-anchored `Armax-ASERT-AW` in the provisional Mainnet profile), difficulty adjusts based on the observed timestamps and targets, within configured bounds.
  - Opening the network with a substantially different hashrate can change block cadence; the magnitude and duration depend on the actual chain history and require simulation rather than a fixed prediction.
3. **Economic Transparency & Premine Perception:**
   - Mining 720 blocks generates $720 \times 60 = 43,200 \text{ ARMX}$ in coinbase rewards.
  - If mined internally without public participation, the allocation may be perceived as a premine or unfair advantage. Public disclosure of the launch process and reward ownership is necessary for users to assess it.
4. **Reorganization Boundary Edge Cases:**
  - Reorganization depth is measured from the active tip back to the common ancestor, not from the length of the incoming branch. If a private branch and a public branch share genesis, a node at height 2 or 3 has a shallow rollback to genesis and does not reject the private 720-block branch for exceeding the 720-block limit.
  - A node whose active tip is more than 720 blocks beyond that common ancestor rejects the reorganization under its local depth policy, regardless of the candidate branch's length or chainwork.

### 6.4 Recommended Mainnet Launch Strategy
Instead of private mining, the following transparent launch procedure is strongly recommended:

1. **Pre-Announced Genesis Timestamp:** Announce mainnet launch date and precise Unix timestamp publicly in advance.
2. **Open Public Bootstrap:** Deploy seed nodes with mainnet profile locked until the genesis moment.
3. **Tokenomics Preservation:** Mainnet remains locked (`core.MainnetLaunched = false`). Current source retains the 126,000,000 ARMX cap, 60 ARMX initial reward, 1,050,000-block halving interval, 120-second target time, and existing genesis. The genesis block has a 60 ARMX coinbase output burned to the canonical zero-payload address (`0 ARMX` to Treasury), and current source does not yet activate any Treasury coinbase destination.
4. **Two-Stage Open-Launch Proposal *(Preliminary — Not Final)*:** Stability, soak, and readiness testing runs **first** on an isolated staging network (`0` real ARMX). Public Mainnet (`ARMX-MAINNET-1`) then opens directly to all miners at **Block `#1`** with **zero premine** and **zero pre-public private mining**. Under this proposed `80% / 20%` subsidy split (subject to consensus implementation, independent security review, and separate Founder ratification), Mainnet consensus rules on **Blocks `#1` through `#108,000`** (`~150` days at `120s` target time) split each `60 ARMX` block subsidy into **`48 ARMX` (`80%`) + `100%` of fees to the miner** and **`12 ARMX` (`20%`) to a fixed, pre-announced protocol Treasury address** (`108,000 × 12 = 1,296,000 ARMX`, `~1.03%` of `126,000,000 ARMX` max supply), returning to the full **`60 ARMX` + fees** for miners from **Block `#108,001`** onward. Public mainnet opening: `TBA`. Any consensus split rule must be implemented in `core/`, `node/`, and `miner/` and pass open independent security review before Mainnet launch freeze; liquidity, vesting custody, and bridge designs remain **not finalized**. The proposed dual-coinbase contract (`tx[0]` miner / `tx[1]` Treasury, supply accounting, `/getblocktemplate` fields, and per-network address prefixes) is specified in [`architecture/consensus/mainnet-treasury-subsidy-split.md`](architecture/consensus/mainnet-treasury-subsidy-split.md). See [`architecture/tokenomics/mining-accumulation-plan.md`](architecture/tokenomics/mining-accumulation-plan.md) and [`governance/TREASURY_MIGRATION_PLAN.md`](governance/TREASURY_MIGRATION_PLAN.md).
5. **Bridge/Liquidity Boundary:** Mining holdings are not automatically bridge backing or DEX liquidity. Do not mint wARMX without verified native backing under an approved custody and proof-of-lock model. Liquidity and bridge design are not finalized and will be announced, with full technical details, before mainnet launch.
6. **Public Mining Opening:** Allow all community miners to compete openly from **Block `#1` onward** under real-time `Armax-ASERT-AW` difficulty adjustment (receiving `48 ARMX` + `100%` of fees on Blocks `#1..#108,000` alongside the `12 ARMX` Treasury split, and `60 ARMX` + `100%` of fees from Block `#108,001` onward).
7. **Checkpoint Policy (Optional):** Do not add checkpoints without a separately reviewed trust and governance model. Hardcoded checkpoints constrain which histories nodes accept and are not equivalent to proof-of-work consensus.

---

## 7. P2P Wire Protocol & Handshake Flow

1. **Transport Layer:** Traffic is encrypted with TLS 1.3. On Mainnet, key exchange is restricted to the hybrid post-quantum groups `X25519MLKEM768` and `SecP256r1MLKEM768`.
   - A Mainnet peer that offers no ML-KEM group (for example `GODEBUG=tlsmlkem=0`) cannot complete the handshake.
   - Testnet, Regtest and Soak keep Go's default key exchanges, which already prefer `X25519MLKEM768` (as `v1.0.12` does), so running Testnet peers see no behaviour change.
   - The KEM restriction applies only inside a TLS session. Unless `RequireTLS` or `P2PTOFU` is enabled, a failed handshake can still fall back to plaintext, so this is not full downgrade protection.
   - Each node has a persistent, self-signed identity stored in `p2ptls.pem`:
     - New Mainnet identities use ML-DSA-65 (TLS scheme `0x0905`).
     - Testnet identities stay ECDSA P-256, so existing TOFU pins keep matching. `ARMX_P2P_MLDSA_IDENTITY=1` opts a new identity into ML-DSA-65.
     - Existing identity files are never rotated automatically.
     - ECDSA P-256 and ML-DSA-65 identities interoperate in both directions.
   - Handshake size (measured by `TestP2PTLS_HandshakeSizeMainnetVsTestnet`, Go 1.27, in-memory, both directions combined): about 4 KB between Testnet P-256 identities and about 21 KB between Mainnet ML-DSA-65 identities with a client certificate (about 12 KB without one). Each ML-DSA-65 side sends roughly 10 KB, mostly its 1,952-byte public key and two 3,309-byte signatures (certificate and CertificateVerify).
   - Before any TLS work, inbound connection attempts are limited per subnet (`/24` IPv4, `/48` IPv6; burst 30, refill 5/s). Exhausting the limit refuses the connection without adding ban score.

   TOFU pins the remote certificate public-key fingerprint after first contact; identity is not verified through a PKI/CA, so the initial contact remains vulnerable to an active man-in-the-middle unless fingerprints are distributed out-of-band.
2. **Handshake:**
    - Peers establish TLS 1.3 before exchanging application messages.
    - With TOFU enabled, the remote certificate public-key fingerprint is checked against the persisted peer store. A mismatch or pin persistence failure terminates the connection.
    - P2P messages carry a `network_id`, a message `type`, and an optional `payload`. Messages are accepted only for the matching network profile; the protocol does not exchange a software-version `VERSION` message.
3. **Block & Transaction Synchronization:**
    - Nodes compare height and cumulative chainwork using `GET_HEIGHT` / `HEIGHT_RESPONSE`.
    - The syncing node locates a common ancestor with `GET_FORKPOINT`, then requests bounded chunks using `GET_BLOCK_RANGE` / `BLOCK_RANGE_RESPONSE`. From v1.0.7 the request may advertise `accept: ["deflate"]` and the response may then be compressed; older nodes ignore the field and answer plain.
    - A node that cannot accept inbound connections (NAT) can push blocks to a public peer over its own outbound connection with `PUSH_BLOCKS` (v1.0.7; ignored by older nodes).
    - Candidate blocks are validated before the active chain is changed and persisted in the bbolt database.
