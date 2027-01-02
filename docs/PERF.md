# Armax Performance & Wire Size Metrics (Post-Quantum NIST FIPS 204 ML-DSA-65)

## 1. Executive Summary

This document presents empirical size and throughput measurements for the Armax post-quantum blockchain following the migration to NIST FIPS 204 ML-DSA-65 digital signatures.

Armax employs JSON wire serialization for P2P network blocks, mempool transactions, RPC endpoints, and bbolt database persistence. Because cryptographic public keys and signatures are represented as hexadecimal strings on the wire, post-quantum payload sizes reflect this encoding overhead.

---

## 2. Measured Transaction Sizes

| Component | Raw Binary Size | Hex Wire Characters | JSON Overhead & Metadata | Total Serialized Size |
|---|---|---|---|---|
| **Public Key (`sender_pub`)** | 1,952 bytes | 3,904 hex chars | Field key + quotes | ~3,920 bytes |
| **Signature (`signature`)** | 3,309 bytes | 6,618 hex chars | Field key + quotes | ~6,634 bytes |
| **Addresses (`sender`, `recipient`)** | ~64 bytes (Bech32) | 124 chars | Field keys + quotes | ~150 bytes |
| **Integers (`amount`, `fee`, `nonce`)**| 24 bytes (int64) | ASCII digits | Field keys + syntax | ~57 bytes |
| **Public key + signature fields** | **5,261 raw bytes** | **10,522 hex chars** | **Addresses, metadata, and JSON syntax** | **10,761 bytes for the measured full transaction** |

### Raw Key/Signature Size vs. Wire Serialization
- **Combined raw public key and signature**: 5,261 bytes (1,952 + 3,309 bytes). This excludes addresses and other transaction fields.
- **Measured JSON transaction**: **10,761 bytes**, including hexadecimal key/signature fields, addresses, metadata, and JSON syntax.

---

## 3. Measured Block Sizes

Armax enforces a consensus block size ceiling of `MaxBlockSize = 2,000,000 bytes` (2.0 MB). Each block contains 1 coinbase transaction (`Sender: SYSTEM`, `Signature: REWARD_SIG`) plus $N$ post-quantum user transactions.

| Block Configuration | Raw Byte Size (JSON) | Size in Kibibytes | Size in Megabytes | % of MaxBlockSize (2 MB) |
|---|---|---|---|---|
| **Empty Block (Coinbase only)** | 653 bytes | 0.64 KB | 0.0006 MB | 0.03% |
| **100 User Txs (+ 1 Coinbase = 101 Total)** | 1,076,253 bytes | 1,051.03 KB | 1.0264 MB | 53.81% |
| **150 User Txs (+ 1 Coinbase = 151 Total)** | 1,614,053 bytes | 1,576.22 KB | 1.5393 MB | 80.70% |
| **180 User Txs (+ 1 Coinbase = 181 Total)** | 1,936,733 bytes | 1,891.34 KB | 1.8470 MB | 96.84% |
| **100 Total Txs (1 Coinbase + 99 User Txs)** | 1,065,497 bytes | 1,040.52 KB | 1.0161 MB | 53.27% |
| **150 Total Txs (1 Coinbase + 149 User Txs)** | 1,603,297 bytes | 1,565.72 KB | 1.5290 MB | 80.16% |
| **180 Total Txs (1 Coinbase + 179 User Txs)** | 1,925,977 bytes | 1,880.84 KB | 1.8368 MB | 96.30% |

---

## 4. Measured Capacity Estimate

Under the consensus limit `MaxBlockSize = 2,000,000 bytes`:

$$\text{Estimated capacity} = \left\lfloor \frac{2,000,000 - 653}{10,761 + 1} \right\rfloor = 185 \text{ reference-sized user transactions}$$

- **Estimated User Transactions for the Reference Size**: **185 transactions**
- **Estimated Total Transactions (including Coinbase)**: **186 transactions**
- **Measured Fixture Size with 185 User Transactions**: **1,990,513 bytes** (~1.898 MiB). Individual JSON transaction sizes vary with field values, so this is not a universal maximum-size proof.
- **Safety Margin / Headroom**: **9,487 bytes** remaining below the 2,000,000-byte consensus limit.

---

## 5. Throughput and Mempool Economics

- **Target Block Time**: 120 seconds (2 minutes).
- **Estimated User-Transaction Rate at the Target Interval**:
  $$\text{Throughput} = \frac{185 \text{ transactions}}{120 \text{ seconds}} \approx 1.54 \text{ TPS}$$
- **Mempool Minimum Relay Fee**:
  $$\text{MinRelayFee} \times \lceil\text{txSize} / 1000\rceil = 1,000 \times \lceil 10,761 / 1,000 \rceil = 11,000 \text{ Armoids (0.00011 ARMX)}$$
- **Block Mining Bandwidth**:
  A full 2 MB block propagation requires ~1.99 MB of network transfer every 2 minutes (~133 Kbps sustained bandwidth), well within consumer and testnet network capabilities.

---

## 6. `TxBinaryV1` Compact Binary Size Accounting (`v1.0.11`, Testnet Block #20,000+ / Mainnet Block #0+)

JSON hexadecimal encoding inflates raw ML-DSA-65 keys and signatures (`5,261` raw bytes $\rightarrow$ `10,522` hex characters) to `10,761` bytes per transaction. Starting in `v1.0.11` at **`BlockBinarySizeActivationHeight = 20000` (`ARMX-TESTNET-1`)** (unified with Rule C6 at Block `#20,000`) and **`0` (`ARMX-MAINNET-1`)**, consensus size validation and block template selection transition from JSON `Size()` to canonical binary **`BinarySize()`** (`EffectiveBlockSize` / `EffectiveTxSize`), while P2P wire transport preserves backward-compatible JSON framing with `v1.0.10` peers.

| Metric | Legacy JSON (`< #20,000` Testnet) | `TxBinaryV1` Binary (`>= #20,000` Testnet / `#0+` Mainnet) |
|---|---|---|
| **Standard Signed ML-DSA-65 Tx** | ~`10,761` bytes | ~`5,320` bytes (`+ 4 B` block framing) |
| **Coinbase Transaction** | ~`200–350` bytes | `60` bytes (`+ 4 B` block framing) |
| **Block Header + Framing Base** | ~`653` bytes JSON | `194` bytes canonical header (`258 B` w/ coinbase) |
| **Max User ML-DSA-65 Txs / 2 MB Block** | `185` (+1 coinbase = `186` total) | **`375`** (+1 coinbase = **`376`** total) |
| **Measured 376-Tx Block Size** | `4,036,307` JSON bytes (`> 2 MB`) | **`1,996,758` binary bytes** (`< 2,000,000` `MaxBlockSize`) |
| **Effective Network Throughput (120s)** | `~1.54 TPS` | **`~3.13 TPS`** (`2.03x` user-tx capacity) |

*(Verified in `core/transaction_binary_test.go` via `TestBlock_BinarySize_2MBCapacity` and `TestBlockBinarySizeActivation_BackwardCompatibility`.)*

---

## 7. `ArmaxHash v2` CPU Prefix Caching Benchmarks (`V2JobHasher`)

To eliminate Stage-1 header prefix hashing and slice assembly per nonce across multi-thread CPU mining (`core/blockchain.go`, `miner/miner.go`), `v1.0.12` introduced `armaxhash.V2JobHasher` (`NewV2JobHasher`, `UpdatePrefix`, `HashNonce`), paired with 64-byte cache-line padded worker counters (`_ [56]byte`) to prevent cross-core MESI false sharing. In `v1.0.15` (PR `#112`), `V2JobHasher` precomputes the BLAKE2b-512 midstate of the prefix and `NewV2JobHasher` returns `(*V2JobHasher, error)` while keeping `0 B/op`, `0 allocs/op` per `HashNonce`.

Measured on a 284-byte canonical `ArmaxHash v2` header (`go test -run='^$' -bench='Benchmark(HashV2Canonical|V2JobHasherCanonical)' -benchtime=500ms -count=3 ./armaxhash` on `Intel(R) Core(TM) i5-8365U @ 1.60GHz`, Windows `amd64`):

| Benchmark | Run 1 | Run 2 | Run 3 | Allocations |
|---|---|---|---|---|
| `BenchmarkHashV2CanonicalSingleCore-8` | `641.4 ns/op` (`442.76 MB/s`) | `592.3 ns/op` (`479.48 MB/s`) | `619.7 ns/op` (`458.27 MB/s`) | `0 B/op`, `0 allocs/op` |
| `BenchmarkV2JobHasherCanonicalSingleCore-8` | `568.9 ns/op` (`499.23 MB/s`) | `550.7 ns/op` (`515.69 MB/s`) | `559.8 ns/op` (`507.33 MB/s`) | `0 B/op`, `0 allocs/op` |
| `BenchmarkHashV2CanonicalParallel-8` | `140.2 ns/op` (`2025.57 MB/s`) | `134.8 ns/op` (`2107.17 MB/s`) | `133.2 ns/op` (`2131.87 MB/s`) | `0 B/op`, `0 allocs/op` |
| `BenchmarkV2JobHasherCanonicalParallel-8` | `127.8 ns/op` (`2222.50 MB/s`) | `140.4 ns/op` (`2023.45 MB/s`) | `176.2 ns/op` (`1611.58 MB/s`) | `0 B/op`, `0 allocs/op` |

> [!NOTE]
> These microbenchmarks measure pure canonical header hashing (`V2JobHasher` digests are verified bit-identical to `HashV2` via `TestV2JobHasherBitIdentical`). End-to-end mining throughput depends on hardware architecture, thermal headroom, memory subsystem, OS thread scheduling, and network template refresh intervals.
