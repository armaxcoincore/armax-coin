# Armaxcoin Node Operations Guide

This guide provides operational guidance for deploying, running, hardening, and maintaining Armaxcoin full nodes and seed infrastructure.

---

## 1. Network Topology & Port Bindings

Armaxcoin enforces strict separation between public peer-to-peer transport and local node management:

| Network Profile | P2P Gossip Port (Public) | JSON-RPC Port (Strictly Loopback) | Default Data Directory |
|---|---|---|---|
| **Testnet (`ARMX-TESTNET-1`)** | `19335` (TCP) | `127.0.0.1:19333` | `~/.armax/testnet` |
| **Mainnet (`ARMX-MAINNET-1`)** | `19334` (TCP) | `127.0.0.1:19332` | `~/.armax/mainnet` |
| **Regtest (`ARMX-REGTEST-1`)** | Dynamic / Configurable | Dynamic / Configurable | Custom / In-Memory |

> [!CAUTION]
> **RPC Isolation Policy:**  
> The JSON-RPC service exposes administrative endpoints (block submission, peer mutation, mining templates). It **MUST NEVER** be bound to `0.0.0.0` or exposed directly to the public internet without an authenticated reverse proxy and TLS. The daemon rejects public binding unless strong HTTP Basic Auth and TLS credentials are explicitly provided.

---

## 2. Hardware & Resource Recommendations

### Standard Full Node
- **CPU:** 2 modern 64-bit cores (x86_64 or ARM64)
- **RAM:** 2 GB minimum (4 GB recommended)
- **Disk:** 20 GB SSD storage
- **Network:** 10 Mbps stable internet connection

### Public Seed / Relay Node
- **CPU:** 4 cores
- **RAM:** 8 GB
- **Disk:** 50 GB NVMe SSD
- **Network:** Static public IPv4, minimum 50 Mbps uplink, 99.9% uptime SLA

---

## 3. Firewall Configuration (UFW / iptables)

For public nodes, permit inbound traffic strictly on the P2P gossip port:

```bash
# Allow SSH access
sudo ufw allow 22/tcp

# Allow Testnet P2P traffic from external peers
sudo ufw allow 19335/tcp comment 'Armax Testnet P2P'

# Explicitly ensure RPC remains inaccessible externally
sudo ufw deny 19333/tcp comment 'Armax RPC Loopback Only'

# Enable firewall
sudo ufw enable
```

---

## 4. Production Systemd Service Deployment

A production-grade systemd unit file is provided in `systemd/armcoind-testnet.service`.

### Installation Steps

1. Create a dedicated system user:
   ```bash
   sudo useradd -r -m -d /var/armax -s /bin/bash armax
   sudo mkdir -p /var/armax/testnet
   sudo chown -R armax:armax /var/armax
   ```

2. Copy the binary:
   ```bash
   sudo cp armcoind /usr/local/bin/armcoind
   sudo chmod 755 /usr/local/bin/armcoind
   ```

3. Install the systemd service file:
   ```bash
   sudo cp systemd/armcoind-testnet.service /etc/systemd/system/armcoind-testnet.service
   ```

4. Enable and start the service:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now armcoind-testnet
   ```

5. Monitor service logs:
   ```bash
   sudo journalctl -u armcoind-testnet -f -o cat
   ```

---

## 5. Peer-to-Peer Security, Storage Isolation & TOFU Pinning

Armaxcoin implements transport encryption for node-to-node communication:

- **P2P Transport Security:** The default daemon configuration requires TLS 1.3 and enables TOFU, using a persistent, self-signed ECDSA P-256 node identity stored in `p2ptls.pem`. The certificate is not independently verified through a PKI/CA; first contact remains vulnerable to an active man-in-the-middle unless fingerprints are distributed through a trusted out-of-band channel. This is not CA-authenticated mutual TLS.
- **Inbound identity limitation:** The current inbound TOFU set is scoped to the network, not bound to a stable peer address or protocol-level peer identity. A first-seen inbound fingerprint is accepted and remembered; because the wire protocol carries no stable peer identity, this does not authenticate a named peer. Outbound TOFU pins are associated with the configured endpoint. When TOFU is disabled, TLS provides encryption only; a successful `GET_HEIGHT` handshake can be counted as an active protocol session, but is not an authenticated identity.
- **Network-Isolated Peer Store (`peers.json`):** Known outbound peers and fingerprints are persisted per network in `<dataDir>/<network>/peers.json` (e.g. `~/.armax/testnet/peers.json`).
  - **Pin Lifetime:** The fingerprint of a seed or of a peer in the address book stays pinned. When another peer leaves the address book, for example after an outage, its fingerprint stays pinned to the endpoint for 7 more days for outbound connections; after that the endpoint is treated as a first contact again. An operator who replaces `p2ptls.pem` should expect other nodes to refuse the new identity at the same address and port for that time.
  - **Non-Destructive Migration:** If upgrading from v1.0.5 where `peers.json` existed directly under `<dataDir>`, the daemon automatically copies it into the network subdirectory with `0600` permissions. The original legacy file is left intact and never deleted, preserving safe downgrade compatibility.
  - **Fail-Closed Corruption Handling:** If a peer store file is corrupt or has an unsupported schema version, it is backed up to `<path>.corrupt` (with timestamped forensic fallback). The daemon marks the store corrupted, disables TOFU auto-pinning to prevent Person-In-The-Middle key adoption, and aborts any `savePeers()` writes to protect disk state.
- **NAT & Outbound-Only Nodes:** Nodes operating behind NAT or configured without an active incoming listening cycle (`activeCycle == nil`) safely register outbound work without WaitGroup panics, allowing them to reliably broadcast locally mined blocks and relay transactions to seed peers.
- **`PUSH_BLOCKS` NAT Branch Delivery (v1.0.7):** Nodes behind NAT or non-dialable firewalls can proactively deliver competitor block branches directly to public peers over existing outbound connections. In v1.0.7, `handlePushedBlocks` includes a multi-chunk staging buffer (`pushBufferSession`, 30s idle timeout, 5 minutes in total) that accumulates candidate chunks up to `MaxPushBlocks = 1000` before triggering reorganization when cumulative chainwork exceeds the local tip. Each sender (IPv4 address or IPv6 `/64`) has one buffer, and when the shared 64 MiB budget is exceeded, the largest buffer gives way.
- **Negotiated DEFLATE Wire Compression (v1.0.7):** P2P block range queries (`GET_BLOCK_RANGE`) support optional DEFLATE compression (`accept: ["deflate"]` / `enc: "deflate"`). Protected by a 32 MB decompression limit and 10% minimum compression efficiency threshold. Operators can disable compression requests by setting `ARMX_P2P_COMPRESSION=0`.
- **IBD Continuity Verification & Ban Scoring (v1.0.7):** Chunk-based initial block download enforces cryptographic continuity (`PrevHash == Blocks[i-1].Hash`). Receiving non-contiguous segments immediately penalizes the peer with 50 ban points and records a peer failure.
- **Mixed-Version Compatibility & Active Hard-Fork Boundaries:** P2P wire framing and consensus validation are 100% backward-compatible across `v1.0.10`, `v1.0.11`, `v1.0.12`, `v1.0.13`, and `v1.0.14` on `ARMX-TESTNET-1` (zero hard forks or activation-height changes in `v1.0.13` and `v1.0.14`; `Option 1A` & `Option 2A-i` preserve `v1.0.12` Testnet mempool/block compatibility). Testnet consensus forks at Block `#13,293` (TEDR), Block `#13,335` (Armax-ASERT-AW DAA), and Block `#20,000` (unified C6 `+600s` future-timestamp limit + `TxBinaryV1` 2 MB binary block sizing) are active. Nodes prior to `v1.0.11` cannot follow post-Block `#20,000` blocks cleanly.
- **P2P Slot Isolation & Large-Frame Budgets (`v1.0.13`):** `MaxPeers` (`50`) is partitioned into `MaxInboundPeersDefault = 38` and `MaxOutboundPeersDefault = 12` with non-seed LRU eviction, `MaxInboundFingerprints = 2048` RAM FIFO caching, `8 MiB` `MaxIncomingPacketSize` paired with a `32 MiB` aggregate large-frame lease budget (`2s` backpressure), `MaxOrphanTxsPerPeer = 25`, strict per-`SeedHost` TLS pin matching, and fail-closed `EnsureNodeTLSConfig` on corrupt `p2ptls.pem` when `RequireTLS` is enabled.
- **Pre-Sync Mining Gate (`HTTP 503`) & Orphan Target Slice Fix (`node/p2p.go`, `node/server.go`):**
  - `PeerServer.GetSyncStatus()` tracks initial peer sync completion (`MarkConfiguredSeeds`, `SetSeedPeers`, `peerTipClaims` per-host height claims with 5-minute TTL, higher-chainwork requirement, and plausibility bounds, plus `markSyncCaughtUp` and `computeSyncProgress`). Until synchronized, `GET /getblocktemplate` and `POST /mine` return **`HTTP 503 Service Unavailable`** (`writeSyncUnavailableJSON`), preventing newly started nodes from mining and relaying low-height stale blocks that trigger 12-hour public peer IP bans (`regtest`, `-local-mainnet`, and isolated `-noseeds` configurations are automatically exempted).
  - `POST /mine/stop` (`CancelActiveMining`) immediately aborts any in-flight `/mine` RPC job, and `POST /mine` drains recently cancelled contexts cleanly via `activeMiningCtx`/`activeMiningDone` rather than emitting spurious `HTTP 409 Conflict` errors upon rapid stop/restart cycles.
  - `AddOrphanBlock` evaluates candidate orphan targets against the ancestor prefix `p.Blockchain.Chain[:b.Index]` rather than the full active tip chain.
- **RPC Paged History, Sync Status & Telemetry Extensions (`v1.0.12`, `node/server.go`):**
  - `GET /history?address=<addr>&format=paged&min_height=<h>` streams bounded address transaction pages starting from `min_height` for fast desktop GUI `bbolt` delta synchronization (while legacy `/history?address=<addr>` remains unchanged).
  - `GET /stats` exports `"ticker"` (`tARMX` on Testnet, `ARMX` on Mainnet), `"coinbase_maturity"` (`10` on Testnet, `100` in provisional Mainnet), and additive synchronization telemetry (`"syncing"`, `"synced"`, `"initial_sync_done"`, `"best_peer_height"`, `"sync_progress"`, `"sync_reason"`). Older `v1.0.11` nodes without `"synced"` remain compatible with `v1.0.12` `armgui` via its `peers_active` fallback check.
- **RPC Limits & Remote Access:**
  - `POST /submitblock` and `POST /block/submit` accept bodies up to 8 MiB, enough for the hex JSON of a full 2 MB `TxBinaryV1` block.
  - A `/chain` response carries at most 64 MiB of blocks. When a page would be larger, it ends early and contains `"truncated": true`; request the page again with a smaller `limit` to read the omitted blocks. The array form without `limit` keeps the newest blocks.
  - A page of `/history?format=paged` may cover fewer blocks than `batch_blocks` when they hold many transactions. Always continue at `next_cursor_height` while `has_more` is true.
  - The RPC cookie works only for direct connections from `127.0.0.1` or `::1`. Clients on other hosts, and clients behind a reverse proxy that sets `X-Forwarded-For`, `X-Real-IP` or `Forwarded`, need `rpc_user` and `rpc_password`.
  - RPC over TLS requires TLS 1.3. A reverse proxy in front of it has to offer it (nginx: `proxy_ssl_protocols TLSv1.3;`).
  - Request limits and login lockouts count an IPv6 `/64` as one client.
- **Persistent ban store (v1.0.7):** bans are saved to `<dataDir>/<network>/bans.json` and survive restarts until they expire.
- **Pinned seed fingerprints (v1.0.7, optional):** add `"seed_fingerprints": {"host:port": "<64-hex SHA-256 SPKI fingerprint>"}` to the config file to reject a seed whose certificate does not match. A malformed entry aborts startup.
- **Inbound handshake timeout (v1.0.7):** an unauthenticated inbound connection must send its first valid message within 5 seconds.
- **Clock (NTP) requirement (v1.0.7+ / v1.0.11):** From testnet block 20,000 a block more than 10 minutes ahead of the validator's clock is rejected, so enable NTP on nodes and miners (`timedatectl set-ntp true` on Linux, `w32tm /resync` on Windows). A mining machine that is ahead of its node is corrected automatically; a node whose clock is behind logs `check NTP`. Under `v1.0.11`, minor future skew ($\le 30\text{s}$) incurs 0 peer score penalty, while severe skew ($> 600\text{s}$) triggers an immediate ban, and `armminer` uses an adaptive `5s` inherited-tip margin (`inheritedTipSafetyMargin`) vs `30s` local-clock margin (`futureLimitSafetyMargin`) to prevent tip starvation under near-`+600s` C2 blocks.

---

## 6. Remote Management via Secure SSH Tunneling

If you must access the node's RPC API from a remote workstation, **do not expose the RPC port**. Instead, establish an encrypted SSH tunnel:

```bash
# Forward remote port 19333 to local port 19333
ssh -N -L 19333:127.0.0.1:19333 user@your-node-ip
```

Once established, local CLI tools can communicate seamlessly with the remote daemon:
```bash
curl -s http://127.0.0.1:19333/stats | jq .
```

---

## 7. Backup, Snapshot & Recovery

All node state is stored within the network data directory (`~/.armax/<network>` on Linux, `%APPDATA%\Armax\<network>` on Windows):
- `blockchain.db`: The append-only transactional blockchain database.
- `peers.json`: Known peer routing table and pinned TOFU certificates.
- `armax.cookie`: Ephemeral local authentication token (automatically rotated on daemon startup, located in `<dataDir>/<network>/armax.cookie`).

### Daemon Shutdown & Fail-Closed BoltDB Safety

Armaxcoin v1.0.6 executes a hardened shutdown sequence via `ShutdownServerSafely()`:
1. Stops accepting incoming HTTP RPC requests.
2. Gracefully signals P2P worker cycles and rate limiters to drain active goroutines.
3. If in-flight handlers drain cleanly within timeout, flushes and persists the blockchain database to disk.
4. **Fail-Closed Protection:** If HTTP handler draining times out, BoltDB database close and flush are explicitly aborted to prevent in-flight handlers from writing to a closed database handle or corrupting state.

### Creating a Safe Database Backup

1. Gracefully stop the daemon:
   ```bash
   sudo systemctl stop armcoind-testnet
   ```
2. Backup the state directory:
   ```bash
   tar -czvf armax_testnet_backup_$(date +%F).tar.gz -C /var/armax/testnet blockchain.db peers.json
   ```
3. Restart the daemon:
   ```bash
   sudo systemctl start armcoind-testnet
   ```

### Recovery from Inconsistent State

If a power failure or disk error causes database corruption:
```bash
sudo systemctl stop armcoind-testnet
rm -rf /var/armax/testnet/blockchain.db /var/armax/testnet/peers.json
sudo systemctl start armcoind-testnet
```
The node will automatically connect to seed nodes and rebuild the chain through initial block download (IBD).

### Store Compression and Downgrade (v1.0.7, on by default since v1.0.14)

> [!CAUTION]
> **STORAGE COMPATIBILITY & DOWNGRADE WARNING:**
> Since v1.0.14, BoltDB record compression is **enabled by default**. Compressed records are **completely unreadable by v1.0.6 and earlier**.
> - Rolling back to v1.0.6 or earlier without converting records will cause database load failures. v1.0.7 and later read both forms.
> - **Always create a full database backup before running store conversion.**
> - To safely downgrade a compressed database, stop the daemon completely and run:
>   `./armcoind -network testnet -datadir <datadir> -store-rewrite plain`

BoltDB block, undo and snapshot records are stored compressed. Undo records and state snapshots use a stronger DEFLATE level than block records. A record is kept compressed only when that saves at least 10 %. Turn compression off for newly written records with `"store_compression": false` in the config file, `-store-compression=false`, or `ARMX_STORE_COMPRESSION=0`. An explicit flag overrides the config file, which overrides the environment. Readers always accept both plain and compressed records, so toggling the setting is safe on v1.0.7 and later. Existing records keep their form until they are rewritten. To convert a data directory, stop the node and run:

```bash
# Convert to uncompressed format (v1.0.6-compatible)
armcoind -network testnet -datadir /var/armax -store-rewrite plain

# Convert to compressed format
armcoind -network testnet -datadir /var/armax -store-rewrite compressed
```

Back up the database first (Section 7). Measured on synthetic blocks, a block with one ML-DSA-65 transaction shrinks to about half; coinbase-only blocks are too small to compress. `-store-rewrite` compacts the file afterwards (see below).

**Upgrading a node to v1.0.14:** take a backup, stop the node, run `-store-compact` (or `-store-rewrite compressed` to also compress the records written by older versions), start the node, and check that it reports the expected tip height. On first start v1.0.14 also removes undo records left outside the 1,440-block retention window and logs how many it removed. Run `-store-compact` afterwards to return that space to the file system.

### Compacting the Block Store (v1.0.14)

BoltDB never returns freed pages to the file system, so `blockchain.db` does not shrink after undo records are pruned or records are rewritten. `-store-compact` copies the store into a new, fully packed file. It writes `blockchain.db.compact.tmp`, syncs it, and checks that every bucket has the same number of records and that the tip height matches. Only then does it replace `blockchain.db` with an atomic rename. The original is kept as `blockchain.db.bak` unless `-store-compact-backup=false` is given. The command refuses to run while a node holds the database open. On any failure the original file is left in place.

```bash
sudo systemctl stop armcoind-testnet
armcoind -network testnet -datadir /var/armax -store-compact
sudo systemctl start armcoind-testnet
# after the node has started cleanly and reached the expected tip:
rm /var/armax/testnet/blockchain.db.bak
```

The compaction needs free disk space for a second copy of the store. `-store-rewrite plain|compressed` compacts the file automatically after rewriting the records.

## 8. Isolated Local Testnet Runs

For local operational checks, use an explicit Testnet network ID, a fresh data directory, loopback-only RPC and P2P binds, and a separate log directory. `-noseeds` disables both configured and default seed peers, but keeps any peers passed explicitly with `-peers` (for example `-noseeds -peers 127.0.0.1:29435` for a two-node loopback setup):

```powershell
$isolatedRoot = Join-Path $env:TEMP 'armx-isolated-testnet'
.\armcoind.exe -network testnet `
  -config (Join-Path $isolatedRoot 'isolated-testnet.json') `
  -datadir (Join-Path $isolatedRoot 'data') `
  -logdir (Join-Path $isolatedRoot 'logs') `
  -rpcbind 127.0.0.1 -rpcport 29433 `
  -p2pbind 127.0.0.1 -p2pport 29435 `
  -noseeds
```

Keep the isolated directory outside existing Mainnet/Testnet storage. Verify it contains no wallet material before startup, inspect the network ID and database location in the running process, and stop the daemon gracefully before restarting or inspecting persisted state. This mode is for local testing only; it does not make Mainnet ready.
