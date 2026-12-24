package core

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
	bboltErrors "go.etcd.io/bbolt/errors"
)

const (
	// SnapshotInterval is the cadence in blocks for full state checkpoints [C-25]
	SnapshotInterval = 1000

	// UndoRecordRetention is the number of past blocks for which undo records are preserved [C-25]
	UndoRecordRetention = 2 * MaxReorganizationDepth // 1440 blocks

	// CurrentSchemaVersion is the bbolt database schema version [P2-6, L4-10-a]
	// Version 3: Consensus-enforced coinbase maturity queue in AccountState schema
	CurrentSchemaVersion = uint64(3)
)

var (
	bktBlocks    = []byte("blocks")
	bktHashIndex = []byte("hash_index")
	bktTxIndex   = []byte("tx_index")
	bktChainwork = []byte("chainwork")
	bktSnapshots = []byte("state_snapshots")
	bktUndo      = []byte("undo_records")
	bktMeta      = []byte("meta")

	keyTipHeight     = []byte("tip_height")
	keySchemaVersion = []byte("schema_version")
)

// BlockUndoRecord stores account states before a block was applied, allowing rapid rollback [C-24, C-25]
type BlockUndoRecord struct {
	Height   int                     `json:"height"`
	PrevAccs map[string]AccountState `json:"prev_accs"` // Accounts modified by this block, stored as they were before
}

// cloneBlockUndoRecord creates a deep copy of a BlockUndoRecord to ensure thread-safe usage [HIGH-01].
func cloneBlockUndoRecord(u *BlockUndoRecord) *BlockUndoRecord {
	if u == nil {
		return nil
	}
	res := &BlockUndoRecord{
		Height:   u.Height,
		PrevAccs: make(map[string]AccountState, len(u.PrevAccs)),
	}
	for k, v := range u.PrevAccs {
		res.PrevAccs[k] = cloneAccountState(v)
	}
	return res
}

func uint64ToBytes(v uint64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, v)
	return b
}

func bytesToUint64(b []byte) uint64 {
	if len(b) < 8 {
		return 0
	}
	return binary.BigEndian.Uint64(b)
}

func encodeTxLocation(height uint64, txIdx uint64) []byte {
	buf := make([]byte, 16)
	binary.BigEndian.PutUint64(buf[0:8], height)
	binary.BigEndian.PutUint64(buf[8:16], txIdx)
	return buf
}

// OpenStoreReadOnly opens an existing bbolt database in strictly read-only mode [F4].
// It guarantees zero mutations or writes are made to the database file before network
// identity and genesis validation are complete.
func OpenStoreReadOnly(path string) (*bolt.DB, error) {
	db, err := bolt.Open(path, 0600, &bolt.Options{
		Timeout:  3 * time.Second,
		ReadOnly: true,
	})
	if err != nil {
		return nil, err
	}
	return db, nil
}

// OpenStore opens or initializes the bbolt database and creates required buckets [C-25]
func OpenStore(path string) (*bolt.DB, error) {
	if dir := filepath.Dir(path); dir != "" {
		_ = os.MkdirAll(dir, 0755)
	}
	db, err := bolt.Open(path, 0600, &bolt.Options{
		Timeout: 3 * time.Second,
	})
	if err != nil {
		return nil, err
	}

	err = db.Update(func(tx *bolt.Tx) error {
		buckets := [][]byte{
			bktBlocks,
			bktHashIndex,
			bktTxIndex,
			bktChainwork,
			bktSnapshots,
			bktUndo,
			bktMeta,
		}

		for _, bkt := range buckets {
			if _, err := tx.CreateBucketIfNotExists(bkt); err != nil {
				return err
			}
		}

		return nil
	})
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("initialize store buckets: %w", err)
	}

	return db, nil
}

// MarkDBInvalid renames an invalid database so it is preserved for analysis.
func MarkDBInvalid(dbPath string) error {
	if _, err := os.Stat(dbPath); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("stat database %q: %w", dbPath, err)
	}

	invalidName := fmt.Sprintf(
		"%s.invalid-%d",
		dbPath,
		time.Now().UnixNano(),
	)

	if err := os.Rename(dbPath, invalidName); err != nil {
		return fmt.Errorf(
			"failed to quarantine database %q as %q: %w",
			dbPath,
			invalidName,
			err,
		)
	}

	fmt.Printf(
		"[!] Renamed invalid database %s -> %s\n",
		dbPath,
		invalidName,
	)
	return nil
}

// appendBucketFillPercent is the page fill used for buckets keyed by big-endian height (blocks,
// undo records, chainwork). Their keys only grow, so bbolt's default split at 50 % would leave
// every page half empty; 90 % keeps room for the occasional in-place rewrite of the tip.
const appendBucketFillPercent = 0.9

// writeBucket returns the named bucket of a write transaction, with appendBucketFillPercent set on
// the height-keyed buckets. FillPercent belongs to the bucket handle, so it is set on every write
// transaction; hash-keyed buckets keep the default because their inserts are random.
func writeBucket(tx *bolt.Tx, name []byte) *bolt.Bucket {
	bkt := tx.Bucket(name)
	if bkt == nil {
		return nil
	}
	switch string(name) {
	case string(bktBlocks), string(bktUndo), string(bktChainwork):
		bkt.FillPercent = appendBucketFillPercent
	}
	return bkt
}

// undoPruneBatch bounds how many backlog undo records one write transaction deletes when a store
// written by an older version is opened, so the cleanup never builds one huge transaction.
const undoPruneBatch = 1000

// pruneUndoBelow deletes the undo records of heights at or below tip-UndoRecordRetention, keeping
// exactly the retention window (tip-UndoRecordRetention, tip] that reorganizations may need. It
// deletes at most limit records (0 = no limit) and returns how many it removed.
func pruneUndoBelow(tx *bolt.Tx, tip int, limit int) (int, error) {
	if tip <= UndoRecordRetention {
		return 0, nil
	}
	bkt := writeBucket(tx, bktUndo)
	if bkt == nil {
		return 0, nil
	}
	cutoff := uint64(tip - UndoRecordRetention)
	c := bkt.Cursor()
	removed := 0
	// Keys are big-endian heights, so the cursor walks them in height order. Restart from First
	// after each delete: a bbolt cursor may skip the next key once the current one is deleted.
	for k, _ := c.First(); len(k) == 8 && bytesToUint64(k) <= cutoff; k, _ = c.First() {
		if limit > 0 && removed >= limit {
			break
		}
		if err := c.Delete(); err != nil {
			return removed, err
		}
		removed++
	}
	return removed, nil
}

// pruneUndoBacklog removes undo records left outside the retention window by earlier versions,
// in batches of undoPruneBatch per transaction. It runs once when a stored chain is opened.
func (bc *Blockchain) pruneUndoBacklog() (int, error) {
	if len(bc.Chain) == 0 {
		return 0, nil
	}
	tip := bc.Chain[len(bc.Chain)-1].Index
	if tip <= UndoRecordRetention {
		return 0, nil
	}
	db, release, err := bc.acquireStoreDB()
	if err != nil {
		return 0, err
	}
	defer release()
	total := 0
	for {
		var n int
		if err := db.Update(func(tx *bolt.Tx) error {
			var err error
			n, err = pruneUndoBelow(tx, tip, undoPruneBatch)
			return err
		}); err != nil {
			return total, err
		}
		total += n
		if n < undoPruneBatch {
			return total, nil
		}
	}
}

// errStoreClosed is returned by acquireStoreDB after Close: a late query must not reopen the file.
var errStoreClosed = errors.New("persistent store is closed")

// acquireStoreDB returns the bbolt handle, opening and caching it on first use [C-25], together
// with a release function the caller must call once its View/Update has returned. Until then
// bc.dbMu stays read-locked, so Close waits for in-flight queries instead of closing the handle
// under them. After Close it returns errStoreClosed rather than reopening the database.
//
// Lock order is bc.Lock before bc.dbMu. Do not call acquireStoreDB again while holding a handle:
// a nested read lock deadlocks once Close is waiting for the write lock.
func (bc *Blockchain) acquireStoreDB() (*bolt.DB, func(), error) {
	bc.dbMu.RLock()
	if bc.db != nil {
		return bc.db, bc.dbMu.RUnlock, nil
	}
	bc.dbMu.RUnlock()

	bc.dbMu.Lock()
	if bc.db == nil {
		if err := bc.openStoreDBLocked(); err != nil {
			bc.dbMu.Unlock()
			return nil, nil, err
		}
	}
	bc.dbMu.Unlock()

	bc.dbMu.RLock()
	if bc.db == nil { // closed between the two locks
		bc.dbMu.RUnlock()
		return nil, nil, errStoreClosed
	}
	return bc.db, bc.dbMu.RUnlock, nil
}

// isStoreFailed reports whether persistence was disabled (in-memory mode or a failed open).
func (bc *Blockchain) isStoreFailed() bool {
	bc.dbMu.RLock()
	defer bc.dbMu.RUnlock()
	return bc.storeFailed
}

// hasOpenStoreDB reports whether the bbolt handle is currently open.
func (bc *Blockchain) hasOpenStoreDB() bool {
	bc.dbMu.RLock()
	defer bc.dbMu.RUnlock()
	return bc.db != nil
}

// openStoreDBLocked opens the store into bc.db; the caller holds bc.dbMu for writing.
func (bc *Blockchain) openStoreDBLocked() error {
	if bc.dbClosed {
		return errStoreClosed
	}
	if bc.storeFailed {
		return fmt.Errorf("persistent store is disabled or unavailable")
	}
	path := bc.StoragePath
	if path == ":memory:" || path == "IN_MEMORY" {
		bc.storeFailed = true
		return fmt.Errorf("in-memory mode")
	}
	if path == "" {
		path = GetDBPath()
	}
	db, err := OpenStore(path)
	if err != nil {
		if errors.Is(err, bboltErrors.ErrInvalid) {
			if quarantineErr := MarkDBInvalid(path); quarantineErr != nil {
				return fmt.Errorf(
					"open database %q: %w; quarantine failed: %v",
					path,
					err,
					quarantineErr,
				)
			}
		}

		return fmt.Errorf(
			"open database %q: %w",
			path,
			err,
		)
	}
	bc.db = db
	return nil
}

// SaveBlockToStore appends a single new block and its index metadata to the store atomically [C-25]
func (bc *Blockchain) SaveBlockToStore(b *Block, undo *BlockUndoRecord) error {
	if b == nil {
		return fmt.Errorf("cannot store nil block")
	}
	calcHash, err := b.CalculateHashWithError()
	if err != nil {
		return fmt.Errorf("cannot store block #%d: hash computation failed: %w", b.Index, err)
	}
	if b.Hash == "" || b.Hash != calcHash {
		return fmt.Errorf("cannot store block #%d: hash mismatch (got %s, calculated %s)", b.Index, b.Hash, calcHash)
	}

	db, release, err := bc.acquireStoreDB()
	if err != nil {
		return fmt.Errorf("failed to get store: %w", err)
	}
	defer release()

	err = db.Update(func(tx *bolt.Tx) error {
		hBytes := uint64ToBytes(uint64(b.Index))

		// 1. Serialize block
		bData, err := json.Marshal(b)
		if err != nil {
			return err
		}
		if err := writeBucket(tx, bktBlocks).Put(hBytes, encodeRecord(bData)); err != nil {
			return err
		}

		// 2. Hash index
		if err := tx.Bucket(bktHashIndex).Put([]byte(b.Hash), hBytes); err != nil {
			return err
		}

		// 3. Tx index
		for txIdx, t := range b.Transactions {
			loc := encodeTxLocation(uint64(b.Index), uint64(txIdx))
			if err := tx.Bucket(bktTxIndex).Put([]byte(t.HashHex()), loc); err != nil {
				return err
			}
		}

		// 4. Persist the already-computed cumulative chainwork.
		// The caller owns the cache update; storage must not increment it again.
		work := bc.cachedWork
		if work == nil {
			work = CalculateChainwork(bc.Chain)
		}
		if work == nil || work.Sign() <= 0 {
			return fmt.Errorf("invalid cumulative chainwork at block #%d", b.Index)
		}

		workBytes := append([]byte(nil), work.Bytes()...)
		if err := writeBucket(tx, bktChainwork).Put(hBytes, workBytes); err != nil {
			return err
		}

		// 5. Serialize undo record in the transaction.
		// Update the in-memory undo cache only after the transaction commits.
		var undoData []byte
		if undo != nil {
			undoData, err = json.Marshal(undo)
			if err != nil {
				return fmt.Errorf("marshal undo record for block #%d: %w", b.Index, err)
			}
			if err := writeBucket(tx, bktUndo).Put(hBytes, encodeStateRecord(undoData)); err != nil {
				return fmt.Errorf("persist undo record for block #%d: %w", b.Index, err)
			}
		}

		// 6. State snapshot cadence
		if b.Index%SnapshotInterval == 0 && bc.State != nil {
			sData, err := json.Marshal(bc.State)
			if err != nil {
				return fmt.Errorf("marshal state snapshot for block #%d: %w", b.Index, err)
			}
			if err := tx.Bucket(bktSnapshots).Put(hBytes, encodeStateRecord(sData)); err != nil {
				return fmt.Errorf("persist state snapshot for block #%d: %w", b.Index, err)
			}
		}

		// 7. Update tip height
		if err := tx.Bucket(bktMeta).Put(keyTipHeight, hBytes); err != nil {
			return err
		}

		// 8. Prune every undo record past the retention horizon, not only the one that just left
		// it, so records left by full saves or older versions do not accumulate.
		// As before, a failed prune does not fail the block save.
		_, _ = pruneUndoBelow(tx, b.Index, 0)

		return nil
	})
	if err != nil {
		return err
	}

	if undo != nil {
		bc.undoLock.Lock()
		if bc.undoHistory == nil {
			bc.undoHistory = make(map[int]*BlockUndoRecord)
		}
		bc.undoHistory[b.Index] = undo
		if b.Index > UndoRecordRetention {
			delete(bc.undoHistory, b.Index-UndoRecordRetention)
		}
		bc.undoLock.Unlock()
	}

	return nil
}

// hasPersistentStore reports whether the chain is backed by a database file that acquireStoreDB can
// return: one that is already open, or a configured file path whose store has not failed.
func (bc *Blockchain) hasPersistentStore() bool {
	bc.dbMu.RLock()
	defer bc.dbMu.RUnlock()
	if bc.db != nil {
		return true
	}
	return !bc.storeFailed && bc.StoragePath != "" && bc.StoragePath != ":memory:" && bc.StoragePath != "IN_MEMORY"
}

// GetBlockUndoRecord retrieves an undo record from in-memory cache or persistent bbolt store [C-24, HIGH-01].
// Loading a chain leaves the cache empty and the store closed, so the store is opened here on
// demand. Otherwise the first reorganization after a restart would find no record and rebuild the
// whole state from Genesis. The caller must not hold a handle from acquireStoreDB.
func (bc *Blockchain) GetBlockUndoRecord(height int) (*BlockUndoRecord, error) {
	bc.undoLock.RLock()
	if bc.undoHistory != nil {
		if u, ok := bc.undoHistory[height]; ok && u != nil {
			rec := cloneBlockUndoRecord(u)
			bc.undoLock.RUnlock()
			return rec, nil
		}
	}
	bc.undoLock.RUnlock()
	if !bc.hasPersistentStore() {
		return nil, fmt.Errorf("undo record for block %d not found", height)
	}
	db, release, err := bc.acquireStoreDB()
	if err != nil {
		return nil, fmt.Errorf("undo record for block %d not available: %w", height, err)
	}
	defer release()

	var undo *BlockUndoRecord
	err = db.View(func(tx *bolt.Tx) error {
		bkt := tx.Bucket(bktUndo)
		if bkt == nil {
			return fmt.Errorf("undo bucket missing")
		}
		data := bkt.Get(uint64ToBytes(uint64(height)))
		if data == nil {
			return fmt.Errorf("no record stored")
		}
		var u BlockUndoRecord
		if err := unmarshalRecord(data, &u); err != nil {
			return err
		}
		undo = &u
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("undo record for block %d not found: %w", height, err)
	}
	return undo, nil
}

func decodeTxLocation(buf []byte) (uint64, uint64, error) {
	if len(buf) < 16 {
		return 0, 0, fmt.Errorf("invalid tx location length: %d", len(buf))
	}
	h := binary.BigEndian.Uint64(buf[0:8])
	idx := binary.BigEndian.Uint64(buf[8:16])
	return h, idx, nil
}

// GetBlockByHash retrieves a block by its block hash using bktHashIndex in O(1) [N-21, C-25, T9]
//
// It takes bc.Lock.RLock for the in-memory fallback, so callers that already hold bc.Lock must
// use GetBlockByHashUnsafe: a second RLock on the same goroutine blocks behind any pending
// writer (for example ResolveFork) and deadlocks the node.
func (bc *Blockchain) GetBlockByHash(hash string) (*Block, error) {
	cleanHash, err := normalizeBlockHash(hash)
	if err != nil {
		return nil, err
	}
	if found := bc.lookupStoredBlockByHash(cleanHash); found != nil {
		return found, nil
	}

	bc.Lock.RLock()
	defer bc.Lock.RUnlock()
	if found := bc.findRecentBlockByHashUnsafe(cleanHash); found != nil {
		return found, nil
	}
	return nil, fmt.Errorf("block with hash %s not found", hash)
}

// GetBlockByHashUnsafe is GetBlockByHash for callers that already hold bc.Lock (read or write).
// It never acquires bc.Lock itself.
func (bc *Blockchain) GetBlockByHashUnsafe(hash string) (*Block, error) {
	cleanHash, err := normalizeBlockHash(hash)
	if err != nil {
		return nil, err
	}
	if found := bc.lookupStoredBlockByHash(cleanHash); found != nil {
		return found, nil
	}
	if found := bc.findRecentBlockByHashUnsafe(cleanHash); found != nil {
		return found, nil
	}
	return nil, fmt.Errorf("block with hash %s not found", hash)
}

func normalizeBlockHash(hash string) (string, error) {
	cleanHash := strings.ToLower(strings.TrimSpace(hash))
	if len(cleanHash) != 64 || !isHex(cleanHash) {
		return "", fmt.Errorf("invalid block hash format: %s", hash)
	}
	return cleanHash, nil
}

// lookupStoredBlockByHash queries the persistent bktHashIndex in O(1); nil when absent or unavailable.
func (bc *Blockchain) lookupStoredBlockByHash(cleanHash string) *Block {
	db, release, err := bc.acquireStoreDB()
	if err != nil {
		return nil
	}
	defer release()
	var found *Block
	_ = db.View(func(tx *bolt.Tx) error {
		bktH := tx.Bucket(bktHashIndex)
		if bktH == nil {
			return nil
		}
		hBytes := bktH.Get([]byte(cleanHash))
		if hBytes == nil {
			return nil
		}
		bktB := tx.Bucket(bktBlocks)
		if bktB == nil {
			return nil
		}
		bData := bktB.Get(hBytes)
		if bData == nil {
			return nil
		}
		var b Block
		if err := unmarshalRecord(bData, &b); err == nil {
			found = &b
		}
		return nil
	})
	return found
}

// findRecentBlockByHashUnsafe scans the last 200 in-memory blocks [T9]; the caller holds bc.Lock.
func (bc *Blockchain) findRecentBlockByHashUnsafe(cleanHash string) *Block {
	start := len(bc.Chain) - 1
	bound := start - 200
	if bound < 0 {
		bound = 0
	}
	for i := start; i >= bound; i-- {
		if strings.EqualFold(bc.Chain[i].Hash, cleanHash) {
			b := bc.Chain[i]
			return &b
		}
	}
	return nil
}

// GetTransactionByHash retrieves a transaction, its block index, timestamp, and block hash in O(1) using bktTxIndex [N-21, C-25, T9]
func (bc *Blockchain) GetTransactionByHash(txHash string) (*Transaction, int, int64, string, error) {
	cleanHash := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(txHash), "0x"))
	if len(cleanHash) != 64 || !isHex(cleanHash) {
		return nil, -1, 0, "", fmt.Errorf("invalid transaction hash format: %s", txHash)
	}

	// 1. Check mempool first under RLock
	bc.Lock.RLock()
	for _, tx := range bc.Mempool {
		if strings.EqualFold(tx.HashHex(), cleanHash) {
			tCopy := tx
			bc.Lock.RUnlock()
			return &tCopy, -1, time.Now().Unix(), "", nil
		}
	}
	bc.Lock.RUnlock()

	// 2. Query persistent store bktTxIndex in O(1)
	db, release, err := bc.acquireStoreDB()
	if err == nil {
		var foundTx *Transaction
		var blockIdx int = -1
		var blockTimestamp int64 = 0
		var blockHash string

		viewErr := db.View(func(tx *bolt.Tx) error {
			bktT := tx.Bucket(bktTxIndex)
			if bktT == nil {
				return fmt.Errorf("tx index missing")
			}
			locBytes := bktT.Get([]byte(cleanHash))
			if locBytes == nil {
				return fmt.Errorf("tx not found in index")
			}
			h, txIdx, err := decodeTxLocation(locBytes)
			if err != nil {
				return err
			}

			bktB := tx.Bucket(bktBlocks)
			if bktB == nil {
				return fmt.Errorf("blocks bucket missing")
			}
			bData := bktB.Get(uint64ToBytes(h))
			if bData == nil {
				return fmt.Errorf("block not found for height %d", h)
			}
			var b Block
			if err := unmarshalRecord(bData, &b); err != nil {
				return err
			}
			if int(txIdx) >= len(b.Transactions) {
				return fmt.Errorf("transaction index out of bounds")
			}
			tCopy := b.Transactions[txIdx]
			foundTx = &tCopy
			blockIdx = b.Index
			blockTimestamp = b.Timestamp
			blockHash = b.Hash
			return nil
		})
		// Release before the in-memory fallback takes bc.Lock (lock order is bc.Lock, then dbMu).
		release()

		if viewErr == nil && foundTx != nil {
			return foundTx, blockIdx, blockTimestamp, blockHash, nil
		}
	}

	// 3. Fallback: Search recent in-memory chain under RLock bounded to last 50 blocks [T9]
	bc.Lock.RLock()
	defer bc.Lock.RUnlock()
	chainLen := len(bc.Chain)
	start := chainLen - 1
	bound := start - 50
	if bound < 0 {
		bound = 0
	}
	for i := start; i >= bound; i-- {
		b := bc.Chain[i]
		for _, t := range b.Transactions {
			if strings.EqualFold(t.HashHex(), cleanHash) {
				tCopy := t
				return &tCopy, b.Index, b.Timestamp, b.Hash, nil
			}
		}
	}

	return nil, -1, 0, "", fmt.Errorf("transaction %s not found", txHash)
}
