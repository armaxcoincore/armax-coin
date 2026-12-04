package core

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"time"

	bolt "go.etcd.io/bbolt"
	bboltErrors "go.etcd.io/bbolt/errors"
)

// compactTxMaxSize bounds the bytes copied per write transaction during compaction so a large
// store never needs one transaction holding the whole copy in memory.
const compactTxMaxSize = 64 << 20

// CompactResult reports the outcome of CompactStore.
type CompactResult struct {
	// SizeBefore and SizeAfter are the store file sizes in bytes.
	SizeBefore, SizeAfter int64
	// BackupPath is where the original file was kept, or "" when it was removed.
	BackupPath string
}

// CompactStore rewrites the closed store at path into a new file with fully packed pages and
// replaces the original with it. bbolt never returns freed pages to the file system, so this is
// the only way to shrink a store after pruning or a record rewrite. The copy is written to
// path+".compact.tmp", synced, and checked (same key count in every bucket, same tip height)
// before an atomic rename. The original is kept as path+".bak" when keepBackup is true. The node
// must be stopped: a store locked by a running node is refused. On any failure the original file
// is left in place and unchanged.
func CompactStore(path string, keepBackup bool) (CompactResult, error) {
	var res CompactResult
	st, err := os.Stat(path)
	if err != nil {
		return res, fmt.Errorf("stat store: %w", err)
	}
	res.SizeBefore = st.Size()

	src, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second, ReadOnly: true})
	if err != nil {
		if errors.Is(err, bboltErrors.ErrTimeout) {
			return res, fmt.Errorf("store %s is locked; stop the node before compacting", path)
		}
		return res, fmt.Errorf("open store: %w", err)
	}
	srcOpen := true
	defer func() {
		if srcOpen {
			_ = src.Close()
		}
	}()

	tmpPath := path + ".compact.tmp"
	if err := os.Remove(tmpPath); err != nil && !os.IsNotExist(err) {
		return res, fmt.Errorf("remove stale %s: %w", tmpPath, err)
	}
	dst, err := bolt.Open(tmpPath, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return res, fmt.Errorf("create compacted copy: %w", err)
	}
	dstOpen := true
	keepTmp := false
	defer func() {
		if dstOpen {
			_ = dst.Close()
		}
		if !keepTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := bolt.Compact(dst, src, compactTxMaxSize); err != nil {
		return res, fmt.Errorf("compact: %w", err)
	}
	if err := dst.Sync(); err != nil {
		return res, fmt.Errorf("sync compacted copy: %w", err)
	}
	if err := verifyCompactedStore(src, dst); err != nil {
		return res, err
	}
	dstOpen = false
	if err := dst.Close(); err != nil {
		return res, fmt.Errorf("close compacted copy: %w", err)
	}
	srcOpen = false
	if err := src.Close(); err != nil {
		return res, fmt.Errorf("close store: %w", err)
	}

	bakPath := path + ".bak"
	if err := os.Remove(bakPath); err != nil && !os.IsNotExist(err) {
		return res, fmt.Errorf("remove old backup %s: %w", bakPath, err)
	}
	if err := os.Rename(path, bakPath); err != nil {
		return res, fmt.Errorf("move original to backup: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		if rbErr := os.Rename(bakPath, path); rbErr != nil {
			keepTmp = true
			return res, fmt.Errorf("install compacted store: %w (restore of original from %s also failed: %v)", err, bakPath, rbErr)
		}
		return res, fmt.Errorf("install compacted store: %w", err)
	}
	if keepBackup {
		res.BackupPath = bakPath
	} else if err := os.Remove(bakPath); err != nil {
		res.BackupPath = bakPath
	}
	if st, err := os.Stat(path); err == nil {
		res.SizeAfter = st.Size()
	}
	return res, nil
}

// verifyCompactedStore checks that dst holds the same top-level buckets with the same number of
// keys as src, and the same tip height record.
func verifyCompactedStore(src, dst *bolt.DB) error {
	counts := func(db *bolt.DB) (map[string]int, []byte, error) {
		m := map[string]int{}
		var tip []byte
		err := db.View(func(tx *bolt.Tx) error {
			return tx.ForEach(func(name []byte, b *bolt.Bucket) error {
				m[string(name)] = b.Stats().KeyN
				if bytes.Equal(name, bktMeta) {
					tip = append([]byte(nil), b.Get(keyTipHeight)...)
				}
				return nil
			})
		})
		return m, tip, err
	}
	sc, sTip, err := counts(src)
	if err != nil {
		return fmt.Errorf("count source records: %w", err)
	}
	dc, dTip, err := counts(dst)
	if err != nil {
		return fmt.Errorf("count compacted records: %w", err)
	}
	if len(sc) != len(dc) {
		return fmt.Errorf("compacted copy has %d buckets, source has %d", len(dc), len(sc))
	}
	for name, n := range sc {
		if dc[name] != n {
			return fmt.Errorf("bucket %s: compacted copy has %d keys, source has %d", name, dc[name], n)
		}
	}
	if !bytes.Equal(sTip, dTip) {
		return errors.New("compacted copy has a different tip height")
	}
	return nil
}
