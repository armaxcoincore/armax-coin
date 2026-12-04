package core

import (
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// writeSyntheticStore creates a closed store at dir/blockchain.db holding n synthetic blocks and
// returns its path.
func writeSyntheticStore(t *testing.T, dir string, n int) string {
	t.Helper()
	path := filepath.Join(dir, "blockchain.db")
	bc := &Blockchain{StoragePath: path, cachedWork: big.NewInt(1)}
	appendSyntheticBlocks(t, bc, n)
	if err := bc.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return path
}

func fileSize(t *testing.T, path string) int64 {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	return st.Size()
}

// TestCompactStore_PreservesRecordsAndTip checks that compaction keeps every record byte for byte,
// keeps the tip height, shrinks a store with freed pages, and keeps the original as a backup.
func TestCompactStore_PreservesRecordsAndTip(t *testing.T) {
	// Plain records make a store large enough that half-empty pages are worth reclaiming.
	defer SetStoreCompression(StoreCompressionEnabled())
	SetStoreCompression(false)
	path := writeSyntheticStore(t, t.TempDir(), 400)
	before := dumpStoreFile(t, path)

	res, err := CompactStore(path, true)
	if err != nil {
		t.Fatalf("CompactStore: %v", err)
	}
	if !reflect.DeepEqual(dumpStoreFile(t, path), before) {
		t.Fatal("compacted store records differ from the original")
	}
	if res.SizeAfter >= res.SizeBefore {
		t.Fatalf("compacted size %d is not below the original %d", res.SizeAfter, res.SizeBefore)
	}
	if res.BackupPath != path+".bak" || fileSize(t, res.BackupPath) != res.SizeBefore {
		t.Fatalf("backup = %q, want the original kept at %s.bak", res.BackupPath, path)
	}
	if _, err := os.Stat(path + ".compact.tmp"); !os.IsNotExist(err) {
		t.Fatal("temporary compaction file left behind")
	}

	// Without keepBackup the original is removed.
	if _, err := CompactStore(path, false); err != nil {
		t.Fatalf("CompactStore without backup: %v", err)
	}
	if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
		t.Fatal("backup kept although keepBackup was false")
	}
	if !reflect.DeepEqual(dumpStoreFile(t, path), before) {
		t.Fatal("records differ after the second compaction")
	}
}

// TestCompactStore_RefusesLockedDB checks that a store held open by a running node is refused and
// left untouched.
func TestCompactStore_RefusesLockedDB(t *testing.T) {
	path := writeSyntheticStore(t, t.TempDir(), 20)
	size := fileSize(t, path)
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer db.Close()

	_, err = CompactStore(path, true)
	if err == nil || !strings.Contains(err.Error(), "locked") {
		t.Fatalf("CompactStore on a locked store: err = %v, want a locked-store refusal", err)
	}
	if fileSize(t, path) != size {
		t.Fatal("locked store was modified")
	}
	if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
		t.Fatal("backup created for a refused compaction")
	}
}

// TestCompactStore_FailureLeavesOriginalIntact checks that when the compacted copy cannot be
// written the original store stays in place, unchanged.
func TestCompactStore_FailureLeavesOriginalIntact(t *testing.T) {
	path := writeSyntheticStore(t, t.TempDir(), 20)
	before := dumpStoreFile(t, path)
	// A non-empty directory where the temporary copy goes makes the copy impossible to create.
	if err := os.MkdirAll(filepath.Join(path+".compact.tmp", "blocker"), 0700); err != nil {
		t.Fatal(err)
	}

	if _, err := CompactStore(path, true); err == nil {
		t.Fatal("CompactStore succeeded although the temporary copy could not be created")
	}
	if !reflect.DeepEqual(dumpStoreFile(t, path), before) {
		t.Fatal("original store changed after a failed compaction")
	}
	if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
		t.Fatal("original moved to backup after a failed compaction")
	}
}

// TestRewriteStoreRecords_ShrinksFileAfterCompaction checks that a compressed rewrite followed by
// compaction leaves a smaller file than the plain store, although the in-place rewrite alone does
// not shrink it.
func TestRewriteStoreRecords_ShrinksFileAfterCompaction(t *testing.T) {
	defer SetStoreCompression(StoreCompressionEnabled())
	SetStoreCompression(false)
	path := writeSyntheticStore(t, t.TempDir(), 400)
	plainSize := fileSize(t, path)

	if n, err := RewriteStoreRecords(path, true); err != nil || n == 0 {
		t.Fatalf("RewriteStoreRecords(compressed): changed=%d err=%v", n, err)
	}
	if rewritten := fileSize(t, path); rewritten < plainSize {
		t.Logf("in-place rewrite already shrank the file (%d -> %d)", plainSize, rewritten)
	}
	res, err := CompactStore(path, false)
	if err != nil {
		t.Fatalf("CompactStore: %v", err)
	}
	if res.SizeAfter >= plainSize {
		t.Fatalf("compressed and compacted size %d is not below the plain store %d", res.SizeAfter, plainSize)
	}
	t.Logf("store size: plain %d, after rewrite+compaction %d", plainSize, res.SizeAfter)
}
