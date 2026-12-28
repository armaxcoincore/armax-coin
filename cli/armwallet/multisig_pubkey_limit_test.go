package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadPubkeyArg_BoundsFileSize(t *testing.T) {
	dir := t.TempDir()

	smallPath := filepath.Join(dir, "small.pub")
	want := strings.Repeat("ab", 1952)
	if err := os.WriteFile(smallPath, []byte("  "+want+"\n"), 0600); err != nil {
		t.Fatalf("write small pubkey: %v", err)
	}
	got, err := readPubkeyArg("@" + smallPath)
	if err != nil {
		t.Fatalf("readPubkeyArg(small) failed: %v", err)
	}
	if got != want {
		t.Fatalf("readPubkeyArg(small) returned mismatched hex (len=%d)", len(got))
	}

	oversizedPath := filepath.Join(dir, "oversized.pub")
	if err := os.WriteFile(oversizedPath, bytes.Repeat([]byte("a"), maxPubkeyFileSize+1), 0600); err != nil {
		t.Fatalf("write oversized pubkey: %v", err)
	}
	if _, err := readPubkeyArg("@" + oversizedPath); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected oversized pubkey file rejection, got: %v", err)
	}
}
