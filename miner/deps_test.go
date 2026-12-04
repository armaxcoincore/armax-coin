package main

import (
	"os/exec"
	"strings"
	"testing"
)

// TestMinerDoesNotLinkNodePackage keeps the miner independent of the node package, so the miner
// binary does not link the P2P and RPC server stack.
func TestMinerDoesNotLinkNodePackage(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not on PATH")
	}
	out, err := exec.Command(goBin, "list", "-deps", ".").Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	for _, pkg := range strings.Fields(string(out)) {
		if pkg == "github.com/armaxcoincore/armax-coin/node" {
			t.Fatal("miner depends on the node package")
		}
	}
}
