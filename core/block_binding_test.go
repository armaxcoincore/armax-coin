package core

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// bindingTestTxs returns a coinbase followed by n-1 user transactions.
func bindingTestTxs(n int) []Transaction {
	txs := make([]Transaction, n)
	for i := range txs {
		sender := TestnetGenesisMiner
		if i == 0 {
			sender = "SYSTEM"
		}
		txs[i] = Transaction{
			Sender:    sender,
			Recipient: TestnetGenesisMiner,
			Amount:    int64(1000 + i),
			Nonce:     int64(i + 1),
			Signature: fmt.Sprintf("SIG_%d", i),
		}
	}
	return txs
}

func bindingTestBlock(t *testing.T, netID string, txs []Transaction) (Block, string) {
	t.Helper()
	b := Block{
		Index:        7,
		Timestamp:    1_700_000_000,
		Transactions: txs,
		PrevHash:     strings.Repeat("ab", 32),
		MerkleRoot:   CalculateMerkleRootForNetwork(txs, netID),
		Miner:        TestnetGenesisMiner,
		Target:       fmt.Sprintf("%064x", DifficultyToTarget(3)),
		Difficulty:   3,
	}
	calcHash, err := b.CalculateHashWithError()
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	b.Hash = calcHash
	return b, calcHash
}

func TestMerkleRootWithTailCheck_MatchesConsensusRoot(t *testing.T) {
	netID := TestnetProfile.NetworkID
	for n := 0; n <= 9; n++ {
		txs := bindingTestTxs(n)
		root, ambiguous := merkleRootWithTailCheck(txs, netID)
		if want := CalculateMerkleRootForNetwork(txs, netID); root != want {
			t.Fatalf("n=%d: root %s, consensus root %s", n, root, want)
		}
		if ambiguous {
			t.Fatalf("n=%d: distinct transactions reported as ambiguous", n)
		}
	}
}

func TestCheckHeaderBinding(t *testing.T) {
	netID := TestnetProfile.NetworkID

	cases := []struct {
		name    string
		txCount int
		mutate  func(b *Block)
		mutated bool
	}{
		{name: "unchanged block", txCount: 3, mutate: func(*Block) {}},
		{name: "explicit standard type", txCount: 2, mutate: func(b *Block) { b.Transactions[1].Type = TxTypeStandard }},
		{name: "hash field", txCount: 1, mutate: func(b *Block) { b.Hash = strings.Repeat("0", 64) }, mutated: true},
		{name: "transactions removed", txCount: 2, mutate: func(b *Block) { b.Transactions = nil }, mutated: true},
		{name: "amount changed", txCount: 2, mutate: func(b *Block) { b.Transactions[1].Amount++ }, mutated: true},
		{name: "difficulty field", txCount: 1, mutate: func(b *Block) { b.Difficulty++ }, mutated: true},
		{name: "time lock on standard tx", txCount: 2, mutate: func(b *Block) { b.Transactions[1].TimeLock = 5 }, mutated: true},
		{name: "preimage on coinbase", txCount: 1, mutate: func(b *Block) { b.Transactions[0].Preimage = "00" }, mutated: true},
		{name: "empty target", txCount: 1, mutate: func(b *Block) { b.Target = "" }, mutated: true},
		{name: "uppercase target", txCount: 1, mutate: func(b *Block) { b.Target = strings.ToUpper(b.Target) }, mutated: true},
		{name: "short target", txCount: 1, mutate: func(b *Block) { b.Target = b.Target[1:] }, mutated: true},
		{name: "lowercase coinbase sender", txCount: 1, mutate: func(b *Block) { b.Transactions[0].Sender = "system" }, mutated: true},
		{name: "mixed-case second sender", txCount: 2, mutate: func(b *Block) { b.Transactions[1].Sender = "System" }, mutated: true},
		{
			name:    "uppercase recipient",
			txCount: 2,
			mutate:  func(b *Block) { b.Transactions[1].Recipient = strings.ToUpper(b.Transactions[1].Recipient) },
			mutated: true,
		},
		{
			name:    "odd tail leaf duplicated",
			txCount: 3,
			mutate:  func(b *Block) { b.Transactions = append(b.Transactions, b.Transactions[2]) },
			mutated: true,
		},
		{
			name:    "odd inner level duplicated",
			txCount: 6,
			mutate:  func(b *Block) { b.Transactions = append(b.Transactions, b.Transactions[4], b.Transactions[5]) },
			mutated: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, calcHash := bindingTestBlock(t, netID, bindingTestTxs(tc.txCount))
			tc.mutate(&b)
			err := CheckHeaderBinding(&b, calcHash, netID)
			if tc.mutated && !errors.Is(err, ErrMutatedBlock) {
				t.Fatalf("expected ErrMutatedBlock, got %v", err)
			}
			if !tc.mutated && err != nil {
				t.Fatalf("expected a bound block, got %v", err)
			}
		})
	}
}

// TestCheckHeaderBinding_EquivalentEncodingsKeepHeader shows why an empty Target and changed case
// are treated as altered copies: each keeps the header hash of the original block.
func TestCheckHeaderBinding_EquivalentEncodingsKeepHeader(t *testing.T) {
	netID := TestnetProfile.NetworkID
	for name, mutate := range map[string]func(*Block){
		"empty target":     func(b *Block) { b.Target = "" },
		"coinbase sender":  func(b *Block) { b.Transactions[0].Sender = "system" },
		"recipient casing": func(b *Block) { b.Transactions[1].Recipient = strings.ToUpper(b.Transactions[1].Recipient) },
	} {
		b, calcHash := bindingTestBlock(t, netID, bindingTestTxs(3))
		mutate(&b)
		if got := CalculateMerkleRootForNetwork(b.Transactions, netID); got != b.MerkleRoot {
			t.Fatalf("%s: change altered the merkle root", name)
		}
		if h, _ := b.CalculateHashWithError(); h != calcHash {
			t.Fatalf("%s: change altered the header hash", name)
		}
		if err := CheckHeaderBinding(&b, calcHash, netID); !errors.Is(err, ErrMutatedBlock) {
			t.Fatalf("%s: expected ErrMutatedBlock, got %v", name, err)
		}
	}
}

// TestPreCheckBlockStructure checks the context-free part of PreCheckBlock on a block with no
// known parent: it returns the header hash for a well-formed block and rejects altered bodies.
func TestPreCheckBlockStructure(t *testing.T) {
	bc := &Blockchain{}
	netID := bc.GetNetworkID()

	b, calcHash := bindingTestBlock(t, netID, bindingTestTxs(3))
	got, err := bc.PreCheckBlockStructure(&b)
	if err != nil || got != calcHash {
		t.Fatalf("well-formed block: hash %q err %v, want %q", got, err, calcHash)
	}

	for name, mutate := range map[string]func(*Block){
		"no transactions":    func(b *Block) { b.Transactions = nil },
		"duplicated tail":    func(b *Block) { b.Transactions = append(b.Transactions, b.Transactions[2]) },
		"time lock on tx #1": func(b *Block) { b.Transactions[1].TimeLock = 5 },
		"hash field":         func(b *Block) { b.Hash = strings.Repeat("0", 64) },
	} {
		altered := b
		altered.Transactions = append([]Transaction(nil), b.Transactions...)
		mutate(&altered)
		if _, err := bc.PreCheckBlockStructure(&altered); err == nil {
			t.Fatalf("%s: altered block passed the structural checks", name)
		}
	}
}

// TestPreCheckBlockStructureWithHash checks that a given header hash is used as is, that the block
// must still claim it, and that an empty one is computed.
func TestPreCheckBlockStructureWithHash(t *testing.T) {
	bc := &Blockchain{}
	b, calcHash := bindingTestBlock(t, bc.GetNetworkID(), bindingTestTxs(2))
	for _, given := range []string{calcHash, ""} {
		if got, err := bc.PreCheckBlockStructureWithHash(&b, given); err != nil || got != calcHash {
			t.Fatalf("given %q: hash %q err %v, want %q", given, got, err, calcHash)
		}
	}
	if _, err := bc.PreCheckBlockStructureWithHash(&b, strings.Repeat("0", 64)); err == nil {
		t.Fatalf("block claiming another hash than the computed one passed")
	}
}

// TestCheckHeaderBinding_DuplicatedTailKeepsHeader shows why a duplicated tail is treated as an
// altered copy: it keeps the Merkle root, and with it the header hash, of the original block.
func TestCheckHeaderBinding_DuplicatedTailKeepsHeader(t *testing.T) {
	netID := TestnetProfile.NetworkID
	for _, tc := range []struct {
		n    int
		dups []int
	}{{n: 3, dups: []int{2}}, {n: 6, dups: []int{4, 5}}} {
		b, calcHash := bindingTestBlock(t, netID, bindingTestTxs(tc.n))
		altered := b
		altered.Transactions = append([]Transaction(nil), b.Transactions...)
		for _, i := range tc.dups {
			altered.Transactions = append(altered.Transactions, b.Transactions[i])
		}
		if got := CalculateMerkleRootForNetwork(altered.Transactions, netID); got != b.MerkleRoot {
			t.Fatalf("n=%d: duplicated tail changed the merkle root", tc.n)
		}
		if h, _ := altered.CalculateHashWithError(); h != calcHash {
			t.Fatalf("n=%d: duplicated tail changed the header hash", tc.n)
		}
		if err := CheckHeaderBinding(&altered, calcHash, netID); !errors.Is(err, ErrMutatedBlock) {
			t.Fatalf("n=%d: expected ErrMutatedBlock, got %v", tc.n, err)
		}
	}
}
