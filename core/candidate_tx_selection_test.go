package core

import (
	"context"
	"path/filepath"
	"testing"
)

// signedCandidateTx returns a signed payment with the minimum fee.
func signedCandidateTx(t *testing.T, from, to *testAccount, amount, nonce int64) Transaction {
	t.Helper()
	tx := Transaction{
		Sender:    from.Address,
		Recipient: to.Address,
		Amount:    amount,
		Fee:       CalculateMinMempoolFee(12_000),
		Nonce:     nonce,
		Type:      TxTypeStandard,
	}
	if err := tx.Sign(from.PrivKey); err != nil {
		t.Fatalf("sign: %v", err)
	}
	return tx
}

// TestCandidateBlockIncludesPaymentAfterIncomingOne mines a block from a mempool in which an account
// that has sent transactions before first receives a payment and then sends one.
func TestCandidateBlockIncludesPaymentAfterIncomingOne(t *testing.T) {
	LockNetworkForTesting(t)
	setupEasyTargetForMempoolTest(t)
	bc, err := NewBlockchainWithStoragePath(1, filepath.Join(t.TempDir(), "chain.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer bc.Close()
	bc.CoinbaseMaturity = 1
	bc.State.CoinbaseMaturity = 1

	alice, bob, carol := newTestAccount(t, "alice"), newTestAccount(t, "bob"), newTestAccount(t, "carol")
	mine := func(miner string) Block {
		t.Helper()
		block, err := bc.MineBlockContext(context.Background(), miner)
		if err != nil {
			t.Fatalf("mine: %v", err)
		}
		return block
	}
	submit := func(tx Transaction) {
		t.Helper()
		if ok, msg := bc.AddTransaction(tx); !ok {
			t.Fatalf("AddTransaction: %s", msg)
		}
	}
	mine(alice.Address)
	mine(bob.Address)
	submit(signedCandidateTx(t, bob, carol, CoinUnit, 1))
	mine(GenesisMiner)

	incoming := signedCandidateTx(t, alice, bob, CoinUnit, 1)
	outgoing := signedCandidateTx(t, bob, carol, CoinUnit, 2)
	submit(incoming)
	submit(outgoing)
	block := mine(GenesisMiner)
	if got := len(block.Transactions); got != 3 {
		t.Fatalf("block has %d transactions, want the coinbase and both payments", got)
	}
	if block.Transactions[1].HashHex() != incoming.HashHex() || block.Transactions[2].HashHex() != outgoing.HashHex() {
		t.Error("block does not contain the payments in mempool order")
	}
	if got := bc.GetBalance(carol.Address); got != 2*CoinUnit {
		t.Errorf("carol has %d, want %d", got, 2*CoinUnit)
	}
}

// TestSelectCandidateTransactionsMatchesBlockRules compares the selection with the rules that a block
// is checked against, for accounts that receive a payment before they send one.
func TestSelectCandidateTransactionsMatchesBlockRules(t *testing.T) {
	LockNetworkForTesting(t)
	alice, bob, carol := newTestAccount(t, "alice"), newTestAccount(t, "bob"), newTestAccount(t, "carol")
	const maturity = 10
	fee := CalculateMinMempoolFee(12_000)
	rich := AccountState{Balance: 1000 * CoinUnit}

	for _, tc := range []struct {
		name     string
		accounts map[*testAccount]AccountState
		mempool  []Transaction
		want     []int // indexes into mempool
	}{
		{
			name:     "recipient continues its own nonces",
			accounts: map[*testAccount]AccountState{alice: rich, bob: {Balance: 10 * CoinUnit, Nonce: 7}},
			mempool: []Transaction{
				signedCandidateTx(t, alice, bob, CoinUnit, 1),
				signedCandidateTx(t, bob, carol, CoinUnit, 8),
				signedCandidateTx(t, bob, carol, CoinUnit, 9),
			},
			want: []int{0, 1, 2},
		},
		{
			name:     "used nonce of a recipient",
			accounts: map[*testAccount]AccountState{alice: rich, bob: {Balance: 10 * CoinUnit, Nonce: 7}},
			mempool: []Transaction{
				signedCandidateTx(t, alice, bob, CoinUnit, 1),
				signedCandidateTx(t, bob, carol, CoinUnit, 1),
			},
			want: []int{0},
		},
		{
			name: "immature reward of a recipient",
			accounts: map[*testAccount]AccountState{alice: rich, bob: {
				Balance:  50 * CoinUnit,
				Immature: []ImmatureReward{{Amount: 50 * CoinUnit, Height: 0}},
			}},
			mempool: []Transaction{
				signedCandidateTx(t, alice, bob, CoinUnit, 1),
				signedCandidateTx(t, bob, carol, 2*CoinUnit, 1),
			},
			want: []int{0},
		},
		{
			name: "received payment is spendable next to an immature reward",
			accounts: map[*testAccount]AccountState{alice: rich, bob: {
				Balance:  50 * CoinUnit,
				Immature: []ImmatureReward{{Amount: 50 * CoinUnit, Height: 0}},
			}},
			mempool: []Transaction{
				signedCandidateTx(t, alice, bob, 2*CoinUnit+fee, 1),
				signedCandidateTx(t, bob, carol, 2*CoinUnit, 1),
			},
			want: []int{0, 1},
		},
		{
			name: "recipient above the supply limit",
			accounts: map[*testAccount]AccountState{alice: rich, bob: {
				Balance:  MaxSupply,
				Immature: []ImmatureReward{{Amount: MaxSupply, Height: 0}},
			}},
			mempool: []Transaction{
				signedCandidateTx(t, alice, bob, CoinUnit, 1),
				signedCandidateTx(t, alice, carol, CoinUnit, 1),
			},
			want: []int{1},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bc, err := NewBlockchainWithStoragePath(1, filepath.Join(t.TempDir(), "chain.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer bc.Close()
			bc.CoinbaseMaturity = maturity
			bc.State.CoinbaseMaturity = maturity
			bc.State.Lock.Lock()
			for account, state := range tc.accounts {
				bc.State.Accounts[account.AddressHex] = state
			}
			bc.State.Lock.Unlock()

			bc.Lock.Lock()
			defer bc.Lock.Unlock()
			bc.Mempool = tc.mempool
			selected, fees := bc.SelectCandidateTransactionsLocked(0, 0)
			var got []int
			for _, tx := range selected {
				for i := range tc.mempool {
					if tc.mempool[i].HashHex() == tx.HashHex() {
						got = append(got, i)
					}
				}
			}
			if len(got) != len(tc.want) {
				t.Fatalf("selected %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("selected %v, want %v", got, tc.want)
				}
			}
			if want := int64(len(tc.want)) * fee; fees != want {
				t.Errorf("fees = %d, want %d", fees, want)
			}

			// A block with exactly these transactions must be valid.
			height := bc.GetLatestBlockUnsafe().Index + 1
			coinbase := Transaction{Sender: "SYSTEM", Recipient: GenesisMiner, Amount: fees, Nonce: int64(height), Signature: "REWARD_SIG"}
			block := &Block{Index: height, Transactions: append([]Transaction{coinbase}, selected...)}
			if err := bc.State.Clone().VerifyAndApplyBlock(block, 0, maturity); err != nil {
				t.Errorf("block with the selected transactions: %v", err)
			}
		})
	}
}
