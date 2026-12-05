package core

import (
	"context"
	"testing"

	"github.com/armaxcoincore/armax-coin/core/pqsig"
)

// TestIsChainValid_CrossNetworkMultisigAndTreasurySplit builds a Regtest chain that uses the
// treasury split and a multisig spend, then revalidates it with Testnet as the active network.
// IsChainValid resolves the chain's network from its Genesis, so the Regtest rules (treasury
// tx[1], multisig activation, address prefix, transaction hash domain) must still apply although
// the process-wide profile has neither feature.
func TestIsChainValid_CrossNetworkMultisigAndTreasurySplit(t *testing.T) {
	t.Setenv("ARMX_DATA_DIR", t.TempDir())
	t.Setenv("ARMX_TREASURY_SPLIT_END_HEIGHT", "100")
	useRegtestForMultisig(t)

	bc := NewBlockchain(1)
	defer bc.Close()

	keys, pubs := multisigTestKeys(t, 3)
	d, _ := NewMultisigDescriptor(2, pubs)
	msAddr, err := d.Address()
	if err != nil {
		t.Fatalf("Address: %v", err)
	}
	other := newTestAccount(t, "other").Address
	recipient := newTestAccount(t, "recipient").Address

	for _, miner := range []string{msAddr, other} {
		if _, err := bc.MineBlockContext(context.Background(), miner); err != nil {
			t.Fatalf("mine: %v", err)
		}
	}
	spendable := bc.GetSpendableBalance(msAddr)
	if spendable <= 0 {
		t.Fatalf("multisig account has no spendable balance")
	}
	tx := Transaction{Recipient: recipient, Amount: spendable / 2, Fee: CoinUnit / 10, Nonce: 1, Type: TxTypeStandard}
	signMultisigSpend(t, &tx, d, []*pqsig.PrivateKey{keys[0], keys[1]})
	if ok, reason := bc.AddTransaction(tx); !ok {
		t.Fatalf("mempool rejected multisig spend: %s", reason)
	}
	blk, err := bc.MineBlockContext(context.Background(), other)
	if err != nil {
		t.Fatalf("mine spend block: %v", err)
	}
	if len(blk.Transactions) != 3 || !isTreasuryCoinbaseShape(&blk.Transactions[1]) || blk.Transactions[2].SigAlg != SigAlgMultisigMLDSA65 {
		t.Fatalf("spend block must carry coinbase, treasury coinbase and the multisig spend; got %d transactions", len(blk.Transactions))
	}
	if !bc.IsChainValid() {
		t.Fatal("Regtest chain fails revalidation on Regtest")
	}

	if err := SetNetwork("testnet"); err != nil {
		t.Fatalf("SetNetwork(testnet): %v", err)
	}
	if got := bc.GetNetworkID(); got != RegtestProfile.NetworkID {
		t.Fatalf("chain network = %q, want %q from its Genesis", got, RegtestProfile.NetworkID)
	}
	if !bc.IsChainValid() {
		t.Fatal("Regtest chain with treasury split and multisig fails revalidation while Testnet is active")
	}

	// The cross-network replay still rejects a tampered multisig spend.
	tampered := append([]Block(nil), bc.Chain...)
	last := tampered[len(tampered)-1]
	last.Transactions = append([]Transaction(nil), last.Transactions...)
	last.Transactions[2].Amount++
	tampered[len(tampered)-1] = last
	sm := NewStateManager()
	sm.addressNetID = RegtestProfile.NetworkID
	var rejected bool
	for i := range tampered {
		reward := CalculateBlockRewardGivenSupply(tampered[i].Index, CalculateCirculatingSupply(tampered[:i]))
		if err := sm.VerifyAndApplyBlock(&tampered[i], reward, bc.GetCoinbaseMaturity()); err != nil {
			rejected = i == len(tampered)-1
			break
		}
	}
	if !rejected {
		t.Fatal("tampered multisig spend accepted by the cross-network replay")
	}
}
