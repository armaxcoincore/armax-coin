//go:build testhooks

package wallet

import (
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
)

// TestEstimateMinMempoolFee_DoesNotRequirePrivateKeyOrSigning verifies that
// EstimateMinMempoolFeeAtHeight computes exact relay fees using only public address/pubkey
// metadata and a zero placeholder ML-DSA-65 signature (never invoking PrivateKey.Sign).
func TestEstimateMinMempoolFee_DoesNotRequirePrivateKeyOrSigning(t *testing.T) {
	core.LockNetworkForTesting(t)
	core.SetMempoolBinaryFeeActivationHeight(-1)
	t.Cleanup(core.ResetMempoolBinaryFeeActivationHeightOverride)

	w, err := NewWallet()
	if err != nil {
		t.Fatalf("NewWallet: %v", err)
	}
	defer w.Zeroize()

	recipient, err := NewWallet()
	if err != nil {
		t.Fatalf("NewWallet recipient: %v", err)
	}
	defer recipient.Zeroize()

	// Public-only wallet with PrivateKey == nil must compute the exact same fee as a live signed tx.
	pubOnly := &Wallet{
		Address:   w.Address,
		PublicKey: w.PublicKey,
	}

	estJSON := EstimateMinMempoolFeeAtHeight(pubOnly, recipient.Address, 2*core.CoinUnit, 1, 0)
	signed := core.Transaction{
		Sender:    w.Address,
		SenderPub: w.PublicKey,
		Recipient: recipient.Address,
		Amount:    2 * core.CoinUnit,
		Fee:       estJSON,
		Nonce:     1,
	}
	if err := signed.Sign(w.PrivateKey); err != nil {
		t.Fatalf("signed.Sign: %v", err)
	}
	wantJSON := core.CalculateMinMempoolFee(core.FeeEffectiveTxSize(&signed, 0))
	if estJSON != wantJSON {
		t.Fatalf("JSON fee estimate (PrivateKey=nil) = %d, want %d", estJSON, wantJSON)
	}

	// Binary fee activation height: pub-only estimate must match exact signed TxBinaryV1 relay fee.
	core.SetMempoolBinaryFeeActivationHeight(10)
	estBin := EstimateMinMempoolFeeAtHeight(pubOnly, recipient.Address, 2*core.CoinUnit, 1, 10)
	signed.Fee = estBin
	signed.InvalidateCache()
	if err := signed.Sign(w.PrivateKey); err != nil {
		t.Fatalf("signed.Sign binary: %v", err)
	}
	wantBin := core.CalculateMinMempoolFee(core.FeeEffectiveTxSize(&signed, 10))
	if estBin != wantBin {
		t.Fatalf("binary fee estimate (PrivateKey=nil) = %d, want %d", estBin, wantBin)
	}
}
