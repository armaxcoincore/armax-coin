//go:build testhooks

package wallet

import (
	"encoding/hex"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
	"github.com/armaxcoincore/armax-coin/core/pqsig"
)

func useRegtestForMultisigFiles(t *testing.T) {
	t.Helper()
	core.LockNetworkForTesting(t)
	core.SetNetworkForTesting(true)
	t.Cleanup(func() { core.SetNetworkForTesting(false) })
	if err := core.SetNetwork("regtest"); err != nil {
		t.Fatalf("SetNetwork(regtest): %v", err)
	}
	t.Cleanup(func() { _ = core.SetNetwork("testnet") })
}

func multisigCosigners(t *testing.T, n int) ([]*Wallet, []string) {
	t.Helper()
	ws := make([]*Wallet, n)
	pubs := make([]string, n)
	for i := range n {
		w, err := NewWallet()
		if err != nil {
			t.Fatalf("NewWallet: %v", err)
		}
		t.Cleanup(w.Zeroize)
		ws[i] = w
		pubs[i] = w.PublicKey
	}
	return ws, pubs
}

// TestMultisigFiles_TwoOfThreeFlow drives propose -> two independent signatures -> combine and
// checks the final transaction verifies and is bound to the descriptor account.
func TestMultisigFiles_TwoOfThreeFlow(t *testing.T) {
	useRegtestForMultisigFiles(t)
	ws, pubs := multisigCosigners(t, 3)
	df, err := NewMultisigDescriptorFile(2, pubs)
	if err != nil {
		t.Fatalf("NewMultisigDescriptorFile: %v", err)
	}
	if !strings.HasPrefix(df.Address, core.RegtestAddressHRP+"1") || df.Network != "ARMX-REGTEST-1" {
		t.Fatalf("descriptor file network/address = %s %s", df.Network, df.Address)
	}

	recipient := MustNewWallet()
	defer recipient.Zeroize()
	spend, err := NewMultisigSpend(df, recipient.Address, 3*core.CoinUnit, -1, 1)
	if err != nil {
		t.Fatalf("NewMultisigSpend: %v", err)
	}
	if spend.Tx.Fee <= 0 {
		t.Fatalf("projected fee not applied: %d", spend.Tx.Fee)
	}

	// Each cosigner signs its own copy, as on separate offline machines.
	a, b := *spend, *spend
	a.PartialSignatures, b.PartialSignatures = map[string]string{}, map[string]string{}
	if err := a.Sign(ws[0]); err != nil {
		t.Fatalf("cosigner 1 sign: %v", err)
	}
	if err := b.Sign(ws[2]); err != nil {
		t.Fatalf("cosigner 3 sign: %v", err)
	}
	if _, err := CombineMultisigSpends([]*MultisigSpendFile{&a}); err == nil {
		t.Fatalf("one share combined into a 2-of-3 spend")
	}
	tx, err := CombineMultisigSpends([]*MultisigSpendFile{&a, &b})
	if err != nil {
		t.Fatalf("CombineMultisigSpends: %v", err)
	}
	if err := tx.VerifyWithError(); err != nil {
		t.Fatalf("combined spend does not verify: %v", err)
	}
	if tx.Sender != df.Address || tx.HashHex() != spend.TxHash {
		t.Fatalf("combined spend not bound to the proposed transaction")
	}

	outsider := MustNewWallet()
	defer outsider.Zeroize()
	c := *spend
	c.PartialSignatures = map[string]string{}
	if err := c.Sign(outsider); err == nil {
		t.Fatalf("non-cosigner signed the spend")
	}
}

// TestMultisigFiles_TamperAndNetworkGuards verifies edited amounts, inconsistent descriptor files,
// cross-network recipients, and files from another network are refused before signing.
func TestMultisigFiles_TamperAndNetworkGuards(t *testing.T) {
	useRegtestForMultisigFiles(t)
	ws, pubs := multisigCosigners(t, 3)
	df, err := NewMultisigDescriptorFile(2, pubs)
	if err != nil {
		t.Fatalf("NewMultisigDescriptorFile: %v", err)
	}
	recipient := MustNewWallet()
	defer recipient.Zeroize()

	// Recipient from another network.
	payload, _ := core.AddressToHex(recipient.Address)
	if err := core.SetNetwork("mainnet"); err != nil {
		t.Fatalf("SetNetwork(mainnet): %v", err)
	}
	mainnetRecipient, _ := core.HexToAddress(payload)
	if err := core.SetNetwork("regtest"); err != nil {
		t.Fatalf("SetNetwork(regtest): %v", err)
	}
	if _, err := NewMultisigSpend(df, mainnetRecipient, core.CoinUnit, -1, 1); err == nil || !strings.Contains(err.Error(), "rejected before signing") {
		t.Fatalf("expected cross-network recipient rejection, got %v", err)
	}

	// Descriptor file whose address was edited.
	bad := *df
	bad.Address = recipient.Address
	if _, err := bad.ParsedDescriptor(); err == nil {
		t.Fatalf("descriptor file with a swapped address accepted")
	}

	spend, err := NewMultisigSpend(df, recipient.Address, core.CoinUnit, core.CoinUnit, 1)
	if err != nil {
		t.Fatalf("NewMultisigSpend: %v", err)
	}

	// Amount edited after the proposal: tx_hash no longer matches.
	edited := *spend
	edited.Tx.Amount = 100 * core.CoinUnit
	if err := edited.Sign(ws[0]); err == nil {
		t.Fatalf("spend with an edited amount was signed")
	}

	// Spend file from another network.
	foreign := *spend
	foreign.Network = "ARMX-MAINNET-1"
	if err := foreign.Sign(ws[0]); err == nil || !strings.Contains(err.Error(), "belongs to network ARMX-MAINNET-1") {
		t.Fatalf("expected foreign-network spend refusal, got %v", err)
	}

	// Shares for different transactions cannot be combined.
	other, err := NewMultisigSpend(df, recipient.Address, 2*core.CoinUnit, core.CoinUnit, 1)
	if err != nil {
		t.Fatalf("NewMultisigSpend: %v", err)
	}
	s1, s2 := *spend, *other
	s1.PartialSignatures, s2.PartialSignatures = map[string]string{}, map[string]string{}
	_ = s1.Sign(ws[0])
	_ = s2.Sign(ws[1])
	if _, err := CombineMultisigSpends([]*MultisigSpendFile{&s1, &s2}); err == nil {
		t.Fatalf("shares for different transactions were combined")
	}
}

// TestMultisigFiles_StrictSpendValidation verifies that non-standard transaction types, HTLC
// fields, pre-populated signatures, non-canonical descriptor hex, out-of-range amounts/fees/nonces,
// and self-transfers are rejected both during proposal and before offline signing.
func TestMultisigFiles_StrictSpendValidation(t *testing.T) {
	useRegtestForMultisigFiles(t)
	ws, pubs := multisigCosigners(t, 3)
	df, err := NewMultisigDescriptorFile(2, pubs)
	if err != nil {
		t.Fatalf("NewMultisigDescriptorFile: %v", err)
	}
	recipient := MustNewWallet()
	defer recipient.Zeroize()

	// Proposal-time guards in NewMultisigSpend.
	if _, err := NewMultisigSpend(nil, recipient.Address, core.CoinUnit, -1, 1); err == nil {
		t.Fatal("nil descriptor file accepted")
	}
	if _, err := NewMultisigSpend(df, recipient.Address, 0, -1, 1); err == nil {
		t.Fatal("zero amount accepted")
	}
	if _, err := NewMultisigSpend(df, recipient.Address, -1, -1, 1); err == nil {
		t.Fatal("negative amount accepted")
	}
	if _, err := NewMultisigSpend(df, recipient.Address, core.MaxSupply+1, -1, 1); err == nil {
		t.Fatal("amount above MaxSupply accepted")
	}
	if _, err := NewMultisigSpend(df, recipient.Address, core.CoinUnit, 0, 1); err == nil {
		t.Fatal("explicit zero fee accepted")
	}
	if _, err := NewMultisigSpend(df, recipient.Address, core.MaxSupply, core.MinRelayFee, 1); err == nil {
		t.Fatal("amount+fee above MaxSupply accepted")
	}
	if _, err := NewMultisigSpend(df, df.Address, core.CoinUnit, -1, 1); err == nil {
		t.Fatal("self-transfer accepted")
	}
	if _, err := NewMultisigSpend(df, strings.ToUpper(df.Address), core.CoinUnit, -1, 1); err == nil {
		t.Fatal("uppercase self-transfer accepted")
	}

	base, err := NewMultisigSpend(df, recipient.Address, core.CoinUnit, core.CoinUnit, 1)
	if err != nil {
		t.Fatalf("NewMultisigSpend: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(s *MultisigSpendFile)
	}{
		{
			name:   "htlc type",
			mutate: func(s *MultisigSpendFile) { s.Tx.Type = "HTLC_LOCK" },
		},
		{
			name:   "empty type",
			mutate: func(s *MultisigSpendFile) { s.Tx.Type = "" },
		},
		{
			name:   "non-empty hash_lock",
			mutate: func(s *MultisigSpendFile) { s.Tx.HashLock = strings.Repeat("aa", 32) },
		},
		{
			name:   "non-zero time_lock",
			mutate: func(s *MultisigSpendFile) { s.Tx.TimeLock = 1700000000 },
		},
		{
			name:   "non-empty preimage",
			mutate: func(s *MultisigSpendFile) { s.Tx.Preimage = "secret" },
		},
		{
			name:   "pre-populated signature",
			mutate: func(s *MultisigSpendFile) { s.Tx.Signature = "00" },
		},
		{
			name:   "uppercase sender_pub",
			mutate: func(s *MultisigSpendFile) { s.Tx.SenderPub = strings.ToUpper(s.Tx.SenderPub) },
		},
		{
			name:   "zero amount",
			mutate: func(s *MultisigSpendFile) { s.Tx.Amount = 0 },
		},
		{
			name:   "negative amount",
			mutate: func(s *MultisigSpendFile) { s.Tx.Amount = -core.CoinUnit },
		},
		{
			name:   "amount above MaxSupply",
			mutate: func(s *MultisigSpendFile) { s.Tx.Amount = core.MaxSupply + 1; s.Tx.Fee = 0 },
		},
		{
			name:   "negative fee",
			mutate: func(s *MultisigSpendFile) { s.Tx.Fee = -1 },
		},
		{
			name:   "fee above MaxSupply",
			mutate: func(s *MultisigSpendFile) { s.Tx.Fee = core.MaxSupply + 1 },
		},
		{
			name:   "amount plus fee exceeds MaxSupply",
			mutate: func(s *MultisigSpendFile) { s.Tx.Amount = core.MaxSupply; s.Tx.Fee = 1 },
		},
		{
			name:   "amount plus fee int64 overflow",
			mutate: func(s *MultisigSpendFile) { s.Tx.Amount = math.MaxInt64; s.Tx.Fee = 1 },
		},
		{
			name:   "zero nonce",
			mutate: func(s *MultisigSpendFile) { s.Tx.Nonce = 0 },
		},
		{
			name:   "negative nonce",
			mutate: func(s *MultisigSpendFile) { s.Tx.Nonce = -5 },
		},
		{
			name:   "self-transfer lowercase",
			mutate: func(s *MultisigSpendFile) { s.Tx.Recipient = s.Tx.Sender },
		},
		{
			name:   "self-transfer uppercase",
			mutate: func(s *MultisigSpendFile) { s.Tx.Recipient = strings.ToUpper(s.Tx.Sender) },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := *base
			s.PartialSignatures = map[string]string{}
			tc.mutate(&s)
			// Recompute tx_hash so the test exercises field validation, not hash mismatch.
			s.TxHash = s.Tx.HashHex()
			if err := s.Validate(); err == nil {
				t.Fatalf("Validate() accepted %s", tc.name)
			}
			if err := s.Sign(ws[0]); err == nil {
				t.Fatalf("Sign() signed %s", tc.name)
			}
		})
	}

	var nilSpend *MultisigSpendFile
	if err := nilSpend.Validate(); err == nil {
		t.Fatal("nil spend validated")
	}
}

// TestMultisigFiles_VerifyDescriptorAndSummary checks out-of-band descriptor fingerprinting,
// local descriptor verification, and summary quorum/fingerprint formatting.
func TestMultisigFiles_VerifyDescriptorAndSummary(t *testing.T) {
	useRegtestForMultisigFiles(t)
	ws, pubs := multisigCosigners(t, 4)

	dfA, err := NewMultisigDescriptorFile(2, pubs[:3])
	if err != nil {
		t.Fatalf("NewMultisigDescriptorFile A: %v", err)
	}
	// Descriptor B shares cosigner 0 and 1 with A, but replaces cosigner 2 with cosigner 3.
	dfB, err := NewMultisigDescriptorFile(2, []string{pubs[0], pubs[1], pubs[3]})
	if err != nil {
		t.Fatalf("NewMultisigDescriptorFile B: %v", err)
	}
	fpA, err := dfA.Fingerprint()
	if err != nil || len(fpA) != 64 || !isLowerHex(fpA) {
		t.Fatalf("Fingerprint() = %q, err = %v", fpA, err)
	}

	recipient := MustNewWallet()
	defer recipient.Zeroize()
	spend, err := NewMultisigSpend(dfA, recipient.Address, 2*core.CoinUnit, -1, 1)
	if err != nil {
		t.Fatalf("NewMultisigSpend: %v", err)
	}

	summary := spend.Summary()
	if !strings.Contains(summary, "quorum=2-of-3") || !strings.Contains(summary, "desc="+fpA[:16]) {
		t.Fatalf("Summary() missing quorum or descriptor fingerprint: %s", summary)
	}
	if err := spend.VerifyDescriptor(dfA); err != nil {
		t.Fatalf("VerifyDescriptor(matching) failed: %v", err)
	}
	if err := spend.VerifyDescriptor(dfB); err == nil {
		t.Fatal("VerifyDescriptor accepted a different descriptor sharing a cosigner")
	}
	if err := spend.VerifyDescriptor(nil); err == nil {
		t.Fatal("VerifyDescriptor accepted nil descriptor")
	}

	// Ensure Summary() handles corrupted/nil spend files safely without panicking.
	corrupt := *spend
	corrupt.Tx.SenderPub = "not-a-descriptor"
	if got := corrupt.Summary(); !strings.Contains(got, "quorum=invalid") || !strings.Contains(got, "desc=invalid") {
		t.Fatalf("Summary() on invalid descriptor = %s", got)
	}
	var nilSpend *MultisigSpendFile
	if got := nilSpend.Summary(); got == "" {
		t.Fatal("Summary() on nil spend returned empty string")
	}
	_ = ws
}

// TestMultisigFiles_CombineResistsPoisonedSharesAndChecksFullTxEquality verifies that an invalid
// or corrupt earlier partial signature cannot prevent combining valid shares, and that spend files
// differing in any non-signature transaction field are rejected even if tx_hash collides.
func TestMultisigFiles_CombineResistsPoisonedSharesAndChecksFullTxEquality(t *testing.T) {
	useRegtestForMultisigFiles(t)
	ws, pubs := multisigCosigners(t, 3)
	df, err := NewMultisigDescriptorFile(2, pubs)
	if err != nil {
		t.Fatalf("NewMultisigDescriptorFile: %v", err)
	}
	recipient := MustNewWallet()
	defer recipient.Zeroize()

	base, err := NewMultisigSpend(df, recipient.Address, 5*core.CoinUnit, -1, 1)
	if err != nil {
		t.Fatalf("NewMultisigSpend: %v", err)
	}

	// Produce valid shares from cosigner 0, cosigner 1, and cosigner 2.
	valid0, valid1, valid2 := *base, *base, *base
	valid0.PartialSignatures = map[string]string{}
	valid1.PartialSignatures = map[string]string{}
	valid2.PartialSignatures = map[string]string{}
	if err := valid0.Sign(ws[0]); err != nil {
		t.Fatalf("valid0.Sign: %v", err)
	}
	if err := valid1.Sign(ws[1]); err != nil {
		t.Fatalf("valid1.Sign: %v", err)
	}
	if err := valid2.Sign(ws[2]); err != nil {
		t.Fatalf("valid2.Sign: %v", err)
	}

	// Extract signer index of ws[0] from valid0.
	var idx0 string
	for k := range valid0.PartialSignatures {
		idx0 = k
	}

	// Case 1: Poisoned first share for signer idx0 (valid length, forged signature bytes) followed
	// by valid share for idx0 and valid share for ws[2] must still combine cleanly.
	poisoned := *base
	poisoned.PartialSignatures = map[string]string{
		idx0: hex.EncodeToString(make([]byte, pqsig.SignatureSize)),
	}
	tx, err := CombineMultisigSpends([]*MultisigSpendFile{&poisoned, &valid0, &valid2})
	if err != nil {
		t.Fatalf("CombineMultisigSpends blocked by poisoned first share: %v", err)
	}
	if err := tx.VerifyWithError(); err != nil {
		t.Fatalf("combined transaction failed verification: %v", err)
	}

	// Case 2: Poisoned file carrying bad hex, wrong length, out-of-range key, and non-canonical
	// key must not block combining two other valid cosigners.
	malformed := *base
	malformed.PartialSignatures = map[string]string{
		idx0:  "not-valid-hex",
		"99":  "00",
		"bad": "00",
		"00":  "00",
	}
	tx2, err := CombineMultisigSpends([]*MultisigSpendFile{&malformed, &valid1, &valid2})
	if err != nil {
		t.Fatalf("CombineMultisigSpends blocked by malformed partial signatures: %v", err)
	}
	if err := tx2.VerifyWithError(); err != nil {
		t.Fatalf("combined transaction 2 failed verification: %v", err)
	}

	// Case 3: Only poisoned share + 1 valid share is still below quorum and reports ignored shares.
	if _, err := CombineMultisigSpends([]*MultisigSpendFile{&poisoned, &valid2}); err == nil || !strings.Contains(err.Error(), "ignored") {
		t.Fatalf("expected insufficient valid signatures with ignored count, got %v", err)
	}

	// Case 4: Nil spend entry rejected cleanly.
	if _, err := CombineMultisigSpends([]*MultisigSpendFile{&valid0, nil}); err == nil {
		t.Fatal("nil spend entry accepted")
	}

	// Case 5: Spend files carrying hash-colliding non-signature field mutations (e.g. empty Type,
	// TimeLock, Preimage, Signature, or uppercase Bech32 Recipient) must be rejected by
	// CombineMultisigSpends even when tx_hash and partial signatures match, and
	// multisigSpendTxEqual must detect any individual field divergence.
	hashCollidingCases := []struct {
		name   string
		mutate func(*core.Transaction)
	}{
		{"empty type", func(tx *core.Transaction) { tx.Type = "" }},
		{"non-zero time_lock", func(tx *core.Transaction) { tx.TimeLock = 1700000000 }},
		{"non-empty preimage", func(tx *core.Transaction) { tx.Preimage = "extra" }},
		{"pre-populated signature", func(tx *core.Transaction) { tx.Signature = "00" }},
		{"uppercase recipient", func(tx *core.Transaction) { tx.Recipient = strings.ToUpper(tx.Recipient) }},
	}
	for _, tc := range hashCollidingCases {
		mut := valid1
		mut.PartialSignatures = map[string]string{}
		for k, v := range valid1.PartialSignatures {
			mut.PartialSignatures[k] = v
		}
		tc.mutate(&mut.Tx)
		if mut.Tx.HashHex() != base.TxHash {
			t.Fatalf("case %s unexpectedly changed tx_hash", tc.name)
		}
		if multisigSpendTxEqual(&base.Tx, &mut.Tx) {
			t.Fatalf("multisigSpendTxEqual missed %s", tc.name)
		}
		if _, err := CombineMultisigSpends([]*MultisigSpendFile{&valid0, &mut}); err == nil {
			t.Fatalf("CombineMultisigSpends accepted hash-colliding mutation %s", tc.name)
		}
	}

	// Verify multisigSpendTxEqual checks every remaining exported transaction field.
	remainingFields := []struct {
		name   string
		mutate func(*core.Transaction)
	}{
		{"sender", func(tx *core.Transaction) { tx.Sender = recipient.Address }},
		{"sender_pub", func(tx *core.Transaction) { tx.SenderPub = strings.ToUpper(tx.SenderPub) }},
		{"amount", func(tx *core.Transaction) { tx.Amount++ }},
		{"fee", func(tx *core.Transaction) { tx.Fee++ }},
		{"nonce", func(tx *core.Transaction) { tx.Nonce++ }},
		{"sig_alg", func(tx *core.Transaction) { tx.SigAlg = pqsig.SigAlgMLDSA65 }},
		{"hash_lock", func(tx *core.Transaction) { tx.HashLock = strings.Repeat("bb", 32) }},
	}
	if !multisigSpendTxEqual(&base.Tx, &valid0.Tx) {
		t.Fatal("multisigSpendTxEqual returned false for identical transactions")
	}
	for _, tc := range remainingFields {
		copyTx := base.Tx
		tc.mutate(&copyTx)
		if multisigSpendTxEqual(&base.Tx, &copyTx) {
			t.Fatalf("multisigSpendTxEqual missed field %s", tc.name)
		}
	}
}

// TestMultisigFiles_ProjectedFeeConvergenceAndBlockHeight verifies optional blockHeight support
// and fixed-point convergence across a 1,000-byte JSON serialization boundary.
func TestMultisigFiles_ProjectedFeeConvergenceAndBlockHeight(t *testing.T) {
	useRegtestForMultisigFiles(t)
	_, pubs := multisigCosigners(t, 3)
	df, err := NewMultisigDescriptorFile(2, pubs)
	if err != nil {
		t.Fatalf("NewMultisigDescriptorFile: %v", err)
	}
	d, err := df.ParsedDescriptor()
	if err != nil {
		t.Fatalf("ParsedDescriptor: %v", err)
	}
	recipient := MustNewWallet()
	defer recipient.Zeroize()

	feeDefault, err := ProjectedMultisigFee(d, recipient.Address, core.CoinUnit, 1)
	if err != nil {
		t.Fatalf("ProjectedMultisigFee(default): %v", err)
	}
	feeAtHeight, err := ProjectedMultisigFee(d, recipient.Address, core.CoinUnit, 1, 25000)
	if err != nil {
		t.Fatalf("ProjectedMultisigFee(height=25000): %v", err)
	}
	if feeDefault < core.MinRelayFee || feeAtHeight < core.MinRelayFee {
		t.Fatalf("unexpected projected fees: default=%d height25000=%d", feeDefault, feeAtHeight)
	}

	// Construct a real JSON-serialized transaction whose size with Fee=0 is exactly 1,000 bytes
	// (single-pass fee = 1 * MinRelayFee = 1000). Substituting Fee=1000 adds 3 decimal bytes,
	// pushing the JSON size to 1,003 bytes so the converged relay fee must be 2 * MinRelayFee.
	probe := core.Transaction{
		Sender:    df.Address,
		Recipient: recipient.Address,
		Amount:    core.CoinUnit,
		Fee:       0,
		Nonce:     1,
		SigAlg:    pqsig.SigAlgMLDSA65,
		Type:      core.TxTypeStandard,
	}
	baseSize := probe.Size()
	if baseSize >= 1000 {
		t.Fatalf("unexpected baseline probe size %d >= 1000", baseSize)
	}
	probe.Signature = strings.Repeat("a", 1000-baseSize)
	probe.InvalidateCache()
	if got := probe.Size(); got != 1000 {
		t.Fatalf("expected crafted JSON size 1000 at Fee=0, got %d", got)
	}
	if singlePass := core.CalculateMinMempoolFee(probe.Size()); singlePass != core.MinRelayFee {
		t.Fatalf("expected single-pass fee %d at 1000 bytes, got %d", core.MinRelayFee, singlePass)
	}

	converged, err := convergeMinRelayFee(func(fee int64) int {
		probe.Fee = fee
		probe.InvalidateCache()
		return probe.Size()
	})
	if err != nil {
		t.Fatalf("convergeMinRelayFee: %v", err)
	}
	want := 2 * core.MinRelayFee
	if converged != want {
		t.Fatalf("convergeMinRelayFee at 1000-byte JSON boundary = %d, want %d", converged, want)
	}
}

// TestMultisigFiles_ReadMultisigJSONRejectsTrailingData verifies strict single-object JSON decoding.
func TestMultisigFiles_ReadMultisigJSONRejectsTrailingData(t *testing.T) {
	dir := t.TempDir()

	validPath := filepath.Join(dir, "valid.json")
	if err := os.WriteFile(validPath, []byte("{\"version\":1}\n  \t "), 0600); err != nil {
		t.Fatalf("write valid: %v", err)
	}
	var dst struct {
		Version int `json:"version"`
	}
	if err := ReadMultisigJSON(validPath, &dst); err != nil || dst.Version != 1 {
		t.Fatalf("ReadMultisigJSON(valid) = %v, version=%d", err, dst.Version)
	}

	badPayloads := []struct {
		name string
		data string
	}{
		{"second object", `{"version":1}{"version":2}`},
		{"trailing null", `{"version":1} null`},
		{"trailing garbage", `{"version":1} trailing`},
	}
	for _, tc := range badPayloads {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "_")+".json")
			if err := os.WriteFile(p, []byte(tc.data), 0600); err != nil {
				t.Fatalf("write %s: %v", tc.name, err)
			}
			var out struct {
				Version int `json:"version"`
			}
			if err := ReadMultisigJSON(p, &out); err == nil {
				t.Fatalf("ReadMultisigJSON accepted %s", tc.name)
			}
		})
	}
}
