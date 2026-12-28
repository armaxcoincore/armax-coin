package wallet

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/armaxcoincore/armax-coin/core"
	"github.com/armaxcoincore/armax-coin/core/pqsig"
)

// Air-gapped M-of-N multisig custody files.
//
// The flow never moves a private key between machines:
//  1. each cosigner exports its public key (derived from the decrypted keystore, never from
//     unencrypted keystore metadata, which could be swapped);
//  2. a coordinator builds a descriptor file from the public keys;
//  3. a coordinator proposes an unsigned spend file;
//  4. each cosigner signs the spend file offline, adding one partial signature;
//  5. any party combines the signed files into the final transaction and broadcasts it.
//
// Every file names its network, and every step refuses a file from another network before
// signing, following the wallet send guard.

const (
	// MultisigFileVersion is the format version of descriptor and spend files.
	MultisigFileVersion = 1
	// MaxMultisigFileSize bounds descriptor and spend file reads.
	MaxMultisigFileSize = 256 * 1024
)

// MultisigDescriptorFile records an M-of-N account so every cosigner can check the same keys.
type MultisigDescriptorFile struct {
	Version    int      `json:"version"`
	Network    string   `json:"network"`
	M          int      `json:"m"`
	N          int      `json:"n"`
	PubKeys    []string `json:"pubkeys"`
	Descriptor string   `json:"descriptor"`
	Address    string   `json:"address"`
}

// MultisigSpendFile is an unsigned or partially signed multisig spend passed between cosigners.
type MultisigSpendFile struct {
	Version           int               `json:"version"`
	Network           string            `json:"network"`
	Address           string            `json:"address"`
	TxHash            string            `json:"tx_hash"`
	Tx                core.Transaction  `json:"tx"`
	PartialSignatures map[string]string `json:"partial_signatures"`
}

// NewMultisigDescriptorFile builds a descriptor file for the active network from m and the
// cosigner public keys (hex, any order).
func NewMultisigDescriptorFile(m int, pubKeyHexes []string) (*MultisigDescriptorFile, error) {
	pubs := make([][]byte, len(pubKeyHexes))
	for i, h := range pubKeyHexes {
		b, err := hex.DecodeString(strings.TrimSpace(h))
		if err != nil || len(b) != pqsig.PublicKeySize {
			return nil, fmt.Errorf("cosigner public key %d is not a %d-byte ML-DSA-65 key", i+1, pqsig.PublicKeySize)
		}
		pubs[i] = b
	}
	d, err := core.NewMultisigDescriptor(m, pubs)
	if err != nil {
		return nil, err
	}
	addr, err := d.Address()
	if err != nil {
		return nil, err
	}
	f := &MultisigDescriptorFile{
		Version:    MultisigFileVersion,
		Network:    core.NetworkID(),
		M:          d.M,
		N:          d.N(),
		Descriptor: d.Hex(),
		Address:    addr,
	}
	for _, k := range d.PubKeys {
		f.PubKeys = append(f.PubKeys, hex.EncodeToString(k))
	}
	return f, nil
}

// checkMultisigNetwork refuses a file created for another network.
func checkMultisigNetwork(kind, network string) error {
	if network != core.NetworkID() {
		return fmt.Errorf("rejected before signing:%s belongs to network %s; active network is %s", kind, network, core.NetworkID())
	}
	return nil
}

// ParsedDescriptor validates the file against the active network and returns its descriptor.
// Every redundant field (keys, M, N, address) must agree with the canonical descriptor.
func (f *MultisigDescriptorFile) ParsedDescriptor() (*core.MultisigDescriptor, error) {
	if f == nil {
		return nil, errors.New("descriptor file is nil")
	}
	if f.Version != MultisigFileVersion {
		return nil, fmt.Errorf("unsupported multisig descriptor file version %d", f.Version)
	}
	if err := checkMultisigNetwork("descriptor file", f.Network); err != nil {
		return nil, err
	}
	d, err := core.ParseMultisigDescriptorHex(f.Descriptor)
	if err != nil {
		return nil, err
	}
	if d.M != f.M || d.N() != f.N || len(f.PubKeys) != d.N() {
		return nil, errors.New("descriptor file M/N/pubkeys do not match the descriptor")
	}
	for i, k := range d.PubKeys {
		if f.PubKeys[i] != hex.EncodeToString(k) {
			return nil, fmt.Errorf("descriptor file pubkey %d does not match the descriptor", i+1)
		}
	}
	addr, err := d.Address()
	if err != nil || addr != f.Address {
		return nil, errors.New("descriptor file address does not match the descriptor")
	}
	return d, nil
}

// descriptorFingerprint returns the canonical lowercase SHA-256 hex digest of d's bytes.
func descriptorFingerprint(d *core.MultisigDescriptor) string {
	sum := sha256.Sum256(d.Bytes())
	return hex.EncodeToString(sum[:])
}

// Fingerprint validates the descriptor file and returns the SHA-256 hex digest of its canonical
// descriptor bytes so cosigners can verify descriptor identity out of band.
func (f *MultisigDescriptorFile) Fingerprint() (string, error) {
	d, err := f.ParsedDescriptor()
	if err != nil {
		return "", err
	}
	return descriptorFingerprint(d), nil
}

// isLowerHex reports whether s is a non-empty canonical lowercase hexadecimal string.
func isLowerHex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// convergeMinRelayFee iterates fee -> size(fee) -> CalculateMinMempoolFee until a fixed point is
// reached so fees never fall short by one relay step at a 1,000-byte serialization boundary.
func convergeMinRelayFee(sizeForFee func(fee int64) int) (int64, error) {
	var fee int64
	for range 4 {
		size := sizeForFee(fee)
		if size <= 0 {
			return 0, errors.New("cannot compute projected multisig spend size")
		}
		next := core.CalculateMinMempoolFee(size)
		if next == fee {
			return fee, nil
		}
		fee = next
	}
	return fee, nil
}

// ProjectedMultisigFee returns the minimum relay fee for a spend from d at the optional
// blockHeight (or height 0 if omitted), using the exact witness size of a fully signed spend.
func ProjectedMultisigFee(d *core.MultisigDescriptor, recipient string, amount, nonce int64, blockHeight ...int) (int64, error) {
	tmp := core.Transaction{Recipient: recipient, Amount: amount, Nonce: nonce, Type: core.TxTypeStandard}
	if err := tmp.PrepareMultisigSpend(d); err != nil {
		return 0, err
	}
	tmp.Signature = strings.Repeat("00", 1+d.M*pqsig.SignatureSize)
	return convergeMinRelayFee(func(fee int64) int {
		tmp.Fee = fee
		tmp.InvalidateCache()
		return core.FeeEffectiveTxSize(&tmp, blockHeight...)
	})
}

// validateMultisigSpendFields checks that tx carries a standard, unsigned multisig spend with
// canonical lowercase descriptor hex and amounts, fee, and nonce within protocol bounds.
func validateMultisigSpendFields(tx *core.Transaction) error {
	if tx.SigAlg != core.SigAlgMultisigMLDSA65 {
		return errors.New("spend file transaction is not a multisig spend")
	}
	if !isLowerHex(tx.SenderPub) {
		return errors.New("spend file sender_pub must be canonical lowercase hex")
	}
	if tx.Type != core.TxTypeStandard {
		return fmt.Errorf("spend file transaction type %q is not supported (must be %s)", tx.Type, core.TxTypeStandard)
	}
	if tx.HashLock != "" || tx.TimeLock != 0 || tx.Preimage != "" {
		return errors.New("spend file transaction must not contain HTLC fields")
	}
	if tx.Signature != "" {
		return errors.New("spend file transaction must not contain a pre-populated signature")
	}
	if tx.Amount <= 0 || tx.Amount > core.MaxSupply {
		return errors.New("spend file amount must be between 1 Armoid and MaxSupply")
	}
	if tx.Fee < 0 || tx.Fee > core.MaxSupply {
		return errors.New("spend file fee must be between 0 and MaxSupply")
	}
	if tx.Amount > core.MaxSupply-tx.Fee {
		return errors.New("spend file amount plus fee exceeds MaxSupply")
	}
	if tx.Nonce < 1 {
		return errors.New("spend file nonce must be >= 1")
	}
	return nil
}

// multisigSpendTxEqual checks full field-for-field equality of two unsigned spend transactions.
func multisigSpendTxEqual(a, b *core.Transaction) bool {
	return a.Sender == b.Sender &&
		a.SenderPub == b.SenderPub &&
		a.Recipient == b.Recipient &&
		a.Amount == b.Amount &&
		a.Fee == b.Fee &&
		a.Nonce == b.Nonce &&
		a.SigAlg == b.SigAlg &&
		a.Type == b.Type &&
		a.HashLock == b.HashLock &&
		a.TimeLock == b.TimeLock &&
		a.Preimage == b.Preimage &&
		a.Signature == b.Signature
}

// NewMultisigSpend proposes an unsigned spend from the descriptor's account. A negative fee
// selects the minimum relay fee for the projected size; an explicit fee must be greater than 0.
// The nonce must be the account's next nonce; it is explicit because the signing machines are offline.
func NewMultisigSpend(df *MultisigDescriptorFile, recipient string, amount, fee, nonce int64) (*MultisigSpendFile, error) {
	d, err := df.ParsedDescriptor()
	if err != nil {
		return nil, err
	}
	if !core.ValidateAddress(recipient) {
		if netID, ok := core.NetworkIDForAddress(recipient); ok {
			return nil, fmt.Errorf("rejected before signing: recipient is a %s address; this spend is on %s (expected %s1...)", netID, core.NetworkID(), core.ActiveAddressHRP())
		}
		return nil, fmt.Errorf("invalid recipient address %q (expected %s1...)", recipient, core.ActiveAddressHRP())
	}
	if core.MatchAddress(df.Address, recipient) {
		return nil, errors.New("recipient cannot be the same as the multisig sender address")
	}
	if amount <= 0 || amount > core.MaxSupply {
		return nil, errors.New("amount must be between 1 Armoid and MaxSupply")
	}
	if nonce < 1 {
		return nil, errors.New("nonce must be the account's next nonce (>= 1)")
	}
	if fee < 0 {
		if fee, err = ProjectedMultisigFee(d, recipient, amount, nonce); err != nil {
			return nil, err
		}
	} else if fee == 0 {
		return nil, errors.New("fee must be greater than 0 (or negative to use the projected minimum relay fee)")
	}
	if fee > core.MaxSupply || amount > core.MaxSupply-fee {
		return nil, errors.New("amount plus fee exceeds MaxSupply")
	}
	tx := core.Transaction{Recipient: recipient, Amount: amount, Fee: fee, Nonce: nonce, Type: core.TxTypeStandard}
	if err := tx.PrepareMultisigSpend(d); err != nil {
		return nil, err
	}
	if err := validateMultisigSpendFields(&tx); err != nil {
		return nil, err
	}
	return &MultisigSpendFile{
		Version:           MultisigFileVersion,
		Network:           core.NetworkID(),
		Address:           df.Address,
		TxHash:            tx.HashHex(),
		Tx:                tx,
		PartialSignatures: map[string]string{},
	}, nil
}

// descriptor validates the spend file and returns the descriptor bound into its transaction.
func (s *MultisigSpendFile) descriptor() (*core.MultisigDescriptor, error) {
	if s == nil {
		return nil, errors.New("spend file is nil")
	}
	if s.Version != MultisigFileVersion {
		return nil, fmt.Errorf("unsupported multisig spend file version %d", s.Version)
	}
	if err := checkMultisigNetwork("spend file", s.Network); err != nil {
		return nil, err
	}
	if err := validateMultisigSpendFields(&s.Tx); err != nil {
		return nil, err
	}
	d, err := core.ParseMultisigDescriptorHex(s.Tx.SenderPub)
	if err != nil {
		return nil, err
	}
	addr, err := d.Address()
	if err != nil || addr != s.Tx.Sender || addr != s.Address {
		return nil, errors.New("spend file sender does not match its descriptor")
	}
	if !core.ValidateAddress(s.Tx.Recipient) {
		return nil, fmt.Errorf("rejected before signing: recipient %s is not a %s address", s.Tx.Recipient, core.NetworkID())
	}
	if core.MatchAddress(s.Tx.Sender, s.Tx.Recipient) {
		return nil, errors.New("spend file recipient cannot match its sender address")
	}
	if s.Tx.HashHex() != s.TxHash {
		return nil, errors.New("spend file tx_hash does not match its transaction")
	}
	return d, nil
}

// Validate checks that the spend file is valid for the active network, carries a standard
// unsigned multisig transaction within protocol bounds, and matches its declared tx_hash.
func (s *MultisigSpendFile) Validate() error {
	_, err := s.descriptor()
	return err
}

// VerifyDescriptor validates both s and df against the active network and confirms that the
// spend file is bound to the exact same canonical descriptor and account address as df.
func (s *MultisigSpendFile) VerifyDescriptor(df *MultisigDescriptorFile) error {
	expected, err := df.ParsedDescriptor()
	if err != nil {
		return fmt.Errorf("descriptor file: %w", err)
	}
	actual, err := s.descriptor()
	if err != nil {
		return err
	}
	if !bytes.Equal(actual.Bytes(), expected.Bytes()) {
		return fmt.Errorf("spend descriptor (%d-of-%d desc=%s) does not match local descriptor (%d-of-%d desc=%s)",
			actual.M, actual.N(), descriptorFingerprint(actual)[:16],
			expected.M, expected.N(), descriptorFingerprint(expected)[:16])
	}
	expectedAddr, err := expected.Address()
	if err != nil || s.Address != expectedAddr || s.Tx.Sender != expectedAddr {
		return errors.New("spend address does not match local descriptor address")
	}
	return nil
}

// Summary returns a one-line description cosigners should check before signing. Amounts carry the
// ticker of the spend's own network, so test coins are never read as Mainnet coins, and the
// quorum and descriptor fingerprint let cosigners verify the signing policy out of band.
func (s *MultisigSpendFile) Summary() string {
	if s == nil {
		return "invalid multisig spend"
	}
	quorum := "invalid"
	descFP := "invalid"
	if d, err := core.ParseMultisigDescriptorHex(s.Tx.SenderPub); err == nil {
		quorum = fmt.Sprintf("%d-of-%d", d.M, d.N())
		descFP = descriptorFingerprint(d)[:16]
	}
	return fmt.Sprintf("network=%s (%s) quorum=%s desc=%s from=%s to=%s amount=%s fee=%s nonce=%d tx=%s",
		s.Network, core.NetworkBadgeForNetworkID(s.Network), quorum, descFP, s.Tx.Sender, s.Tx.Recipient,
		core.FormatAmountWithTicker(s.Tx.Amount, s.Network), core.FormatAmountWithTicker(s.Tx.Fee, s.Network), s.Tx.Nonce, s.TxHash)
}

// Sign adds w's partial signature. w must be one of the descriptor's cosigners.
func (s *MultisigSpendFile) Sign(w *Wallet) error {
	if w == nil || w.PrivateKey == nil {
		return errors.New("wallet has no private key")
	}
	if _, err := s.descriptor(); err != nil {
		return err
	}
	tx := s.Tx
	idx, sig, err := tx.MultisigPartialSign(w.PrivateKey)
	if err != nil {
		return err
	}
	if s.PartialSignatures == nil {
		s.PartialSignatures = map[string]string{}
	}
	s.PartialSignatures[strconv.Itoa(idx)] = hex.EncodeToString(sig)
	return nil
}

// CombineMultisigSpends merges partial signatures from spend files for the same transaction and
// returns the fully signed, verified transaction. Each candidate partial signature is verified
// against the descriptor before acceptance so an invalid share cannot block a valid quorum.
func CombineMultisigSpends(spends []*MultisigSpendFile) (*core.Transaction, error) {
	if len(spends) == 0 {
		return nil, errors.New("no spend files to combine")
	}
	d0, err := spends[0].descriptor()
	if err != nil {
		return nil, fmt.Errorf("spend file 1: %w", err)
	}
	d0Bytes := d0.Bytes()
	for i := 1; i < len(spends); i++ {
		s := spends[i]
		di, err := s.descriptor()
		if err != nil {
			return nil, fmt.Errorf("spend file %d: %w", i+1, err)
		}
		if s.Network != spends[0].Network ||
			s.Address != spends[0].Address ||
			s.TxHash != spends[0].TxHash ||
			!bytes.Equal(di.Bytes(), d0Bytes) ||
			!multisigSpendTxEqual(&s.Tx, &spends[0].Tx) {
			return nil, fmt.Errorf("spend file %d is for a different transaction", i+1)
		}
	}

	msg := spends[0].Tx.Hash()
	sigs := map[int][]byte{}
	ignoredShares := 0
	for _, s := range spends {
		keys := make([]string, 0, len(s.PartialSignatures))
		for k := range s.PartialSignatures {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			idx, err := strconv.Atoi(k)
			if err != nil || strconv.Itoa(idx) != k || idx < 0 || idx >= d0.N() {
				ignoredShares++
				continue
			}
			if _, ok := sigs[idx]; ok {
				// ML-DSA signing is randomized; keep the first cryptographically valid share per signer.
				continue
			}
			sig, err := hex.DecodeString(s.PartialSignatures[k])
			if err != nil || len(sig) != pqsig.SignatureSize || !pqsig.Verify(d0.PubKeys[idx], msg, sig) {
				ignoredShares++
				continue
			}
			sigs[idx] = sig
		}
	}
	if len(sigs) < d0.M {
		if ignoredShares > 0 {
			return nil, fmt.Errorf("have %d of %d required valid signatures (ignored %d invalid partial signature(s))", len(sigs), d0.M, ignoredShares)
		}
		return nil, fmt.Errorf("have %d of %d required signatures", len(sigs), d0.M)
	}
	tx := spends[0].Tx
	if err := tx.AttachMultisigWitness(sigs); err != nil {
		return nil, err
	}
	if err := tx.VerifyWithError(); err != nil {
		return nil, fmt.Errorf("combined transaction does not verify: %w", err)
	}
	return &tx, nil
}

// ReadMultisigJSON reads a bounded JSON file into v, rejecting unknown fields and trailing data.
func ReadMultisigJSON(path string, v any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxMultisigFileSize+1))
	if err != nil {
		return err
	}
	if len(data) > MaxMultisigFileSize {
		return fmt.Errorf("%s exceeds %d bytes", path, MaxMultisigFileSize)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("unexpected trailing data after JSON object")
	}
	return nil
}

// WriteMultisigJSON writes v as indented JSON with owner-only permissions.
func WriteMultisigJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic0600(path, append(data, '\n'), "multisig-*.tmp")
}
