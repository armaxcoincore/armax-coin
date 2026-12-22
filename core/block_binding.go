package core

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// ErrMutatedBlock reports that a block carries content its header hash does not commit to.
// Another copy with the same header hash may still be valid, so a node must not remember that
// hash as invalid because of this copy.
var ErrMutatedBlock = errors.New("block content is not bound to its header hash")

// CheckHeaderBinding reports whether every field of b that validation reads is committed to by
// calcHash, the hash of b's header. It is node policy, not a consensus rule: it decides whether
// a validation failure of b may be attributed to its header hash (for the invalid-block cache and
// peer scoring), and never makes a block valid or invalid.
//
// It returns an error wrapping ErrMutatedBlock when:
//   - b.Hash differs from calcHash;
//   - the transactions do not produce b.MerkleRoot;
//   - some Merkle level ends in two identical nodes, because an odd level padded by duplicating
//     its last node yields the same root, so the header cannot tell the two lists apart;
//   - b.Target is not 64 lowercase hex characters, the only form a valid block uses. An empty
//     Target is hashed as the target derived from Difficulty, so the header cannot tell the two
//     forms apart;
//   - b.Difficulty disagrees with b.Target, since only Target is hashed when it is set;
//   - a transaction sets TimeLock or Preimage although its hash leaves them out (standard
//     transactions without a hash lock);
//   - a transaction's Sender or Recipient is not in canonical case, since its hash folds case.
//
// A nil result means any validation failure of b is shared by every block with this header hash.
func CheckHeaderBinding(b *Block, calcHash, netID string) error {
	if b == nil {
		return fmt.Errorf("%w: nil block", ErrMutatedBlock)
	}
	if b.Hash != calcHash {
		return fmt.Errorf("%w: hash field does not match the header", ErrMutatedBlock)
	}
	for idx := range b.Transactions {
		tx := &b.Transactions[idx]
		if (tx.Type == "" || tx.Type == TxTypeStandard) && tx.HashLock == "" && (tx.TimeLock != 0 || tx.Preimage != "") {
			return fmt.Errorf("%w: tx #%d sets fields its hash does not cover", ErrMutatedBlock, idx)
		}
		if !isCanonicalPartyCase(tx.Sender) || !isCanonicalPartyCase(tx.Recipient) {
			return fmt.Errorf("%w: tx #%d sender or recipient is not in canonical case", ErrMutatedBlock, idx)
		}
	}
	root, ambiguous := merkleRootWithTailCheck(b.Transactions, netID)
	if ambiguous {
		return fmt.Errorf("%w: merkle tree ends in a duplicated node", ErrMutatedBlock)
	}
	if b.MerkleRoot != root {
		return fmt.Errorf("%w: transactions do not match the merkle root", ErrMutatedBlock)
	}
	if !IsCanonicalTargetHex(b.Target) {
		return fmt.Errorf("%w: target is not 64 lowercase hex characters", ErrMutatedBlock)
	}
	if b.Difficulty != TargetToDifficulty(b.GetTarget()) {
		return fmt.Errorf("%w: difficulty field does not match the target", ErrMutatedBlock)
	}
	return nil
}

// isCanonicalPartyCase reports whether a transaction's Sender or Recipient is in the only case
// consensus accepts: exact "SYSTEM" for coinbase senders, lowercase for addresses.
func isCanonicalPartyCase(s string) bool {
	if s == "SYSTEM" {
		return true
	}
	return s != "system" && s == strings.ToLower(s)
}

// HeaderExtendsTipWithWork reports whether b's header alone is a valid successor of the current
// tip: it links to the tip, its timestamp is within the limits for that height, it commits to the
// expected target, and calcHash meets it. Only a real block can be altered into a copy with such a
// header, so a node can tell an altered copy of a mined block apart from junk whose header is
// already invalid. The timestamp is checked before the target because the expected target depends
// on it. The target compared is the one the header hash commits to, so a copy with an emptied
// Target field is still recognised. It is node policy, not a consensus rule.
func (bc *Blockchain) HeaderExtendsTipWithWork(b *Block, calcHash string) bool {
	if b == nil {
		return false
	}
	bc.Lock.RLock()
	defer bc.Lock.RUnlock()
	latest := bc.GetLatestBlockUnsafe()
	if b.Index != latest.Index+1 || b.PrevHash != latest.Hash {
		return false
	}
	if validateFutureTimestamp(b) != nil || validateBlockTimestampRules(b, &latest, bc.Chain) != nil {
		return false
	}
	expected := CalculateExpectedTargetForCandidate(bc.Chain, b.Index, b.Timestamp)
	if expected == nil || b.headerTarget() != fmt.Sprintf("%064x", expected) {
		return false
	}
	return HashMeetsTarget(calcHash, expected)
}

// merkleRootWithTailCheck computes the same root as CalculateMerkleRootForNetwork and also
// reports whether any level with more than one node ends in two identical nodes.
func merkleRootWithTailCheck(txs []Transaction, netID string) (string, bool) {
	if len(txs) == 0 {
		h := sha256.Sum256([]byte{})
		return hex.EncodeToString(h[:]), false
	}
	level := make([][]byte, len(txs))
	for i := range txs {
		level[i] = txs[i].WitnessHashForNetwork(netID)
	}
	ambiguous := false
	for len(level) > 1 {
		n := len(level)
		if n%2 == 0 && string(level[n-1]) == string(level[n-2]) {
			ambiguous = true
		}
		if n%2 != 0 {
			level = append(level, level[n-1])
		}
		next := make([][]byte, 0, len(level)/2)
		for i := 0; i < len(level); i += 2 {
			pair := make([]byte, 0, len(level[i])+len(level[i+1]))
			pair = append(pair, level[i]...)
			pair = append(pair, level[i+1]...)
			h := sha256.Sum256(pair)
			next = append(next, h[:])
		}
		level = next
	}
	return hex.EncodeToString(level[0]), ambiguous
}
