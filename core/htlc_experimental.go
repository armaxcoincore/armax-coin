package core

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// ============================================================================
// Hash Time-Locked Contracts (HTLC) - EXPERIMENTAL ONLY [C-29]
//
// NOTICE: This file contains experimental Layer-2 smart contract extensions.
// These transaction types are strictly NOT active or validated in the mainnet
// consensus rules. Standard transactions must only use type "" or "STANDARD".
// validateBasic and the block checks in consensus.go reject every other type and
// any HashLock/TimeLock/Preimage field, and ValidateHTLC is never called from
// consensus.
//
// Activation blockers. ValidateHTLC checks only the fields of a single
// transaction; it is not a contract. Before any HTLC type can be activated:
//   - State: the StateManager must hold an escrow object per hash lock that
//     binds the locked amount, the claim recipient and the refund sender, and
//     marks the escrow spent so a lock cannot be claimed or refunded twice.
//   - Recipient binding: a claim must be valid only for the recipient fixed by
//     the lock and signed by that recipient's ML-DSA-65 key. Otherwise anyone
//     who sees the preimage in the mempool can copy it into their own claim.
//   - Activation: a consensus activation height for the new types, with the
//     fields covered by the transaction hash and the binary encoding.
// ============================================================================

// Experimental HTLC Transaction Types
const (
	TxTypeHTLCLock   = "HTLC_LOCK"
	TxTypeHTLCClaim  = "HTLC_CLAIM"
	TxTypeHTLCRefund = "HTLC_REFUND"
)

// HTLCTimeLockHeightLimit separates the two TimeLock domains: values below it
// are block heights, values at or above it are Unix timestamps in seconds
// (the same split as Bitcoin's nLockTime).
const HTLCTimeLockHeightLimit int64 = 1_000_000_000

// htlcTimeLockReached reports whether a TimeLock has been reached at the given
// height and time, evaluating it only in its own domain.
func htlcTimeLockReached(timeLock int64, currentBlockHeight int, currentTime int64) bool {
	if timeLock < HTLCTimeLockHeightLimit {
		return int64(currentBlockHeight) >= timeLock
	}
	return currentTime >= timeLock
}

// GenerateHTLCSecret creates a cryptographically secure 32-byte secret preimage
// and its corresponding SHA-256 hash lock for Layer-2 Lightning/State channels.
func GenerateHTLCSecret() (preimageHex string, hashLockHex string, err error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return "", "", err
	}
	preimageHex = hex.EncodeToString(secret)
	hash := sha256.Sum256(secret)
	hashLockHex = hex.EncodeToString(hash[:])
	return preimageHex, hashLockHex, nil
}

// VerifyHTLCPreimage validates that the secret preimage matches the target hash lock
func VerifyHTLCPreimage(preimageHex, hashLockHex string) bool {
	if len(preimageHex) != 64 || len(hashLockHex) != 64 {
		return false
	}
	preimageBytes, err := hex.DecodeString(preimageHex)
	if err != nil {
		return false
	}
	expectedHashBytes, err := hex.DecodeString(hashLockHex)
	if err != nil {
		return false
	}

	actualHash := sha256.Sum256(preimageBytes)
	for i := 0; i < 32; i++ {
		if actualHash[i] != expectedHashBytes[i] {
			return false
		}
	}
	return true
}

// ValidateHTLC verifies HTLC conditions based on transaction type (experimental)
func (tx *Transaction) ValidateHTLC(currentBlockHeight int, currentTime int64) error {
	if currentTime <= 0 {
		currentTime = time.Now().Unix()
	}
	switch tx.Type {
	case "", TxTypeStandard:
		return nil

	case TxTypeHTLCLock:
		if len(tx.HashLock) != 64 {
			return errors.New("HTLC_LOCK requires a valid 32-byte (64 hex char) SHA-256 hash lock")
		}
		if tx.TimeLock <= 0 {
			return errors.New("HTLC_LOCK requires a positive time lock parameter")
		}
		// TimeLock is a block height or a Unix timestamp (see HTLCTimeLockHeightLimit). Each
		// value is compared only in its own domain: comparing a timestamp against the block
		// height as well would accept any expired timestamp.
		if htlcTimeLockReached(tx.TimeLock, currentBlockHeight, currentTime) {
			return errors.New("HTLC_LOCK expiration must be set in the future")
		}
		return nil

	case TxTypeHTLCClaim:
		if len(tx.HashLock) != 64 {
			return errors.New("HTLC_CLAIM requires the target hash lock")
		}
		if !VerifyHTLCPreimage(tx.Preimage, tx.HashLock) {
			return errors.New("HTLC_CLAIM preimage does not match hash lock")
		}
		return nil

	case TxTypeHTLCRefund:
		if len(tx.HashLock) != 64 {
			return errors.New("HTLC_REFUND requires the target hash lock")
		}
		// Refund can only occur after the time lock expiration
		isHeightLocked := tx.TimeLock < HTLCTimeLockHeightLimit
		if isHeightLocked {
			if int64(currentBlockHeight) <= tx.TimeLock {
				return fmt.Errorf("HTLC_REFUND cannot be executed before block height %d (current: %d)", tx.TimeLock, currentBlockHeight)
			}
		} else {
			if currentTime <= tx.TimeLock {
				return fmt.Errorf("HTLC_REFUND cannot be executed before timestamp %d (current: %d)", tx.TimeLock, currentTime)
			}
		}
		return nil

	default:
		return fmt.Errorf("unsupported transaction type: %s", tx.Type)
	}
}
