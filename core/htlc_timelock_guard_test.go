package core

import (
	"strings"
	"testing"
)

// TestHTLCExperimental_LockTimestampGuardAndConsensusRejection checks that ValidateHTLC compares
// an HTLC_LOCK TimeLock only in its own domain (block height below HTLCTimeLockHeightLimit, Unix
// time from it upward), and that every HTLC type stays rejected by transaction validation.
func TestHTLCExperimental_LockTimestampGuardAndConsensusRejection(t *testing.T) {
	_, hashLock, err := GenerateHTLCSecret()
	if err != nil {
		t.Fatalf("GenerateHTLCSecret: %v", err)
	}
	const (
		height      = 5_000
		now         = int64(1_800_000_000)
		heightLimit = int64(1_000_000_000) // HTLCTimeLockHeightLimit; kept literal so the cases pin the value
	)

	t.Run("lock time domain", func(t *testing.T) {
		cases := []struct {
			name     string
			timeLock int64
			wantErr  bool
		}{
			{name: "expired timestamp", timeLock: now - 60, wantErr: true},
			{name: "timestamp equal to now", timeLock: now, wantErr: true},
			{name: "future timestamp", timeLock: now + 3600, wantErr: false},
			{name: "first timestamp value, long expired", timeLock: heightLimit, wantErr: true},
			{name: "past block height", timeLock: height - 1, wantErr: true},
			{name: "current block height", timeLock: height, wantErr: true},
			{name: "future block height", timeLock: height + 10, wantErr: false},
			{name: "largest block height", timeLock: heightLimit - 1, wantErr: false},
		}
		for _, tc := range cases {
			tx := Transaction{Type: TxTypeHTLCLock, HashLock: hashLock, TimeLock: tc.timeLock}
			err := tx.ValidateHTLC(height, now)
			if (err != nil) != tc.wantErr {
				t.Errorf("%s (TimeLock %d): ValidateHTLC error = %v, want error %v", tc.name, tc.timeLock, err, tc.wantErr)
			}
		}
	})

	t.Run("refund uses the same domain split", func(t *testing.T) {
		before := Transaction{Type: TxTypeHTLCRefund, HashLock: hashLock, TimeLock: now + 60}
		if err := before.ValidateHTLC(height, now); err == nil {
			t.Error("refund before the timestamp lock was accepted")
		}
		after := Transaction{Type: TxTypeHTLCRefund, HashLock: hashLock, TimeLock: height - 1}
		if err := after.ValidateHTLC(height, now); err != nil {
			t.Errorf("refund after the height lock was refused: %v", err)
		}
	})

	t.Run("consensus rejects every HTLC type", func(t *testing.T) {
		sender := newTestAccount(t, "sender")
		recipient := newTestAccount(t, "recipient")
		for i, typ := range []string{TxTypeHTLCLock, TxTypeHTLCClaim, TxTypeHTLCRefund} {
			tx := Transaction{
				Sender:    sender.Address,
				SenderPub: sender.PubHex,
				Recipient: recipient.Address,
				Amount:    CoinUnit,
				Fee:       MinRelayFee,
				Nonce:     int64(i + 1),
				Type:      typ,
				HashLock:  hashLock,
				TimeLock:  now + 3600,
			}
			if err := tx.Sign(sender.PrivKey); err != nil {
				t.Fatalf("sign %s: %v", typ, err)
			}
			err := tx.VerifyWithError()
			if err == nil || !strings.Contains(err.Error(), typ) {
				t.Errorf("%s: VerifyWithError = %v, want a rejection naming the type", typ, err)
			}
		}
	})
}
