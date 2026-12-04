package core

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/armaxcoincore/armax-coin/core/pqsig"
)

func u16Field(s []byte) []byte {
	out := make([]byte, 2, 2+len(s))
	binary.LittleEndian.PutUint16(out, uint16(len(s)))
	return append(out, s...)
}

func splice(data []byte, at, remove int, insert []byte) []byte {
	out := append([]byte(nil), data[:at]...)
	out = append(out, insert...)
	return append(out, data[at+remove:]...)
}

// TestBinaryCodec_RejectsNonCanonicalFlagsAndSizeInflation checks that UnmarshalBinary accepts
// only the encoding MarshalBinary produces, so redundant forms cannot inflate the cached binary
// size used for fee and block size accounting, and that out-of-range header integers are refused.
func TestBinaryCodec_RejectsNonCanonicalFlagsAndSizeInflation(t *testing.T) {
	sender := newTestAccount(t, "canon_sender")
	recipient := newTestAccount(t, "canon_recipient")
	tx := Transaction{Sender: sender.Address, Recipient: recipient.Address, Amount: 5 * CoinUnit, Fee: CoinUnit / 100, Nonce: 1}
	if err := tx.Sign(sender.PrivKey); err != nil {
		t.Fatalf("sign: %v", err)
	}
	txBin, err := tx.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal tx: %v", err)
	}
	coinbase := Transaction{Sender: "SYSTEM", Recipient: recipient.Address, Amount: InitialReward, Nonce: 7, Signature: "REWARD_SIG"}
	cbBin, err := coinbase.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal coinbase: %v", err)
	}

	// Canonical encodings still round-trip and cache their own length.
	for name, data := range map[string][]byte{"signed tx": txBin, "coinbase": cbBin} {
		var got Transaction
		if err := got.UnmarshalBinary(data); err != nil {
			t.Fatalf("%s: canonical encoding rejected: %v", name, err)
		}
		if got.BinarySize() != len(data) {
			t.Fatalf("%s: BinarySize %d, want %d", name, got.BinarySize(), len(data))
		}
	}

	recipOff := 3 + pqsig.PublicKeySize
	txCases := map[string][]byte{
		"reserved tx flag bit": func() []byte {
			d := append([]byte(nil), txBin...)
			d[1] |= 0x20
			return d
		}(),
		"custom sender equal to the derived sender": func() []byte {
			d := splice(txBin, recipOff, 0, u16Field([]byte(sender.Address)))
			d[1] |= txFlagCustomSender
			return d
		}(),
		"raw recipient that has a compact form": func() []byte {
			d := splice(txBin, recipOff, AddressPayloadLen, u16Field([]byte(recipient.Address)))
			d[1] |= txFlagRawRecipient
			return d
		}(),
		"custom SYSTEM sender on a coinbase": func() []byte {
			d := splice(cbBin, 3, 0, u16Field([]byte("SYSTEM")))
			d[1] |= txFlagCustomSender
			return d
		}(),
		"coinbase REWARD_SIG in string mode": splice(cbBin, len(cbBin)-1, 1, append([]byte{0x02}, u16Field([]byte("REWARD_SIG"))...)),
	}
	for name, data := range txCases {
		var got Transaction
		if err := got.UnmarshalBinary(data); err == nil {
			t.Errorf("tx %s: accepted (%d bytes against canonical %d)", name, len(data), len(txBin))
		}
	}

	b := Block{
		Index: 42, Timestamp: 1_700_000_000, PrevHash: strings.Repeat("ab", 32), MerkleRoot: strings.Repeat("cd", 32),
		Hash: strings.Repeat("00", 31) + "01", Nonce: 9, Miner: recipient.Address, Difficulty: 3,
		Target: strings.Repeat("0f", 32), Transactions: []Transaction{coinbase},
	}
	blkBin, err := b.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal block: %v", err)
	}
	var okBlock Block
	if err := okBlock.UnmarshalBinary(blkBin); err != nil || okBlock.BinarySize() != len(blkBin) {
		t.Fatalf("canonical block rejected or mis-sized: err=%v size=%d want %d", err, okBlock.BinarySize(), len(blkBin))
	}
	hdr, err := appendBlockBinaryHeader(nil, &b)
	if err != nil {
		t.Fatal(err)
	}

	// The same header in the string form, although every field has a fixed-width form.
	var str []byte
	str = append(str, BlockBinaryVersionV1, blkFlagHasHash)
	str = append(str, blkBin[2:18]...) // index, timestamp
	str = append(str, u16Field([]byte(b.PrevHash))...)
	str = append(str, u16Field([]byte(b.MerkleRoot))...)
	str = append(str, u16Field([]byte(b.Hash))...)
	str = binary.LittleEndian.AppendUint64(str, uint64(b.Nonce))
	str = append(str, u16Field([]byte(b.Miner))...)
	str = binary.LittleEndian.AppendUint32(str, uint32(b.Difficulty))
	str = append(str, u16Field([]byte(b.Target))...)
	str = append(str, hdr[len(hdr)-4:]...) // tx count
	str = append(str, blkBin[len(hdr):]...)

	diffOff := 2 + 8 + 8 + 32 + 32 + 32 + 8 + AddressPayloadLen
	blockCases := map[string][]byte{
		"reserved block flag bit": func() []byte {
			d := append([]byte(nil), blkBin...)
			d[1] |= 0x04
			return d
		}(),
		"string header for canonical fields": str,
		"index above MaxInt32": func() []byte {
			d := append([]byte(nil), blkBin...)
			binary.LittleEndian.PutUint64(d[2:10], 1<<40)
			return d
		}(),
		"difficulty above MaxInt32": func() []byte {
			d := append([]byte(nil), blkBin...)
			binary.LittleEndian.PutUint32(d[diffOff:diffOff+4], 0xFFFFFFFF)
			return d
		}(),
	}
	for name, data := range blockCases {
		var got Block
		if err := got.UnmarshalBinary(data); err == nil {
			t.Errorf("block %s: accepted (%d bytes against canonical %d)", name, len(data), len(blkBin))
		}
	}
}

// TestBinaryCodec_CrossNetworkRoundTripWithExplicitNetwork encodes a block of each built-in
// network while that network is active, then decodes it while Testnet is active. The compact
// payload carries no prefix, so only decoding with the chain's own network ID restores the
// sender, recipient and miner addresses; an unknown network ID must be refused.
func TestBinaryCodec_CrossNetworkRoundTripWithExplicitNetwork(t *testing.T) {
	LockNetworkForTesting(t)
	SetNetworkForTesting(true)
	t.Cleanup(func() { SetNetworkForTesting(false) })

	for _, tc := range perNetworkHRPCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := SetNetwork(tc.name); err != nil {
				t.Fatalf("SetNetwork(%s): %v", tc.name, err)
			}
			sender := newTestAccount(t, "xnet_sender")
			coinbase := Transaction{Sender: "SYSTEM", Recipient: tc.burner, Amount: InitialReward, Nonce: 1, Signature: "REWARD_SIG"}
			spend := Transaction{Sender: sender.Address, Recipient: tc.burner, Amount: CoinUnit, Fee: CoinUnit / 100, Nonce: 1}
			if err := spend.Sign(sender.PrivKey); err != nil {
				t.Fatalf("sign: %v", err)
			}
			blk := Block{
				Index:        1,
				Timestamp:    1_700_000_000,
				PrevHash:     strings.Repeat("ab", 32),
				Hash:         strings.Repeat("cd", 32),
				Nonce:        42,
				Miner:        tc.burner,
				Difficulty:   1,
				Target:       strings.Repeat("0f", 32),
				Transactions: []Transaction{coinbase, spend},
			}
			blk.MerkleRoot = CalculateMerkleRoot(blk.Transactions)
			raw, err := blk.MarshalBinary()
			if err != nil {
				t.Fatalf("MarshalBinary: %v", err)
			}
			spendBin, err := spend.MarshalBinary()
			if err != nil || !bytes.HasSuffix(raw, spendBin) {
				t.Fatalf("spend encoding is not the block's last tx: err %v", err)
			}

			if err := SetNetwork("testnet"); err != nil {
				t.Fatalf("SetNetwork(testnet): %v", err)
			}
			var got Block
			if err := got.UnmarshalBinaryForNetwork(raw, tc.netID); err != nil {
				t.Fatalf("UnmarshalBinaryForNetwork(%s): %v", tc.netID, err)
			}
			if got.Miner != tc.burner || len(got.Transactions) != 2 {
				t.Fatalf("miner %s with %d txs, want %s with 2", got.Miner, len(got.Transactions), tc.burner)
			}
			if r := got.Transactions[0].Recipient; r != tc.burner {
				t.Fatalf("coinbase recipient %s, want %s", r, tc.burner)
			}
			if s, r := got.Transactions[1].Sender, got.Transactions[1].Recipient; s != sender.Address || r != tc.burner {
				t.Fatalf("spend %s -> %s, want %s -> %s", s, r, sender.Address, tc.burner)
			}
			if got.Transactions[1].HashHex() != spend.HashHex() {
				t.Fatalf("spend hash changed across the round trip")
			}

			var tx Transaction
			if err := tx.UnmarshalBinaryForNetwork(spendBin, tc.netID); err != nil || tx.Sender != sender.Address {
				t.Fatalf("tx UnmarshalBinaryForNetwork: sender %s, err %v", tx.Sender, err)
			}
			if err := got.UnmarshalBinaryForNetwork(raw, "ARMX-UNKNOWN-1"); err == nil {
				t.Fatal("block decoded with an unknown network id")
			}
			if err := tx.UnmarshalBinaryForNetwork(spendBin, "ARMX-UNKNOWN-1"); err == nil {
				t.Fatal("tx decoded with an unknown network id")
			}
		})
	}
}
