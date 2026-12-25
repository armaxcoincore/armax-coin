package core

import (
	"fmt"
	"strings"
)

// chainRules selects the network rules used to validate one chain. Validation normally runs for
// the active network, but IsChainValid and other cross-checks replay a chain whose network is
// resolved from its own Genesis, which may differ from the process-wide active profile.
//
// When the chain's network is the active one (or unknown), netID is empty and every rule reads the
// active profile through the same accessors as before, including test overrides and environment
// hooks, so single-network validation is unchanged. Only a different, known network switches to
// that network's canonical profile.
type chainRules struct {
	// prof is the profile whose activation heights and flags apply.
	prof NetworkProfile
	// netID is the explicit network ID for address and hash helpers, or "" for the active network.
	netID string
}

// rulesForNetwork resolves the rules for a chain of network netID ("" = active network).
func rulesForNetwork(netID string) chainRules {
	active := GetActiveNetwork()
	id := strings.TrimSpace(netID)
	if id == "" || strings.EqualFold(id, active.NetworkID) {
		return chainRules{prof: active}
	}
	if p, ok := ProfileForNetworkID(id); ok {
		return chainRules{prof: p, netID: p.NetworkID}
	}
	// Unknown network: keep the ID so address checks fail closed, and the active profile otherwise.
	return chainRules{prof: active, netID: id}
}

// isActive reports whether these rules are the active network's.
func (r chainRules) isActive() bool { return r.netID == "" }

// hashNetworkID returns the network ID that transaction hashes commit to.
func (r chainRules) hashNetworkID() string {
	if r.isActive() {
		return NetworkID()
	}
	return r.netID
}

// validAddress reports whether addr is a canonical address of the chain's network.
func (r chainRules) validAddress(addr string) bool {
	if r.isActive() {
		return ValidateAddress(addr)
	}
	return ValidateAddressForNetwork(addr, r.netID)
}

// addressToHex converts an address of the chain's network to its hex payload.
func (r chainRules) addressToHex(addr string) (string, error) {
	if r.isActive() {
		return AddressToHex(addr)
	}
	return AddressToHexForNetwork(addr, r.netID)
}

// pubToAddress derives the address of a public key on the chain's network.
func (r chainRules) pubToAddress(sigAlg byte, pub []byte) (string, error) {
	return PubToAddressForNetwork(sigAlg, pub, r.netID)
}

// treasurySplitEndHeight is GetTreasurySplitEndHeight for the chain's network.
func (r chainRules) treasurySplitEndHeight() int64 {
	if r.isActive() {
		return GetTreasurySplitEndHeight()
	}
	return treasurySplitEndHeightFor(r.prof)
}

// treasuryAddress is GetTreasuryAddress for the chain's network.
func (r chainRules) treasuryAddress() string {
	if r.isActive() {
		return GetTreasuryAddress()
	}
	return treasuryAddressFor(r.prof)
}

// isTreasurySplitActive is IsTreasurySplitActive for the chain's network.
func (r chainRules) isTreasurySplitActive(height int) bool {
	end := r.treasurySplitEndHeight()
	return end >= 1 && height >= 1 && int64(height) <= end && r.treasuryAddress() != ""
}

// firstUserTxIndex is FirstUserTxIndex for the chain's network.
func (r chainRules) firstUserTxIndex(height int) int {
	if r.isTreasurySplitActive(height) {
		return 2
	}
	return 1
}

// checkProtocolSenders checks that the coinbases of b carry no sender key and that no user
// transaction has the SYSTEM sender. VerifyAndApplyBlock enforces the same rules, so this never
// changes whether a block is valid; it refuses the block before its size and state are computed.
func (r chainRules) checkProtocolSenders(b *Block) error {
	firstUserTx := r.firstUserTxIndex(b.Index)
	for idx := range b.Transactions {
		tx := &b.Transactions[idx]
		if idx < firstUserTx {
			if tx.SenderPub != "" {
				return fmt.Errorf("block #%d tx #%d coinbase sender_pub must be empty", b.Index, idx)
			}
		} else if tx.IsCoinbase() {
			return fmt.Errorf("block #%d tx #%d illegal SYSTEM sender", b.Index, idx)
		}
	}
	return nil
}

// multisigActivationHeight is GetMultisigActivationHeight for the chain's network.
func (r chainRules) multisigActivationHeight() int64 {
	if r.isActive() {
		return GetMultisigActivationHeight()
	}
	return multisigActivationHeightFor(r.prof)
}

// checkMultisigActivation is checkMultisigActivation for the chain's network.
func (r chainRules) checkMultisigActivation(tx *Transaction, blockIndex int) error {
	if r.isActive() {
		return checkMultisigActivation(tx, blockIndex)
	}
	act := r.multisigActivationHeight()
	if tx != nil && tx.SigAlg == SigAlgMultisigMLDSA65 && !(act > 0 && int64(blockIndex) >= act) {
		return errMultisigNotActive(blockIndex, r.prof.NetworkID)
	}
	return nil
}
