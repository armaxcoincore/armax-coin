package wallet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// keystoreAADDomain separates keystore associated data from any other use of the same AES key.
const keystoreAADDomain = "ARMX-KEYSTORE-AAD-V2"

// checkKeystoreVersion accepts the formats this software can read. A version 2 keystore must name
// its network, because the network is part of the associated data and cannot be inferred.
func checkKeystoreVersion(ks *KeystoreFile) error {
	switch ks.Version {
	case KeystoreVersionV1:
		return nil
	case KeystoreVersionV2:
		if strings.TrimSpace(ks.Network) == "" {
			return errors.New("keystore integrity failure: version 2 keystore is missing its network")
		}
		return nil
	default:
		return fmt.Errorf("unsupported keystore version %d (supported: %d, %d)", ks.Version, KeystoreVersionV1, KeystoreVersionV2)
	}
}

// keystoreAAD returns the AES-GCM associated data of a version 2 keystore: a domain tag followed
// by every metadata field that is stored in clear text, each length-prefixed (strings) or
// fixed-width big-endian (integers), so no two different keystores share an encoding. The fields
// are used exactly as stored; any edit, including whitespace or letter case, fails decryption.
// The ciphertext and nonce are not included: GCM already authenticates the nonce, and the
// ciphertext is the sealed value itself.
func keystoreAAD(ks *KeystoreFile) []byte {
	kdf := ks.Crypto.KDFParams
	buf := make([]byte, 0, 256+len(ks.PublicKey)+len(ks.Address))
	putString := func(s string) {
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(s)))
		buf = append(buf, s...)
	}
	putString(keystoreAADDomain)
	buf = binary.BigEndian.AppendUint32(buf, uint32(ks.Version))
	putString(ks.Network)
	putString(ks.Address)
	putString(ks.PublicKey)
	putString(ks.Crypto.Cipher)
	putString(ks.Crypto.KDF)
	buf = binary.BigEndian.AppendUint32(buf, kdf.Memory)
	buf = binary.BigEndian.AppendUint32(buf, kdf.Iterations)
	buf = append(buf, kdf.Parallelism)
	putString(kdf.Salt)
	return buf
}
