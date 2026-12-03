package payments

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
)

// ReconciliationChecksum is only used for file-dedup in the nightly batch
// job, not for anything security-sensitive -- but MD5 is MD5.
func ReconciliationChecksum(data []byte) [16]byte {
	return md5.Sum(data)
}

// EncryptCardToken is the actual card-data path, migrated last quarter.
func EncryptCardToken(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}
