// SPDX-License-Identifier: BSD-2-Clause

// Package hqc binds the specific PQClean HQC-256 revision used by Mullvad.
// Keep the C calls synchronous and pass only byte arrays of the exact API sizes.
package hqc

// #include "api.h"
import "C"

import "errors"

const (
	PublicSize     = C.PQCLEAN_HQC256_CLEAN_CRYPTO_PUBLICKEYBYTES
	CiphertextSize = C.PQCLEAN_HQC256_CLEAN_CRYPTO_CIPHERTEXTBYTES
	SecretSize     = C.PQCLEAN_HQC256_CLEAN_CRYPTO_BYTES
)

type PrivateKey [C.PQCLEAN_HQC256_CLEAN_CRYPTO_SECRETKEYBYTES]byte

var errKEM = errors.New("HQC-256 operation failed")

func GenerateKey() ([]byte, *PrivateKey, error) {
	public := make([]byte, PublicSize)
	private := new(PrivateKey)
	if C.PQCLEAN_HQC256_CLEAN_crypto_kem_keypair((*C.uint8_t)(&public[0]), (*C.uint8_t)(&private[0])) != 0 {
		clear(private[:])
		return nil, nil, errKEM
	}
	return public, private, nil
}

func (k *PrivateKey) Decapsulate(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) != CiphertextSize {
		return nil, errKEM
	}
	secret := make([]byte, SecretSize)
	if C.PQCLEAN_HQC256_CLEAN_crypto_kem_dec((*C.uint8_t)(&secret[0]), (*C.uint8_t)(&ciphertext[0]), (*C.uint8_t)(&k[0])) != 0 {
		clear(secret)
		return nil, errKEM
	}
	return secret, nil
}

// Encapsulate implements the relay side for the isolated integration tests.
func Encapsulate(public []byte) ([]byte, []byte, error) {
	if len(public) != PublicSize {
		return nil, nil, errKEM
	}
	secret, ciphertext := make([]byte, SecretSize), make([]byte, CiphertextSize)
	if C.PQCLEAN_HQC256_CLEAN_crypto_kem_enc((*C.uint8_t)(&ciphertext[0]), (*C.uint8_t)(&secret[0]), (*C.uint8_t)(&public[0])) != 0 {
		clear(secret)
		return nil, nil, errKEM
	}
	return secret, ciphertext, nil
}
