package remoteaccess

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
)

// ValidPublicKey checks a WireGuard public key: base64 of 32 bytes, canonically encoded, not all zero.
func ValidPublicKey(k string) error {
	raw, err := base64.StdEncoding.DecodeString(k)
	if err != nil || len(raw) != 32 || base64.StdEncoding.EncodeToString(raw) != k {
		return errors.New("public_key must be a base64 WireGuard public key (44 characters)")
	}
	zero := true
	for _, b := range raw {
		if b != 0 {
			zero = false
		}
	}
	if zero {
		return errors.New("public_key must not be all zero")
	}
	return nil
}

// GenerateKeyPair makes a WireGuard (X25519) key pair, base64 encoded. Used for peers that ask the server to
// generate their key; the private half is returned once to the caller and never kept.
func GenerateKeyPair() (private, public string, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

// PublicFromPrivate derives the public key from a base64 private key.
func PublicFromPrivate(private string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(private)
	if err != nil || len(raw) != 32 {
		return "", errors.New("private key must be a base64 WireGuard key (44 characters)")
	}
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}
