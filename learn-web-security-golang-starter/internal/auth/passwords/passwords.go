package passwords

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	MaxLength         = 128
	argon2Memory      = 19 * 1024
	argon2Iterations  = 2
	argon2Parallelism = 1
	argon2SaltLength  = 16
	argon2KeyLength   = 32
)

func Hash(password string) (string, error) {
	if utf8.RuneCountInString(password) > MaxLength {
		return "", fmt.Errorf("password must not exceed %d characters", MaxLength)
	}

	salt := make([]byte, argon2SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate password salt: %w", err)
	}

	derivedKey := argon2.IDKey(
		[]byte(password),
		salt,
		argon2Iterations,
		argon2Memory,
		argon2Parallelism,
		argon2KeyLength,
	)

	return encodeArgon2idHash(argon2idHash{
		version:     argon2.Version,
		memoryKiB:   argon2Memory,
		iterations:  argon2Iterations,
		parallelism: argon2Parallelism,
		salt:        salt,
		derivedKey:  derivedKey,
	}), nil
}

func Verify(password, encodedHash string) bool {
	if utf8.RuneCountInString(password) > MaxLength {
		return false
	}

	// Verify legacy SHA-256 hashes.
	if expectedHash, ok := decodeLegacyHash(encodedHash); ok {
		candidateHash := sha256.Sum256([]byte(password))
		return subtle.ConstantTimeCompare(candidateHash[:], expectedHash) == 1
	}

	// Verify Argon2id hashes.
	storedHash, ok := parseArgon2idHash(encodedHash)
	if !ok || storedHash.version != argon2.Version {
		return false
	}

	candidateKey := argon2.IDKey(
		[]byte(password),
		storedHash.salt,
		storedHash.iterations,
		storedHash.memoryKiB,
		storedHash.parallelism,
		uint32(len(storedHash.derivedKey)),
	)

	return subtle.ConstantTimeCompare(candidateKey, storedHash.derivedKey) == 1
}

func NeedsRehash(string) bool {
	return false
}
