package vault

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"bestencryption/internal/securemem"
)

const (
	// keyFileInfo separates key file derivation from any other use of HKDF.
	keyFileInfo = "best-encryption/keyfile/v1"

	// GeneratedKeyFileSize is the size of key files created by GenerateKeyFile
	// (512 random bits).
	GeneratedKeyFileSize = 64

	// MaxKeyFileSize is the largest key file accepted.
	MaxKeyFileSize = 64 << 20
)

var (
	ErrEmptyKeyFile    = errors.New("key file is empty")
	ErrKeyFileTooLarge = errors.New("key file is too large")
)

// KeyFile holds the SHA-256 digest of a key file in secure memory. The file
// content itself is never kept.
//
// Any file can be a key file (a photo, a document, random bytes). It must be
// kept byte-for-byte identical: re-saving or compressing it changes the key.
type KeyFile struct {
	digest *securemem.Buffer
}

// NewKeyFile hashes key file content. The caller remains responsible for
// wiping data.
func NewKeyFile(data []byte) (*KeyFile, error) {
	if len(data) == 0 {
		return nil, ErrEmptyKeyFile
	}
	if len(data) > MaxKeyFileSize {
		return nil, ErrKeyFileTooLarge
	}
	sum := sha256.Sum256(data)
	defer securemem.Wipe(sum[:])
	buf, err := securemem.FromBytes(sum[:])
	if err != nil {
		return nil, err
	}
	return &KeyFile{digest: buf}, nil
}

// ReadKeyFile hashes a key file from r without holding it in memory.
func ReadKeyFile(r io.Reader) (*KeyFile, error) {
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(r, MaxKeyFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("reading key file: %w", err)
	}
	if n == 0 {
		return nil, ErrEmptyKeyFile
	}
	if n > MaxKeyFileSize {
		return nil, ErrKeyFileTooLarge
	}
	sum := h.Sum(nil)
	defer securemem.Wipe(sum)
	buf, err := securemem.FromBytes(sum)
	if err != nil {
		return nil, err
	}
	return &KeyFile{digest: buf}, nil
}

// GenerateKeyFile returns new random key file content. The caller must wipe
// it after writing it out.
func GenerateKeyFile() ([]byte, error) {
	data := make([]byte, GeneratedKeyFileSize)
	if _, err := rand.Read(data); err != nil {
		return nil, fmt.Errorf("random key file: %w", err)
	}
	return data, nil
}

// Destroy wipes the digest. Safe to call more than once and on nil.
func (k *KeyFile) Destroy() {
	if k == nil {
		return
	}
	k.digest.Destroy()
	k.digest = nil
}

// combine mixes the Argon2id output with the key file digest:
// key = HKDF-SHA256(secret = argon2 || sha256(file), salt, info).
func (k *KeyFile) combine(argonKey, salt []byte) (*securemem.Buffer, error) {
	secret := make([]byte, 0, len(argonKey)+sha256.Size)
	secret = append(secret, argonKey...)
	secret = append(secret, k.digest.Bytes()...)
	defer securemem.Wipe(secret)

	key, err := hkdf.Key(sha256.New, secret, salt, keyFileInfo, keySize)
	if err != nil {
		return nil, err
	}
	defer securemem.Wipe(key)
	return securemem.FromBytes(key)
}
