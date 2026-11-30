// Package vault implements the Best Encryption container formats.
//
// Three kinds of containers exist (see FORMAT.md for the full specification):
//
//   - phrase vault ("BEV1"): text encrypted with a key derived from a seed
//     phrase with Argon2id;
//   - key file vault ("BEK1"): same, but the key is derived from the seed
//     phrase AND a key file, both are required to decrypt;
//   - shares ("BES1"): text encrypted with a random key that is split with
//     Shamir's secret sharing; any K of N shares restore the text.
//
// Encryption is XChaCha20-Poly1305 everywhere: a wrong secret or any change
// of the data is detected and nothing is revealed. The plaintext is framed as
// a 4-byte length, the text and zero padding up to a multiple of 256 bytes,
// so containers do not reveal the exact text length.
//
// Seed phrases are normalized to Unicode NFC before key derivation, so the
// same phrase typed on different systems always gives the same key.
package vault

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/text/unicode/norm"

	"bestencryption/internal/securemem"
)

const (
	magicPhrase  = "BEV1"
	magicKeyFile = "BEK1"
	magicShare   = "BES1"
	// Phrase vaults created before the project was renamed. Read-only.
	magicLegacy = "CBV1"

	magicSize        = 4
	saltSize         = 32
	keySize          = chacha20poly1305.KeySize
	nonceSize        = chacha20poly1305.NonceSizeX
	tagSize          = chacha20poly1305.Overhead
	lengthPrefixSize = 4
	paddingBlock     = 256

	// Header of phrase and key file vaults:
	// magic | time | memory | threads | salt | nonce
	vaultHeaderSize = magicSize + 4 + 4 + 1 + saltSize + nonceSize

	// MaxPlaintextSize limits the size of the text that can be encrypted.
	MaxPlaintextSize = 16 << 20

	maxTime      = 64
	minMemoryKiB = 8 * 1024
	maxMemoryKiB = 4 * 1024 * 1024
	maxThreads   = 64
)

var (
	ErrEmptyPassphrase  = errors.New("seed phrase must not be empty")
	ErrEmptyPlaintext   = errors.New("nothing to encrypt")
	ErrTooLarge         = errors.New("text is too large")
	ErrMalformed        = errors.New("data is malformed or truncated")
	ErrUnknownFormat    = errors.New("not a Best Encryption vault or share")
	ErrDecrypt          = errors.New("wrong seed phrase or the vault was modified")
	ErrDecryptKeyFile   = errors.New("wrong seed phrase, wrong key file, or the vault was modified")
	ErrKeyFileRequired  = errors.New("this vault was created with a key file; the key file is required")
	ErrKeyFileNotUsed   = errors.New("this vault was created without a key file")
	ErrNotAVault        = errors.New("this is a share, not a vault; restore it from shares")
	ErrNotAShare        = errors.New("this is a vault, not a share")
	ErrMultipleBlocks   = errors.New("expected one vault, found several blocks")
	ErrNothingToDecrypt = errors.New("no vault or share found in the input")
)

// Kind identifies a container type.
type Kind int

const (
	KindUnknown Kind = iota
	KindPhrase
	KindKeyFile
	KindShare
)

func (k Kind) String() string {
	switch k {
	case KindPhrase:
		return "seed phrase"
	case KindKeyFile:
		return "seed phrase + key file"
	case KindShare:
		return "share"
	default:
		return "unknown"
	}
}

// KindOf detects the container type from its magic bytes.
func KindOf(blob []byte) Kind {
	switch {
	case bytes.HasPrefix(blob, []byte(magicPhrase)), bytes.HasPrefix(blob, []byte(magicLegacy)):
		return KindPhrase
	case bytes.HasPrefix(blob, []byte(magicKeyFile)):
		return KindKeyFile
	case bytes.HasPrefix(blob, []byte(magicShare)):
		return KindShare
	default:
		return KindUnknown
	}
}

// Params are the Argon2id cost parameters. They are stored in every vault,
// so they can be raised in the future without breaking old vaults.
type Params struct {
	Time      uint32
	MemoryKiB uint32
	Threads   uint8
}

// DefaultParams: 256 MiB of memory and 4 passes. Every single guess of the
// seed phrase costs an attacker the same amount of memory and time.
var DefaultParams = Params{Time: 4, MemoryKiB: 256 * 1024, Threads: 4}

func (p Params) validate() error {
	if p.Time < 1 || p.Time > maxTime {
		return fmt.Errorf("%w: invalid Argon2 time %d", ErrMalformed, p.Time)
	}
	if p.MemoryKiB < minMemoryKiB || p.MemoryKiB > maxMemoryKiB {
		return fmt.Errorf("%w: invalid Argon2 memory %d KiB", ErrMalformed, p.MemoryKiB)
	}
	if p.Threads < 1 || p.Threads > maxThreads {
		return fmt.Errorf("%w: invalid Argon2 threads %d", ErrMalformed, p.Threads)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Phrase and key file vaults
// ---------------------------------------------------------------------------

// Encrypt seals plaintext with a key derived from the seed phrase.
func Encrypt(plaintext, passphrase []byte, p Params) ([]byte, error) {
	return sealVault(magicPhrase, plaintext, passphrase, nil, p, true)
}

// EncryptWithKeyFile seals plaintext with a key derived from the seed phrase
// and the key file. Both are required to decrypt.
func EncryptWithKeyFile(plaintext, passphrase []byte, kf *KeyFile, p Params) ([]byte, error) {
	if kf == nil || kf.digest == nil {
		return nil, ErrEmptyKeyFile
	}
	return sealVault(magicKeyFile, plaintext, passphrase, kf, p, true)
}

// Decrypt opens a phrase vault. The returned buffer holds the original text
// and must be destroyed by the caller.
func Decrypt(blob, passphrase []byte) (*securemem.Buffer, error) {
	switch KindOf(blob) {
	case KindPhrase:
		return openVault(blob, passphrase, nil)
	case KindKeyFile:
		return nil, ErrKeyFileRequired
	case KindShare:
		return nil, ErrNotAVault
	default:
		return nil, ErrUnknownFormat
	}
}

// DecryptWithKeyFile opens a key file vault.
func DecryptWithKeyFile(blob, passphrase []byte, kf *KeyFile) (*securemem.Buffer, error) {
	if kf == nil || kf.digest == nil {
		return nil, ErrEmptyKeyFile
	}
	switch KindOf(blob) {
	case KindKeyFile:
		return openVault(blob, passphrase, kf)
	case KindPhrase:
		return nil, ErrKeyFileNotUsed
	case KindShare:
		return nil, ErrNotAVault
	default:
		return nil, ErrUnknownFormat
	}
}

// PeekParams returns the Argon2id parameters stored in a vault without
// decrypting it. A public service uses it to refuse vaults crafted with
// huge cost parameters before spending memory and CPU on them.
func PeekParams(blob []byte) (Params, error) {
	if k := KindOf(blob); k != KindPhrase && k != KindKeyFile {
		if k == KindShare {
			return Params{}, ErrNotAVault
		}
		return Params{}, ErrUnknownFormat
	}
	if len(blob) < vaultHeaderSize {
		return Params{}, ErrMalformed
	}
	p := readParams(blob)
	if err := p.validate(); err != nil {
		return Params{}, err
	}
	return p, nil
}

func readParams(blob []byte) Params {
	return Params{
		Time:      binary.BigEndian.Uint32(blob[magicSize:]),
		MemoryKiB: binary.BigEndian.Uint32(blob[magicSize+4:]),
		Threads:   blob[magicSize+8],
	}
}

// sealVault builds a phrase or key file vault. normalize is false only in
// tests that recreate vaults made before NFC normalization was introduced.
func sealVault(magic string, plaintext, passphrase []byte, kf *KeyFile, p Params, normalize bool) ([]byte, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	if len(passphrase) == 0 {
		return nil, ErrEmptyPassphrase
	}
	if err := checkPlaintext(plaintext); err != nil {
		return nil, err
	}

	header := make([]byte, vaultHeaderSize)
	off := copy(header, magic)
	binary.BigEndian.PutUint32(header[off:], p.Time)
	off += 4
	binary.BigEndian.PutUint32(header[off:], p.MemoryKiB)
	off += 4
	header[off] = p.Threads
	off++
	salt := header[off : off+saltSize]
	off += saltSize
	nonce := header[off : off+nonceSize]
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("random salt: %w", err)
	}
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("random nonce: %w", err)
	}

	phrase := passphrase
	if normalize {
		phrase = normalizePassphrase(passphrase)
		defer securemem.Wipe(phrase)
	}
	key, err := deriveKey(phrase, salt, p, kf)
	if err != nil {
		return nil, err
	}
	defer key.Destroy()

	return sealPayload(key.Bytes(), header, nonce, plaintext)
}

func openVault(blob, passphrase []byte, kf *KeyFile) (*securemem.Buffer, error) {
	if len(passphrase) == 0 {
		return nil, ErrEmptyPassphrase
	}
	if len(blob) < vaultHeaderSize+lengthPrefixSize+tagSize {
		return nil, ErrMalformed
	}
	if len(blob) > vaultHeaderSize+maxFramedSize()+tagSize {
		return nil, ErrTooLarge
	}
	p := readParams(blob)
	if err := p.validate(); err != nil {
		return nil, err
	}
	off := magicSize + 9
	salt := blob[off : off+saltSize]
	nonce := blob[off+saltSize : off+saltSize+nonceSize]
	header := blob[:vaultHeaderSize]
	ciphertext := blob[vaultHeaderSize:]

	// Try the NFC form first (all current vaults). If the phrase as typed
	// differs from its NFC form, also try it unchanged: vaults created
	// before normalization was introduced used the raw bytes.
	candidates := [][]byte{normalizePassphrase(passphrase)}
	if !bytes.Equal(candidates[0], passphrase) {
		candidates = append(candidates, passphrase)
	}
	defer securemem.Wipe(candidates[0])

	for _, phrase := range candidates {
		key, err := deriveKey(phrase, salt, p, kf)
		if err != nil {
			return nil, err
		}
		plain, err := openPayload(key.Bytes(), header, nonce, ciphertext)
		key.Destroy()
		if err == nil {
			return plain, nil
		}
		if !errors.Is(err, errAuth) {
			return nil, err
		}
	}
	if kf != nil {
		return nil, ErrDecryptKeyFile
	}
	return nil, ErrDecrypt
}

// normalizePassphrase returns the NFC form of the phrase in a new slice that
// the caller must wipe.
func normalizePassphrase(p []byte) []byte {
	return norm.NFC.Append(make([]byte, 0, len(p)+8), p...)
}

func deriveKey(phrase, salt []byte, p Params, kf *KeyFile) (*securemem.Buffer, error) {
	raw := argon2.IDKey(phrase, salt, p.Time, p.MemoryKiB, p.Threads, keySize)
	defer securemem.Wipe(raw)
	if kf == nil {
		return securemem.FromBytes(raw)
	}
	return kf.combine(raw, salt)
}

// ---------------------------------------------------------------------------
// Payload: framing, padding and authenticated encryption
// ---------------------------------------------------------------------------

// errAuth marks an authentication failure (wrong key or modified data).
var errAuth = errors.New("authentication failed")

func checkPlaintext(plaintext []byte) error {
	if len(plaintext) == 0 {
		return ErrEmptyPlaintext
	}
	if len(plaintext) > MaxPlaintextSize {
		return ErrTooLarge
	}
	return nil
}

func maxFramedSize() int {
	return roundUp(lengthPrefixSize+MaxPlaintextSize, paddingBlock)
}

// sealPayload frames, pads and encrypts plaintext and returns aad||ciphertext.
func sealPayload(key, aad, nonce, plaintext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	framedSize := roundUp(lengthPrefixSize+len(plaintext), paddingBlock)
	framed, err := securemem.New(framedSize)
	if err != nil {
		return nil, err
	}
	defer framed.Destroy()
	buf := framed.Bytes()
	binary.BigEndian.PutUint32(buf, uint32(len(plaintext)))
	copy(buf[lengthPrefixSize:], plaintext)
	// The rest of the buffer is already zero (fresh secure allocation).

	out := make([]byte, len(aad), len(aad)+framedSize+tagSize)
	copy(out, aad)
	return aead.Seal(out, nonce, buf, aad), nil
}

// openPayload decrypts and unframes a payload into a secure buffer.
func openPayload(key, aad, nonce, ciphertext []byte) (*securemem.Buffer, error) {
	if len(ciphertext) < lengthPrefixSize+tagSize {
		return nil, ErrMalformed
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	framed, err := securemem.New(len(ciphertext) - tagSize)
	if err != nil {
		return nil, err
	}
	defer framed.Destroy()

	opened, err := aead.Open(framed.Full()[:0], nonce, ciphertext, aad)
	if err != nil {
		return nil, errAuth
	}
	if len(opened) > 0 && &opened[0] != &framed.Full()[0] {
		// Should not happen (capacity is exact), but never leave a copy behind.
		copy(framed.Full(), opened)
		securemem.Wipe(opened)
	}
	framed.SetLen(len(opened))
	buf := framed.Bytes()

	n := int(binary.BigEndian.Uint32(buf))
	if n > len(buf)-lengthPrefixSize {
		return nil, ErrMalformed
	}
	return securemem.FromBytes(buf[lengthPrefixSize : lengthPrefixSize+n])
}

func roundUp(n, block int) int {
	return ((n + block - 1) / block) * block
}
