// Package vault implements the encrypted container format.
//
// Security model: the program is fully open; all secrecy comes from the seed
// phrase. The phrase is stretched with Argon2id (memory-hard, which makes
// brute force expensive on GPUs/ASICs) together with a random salt, and the
// resulting 256-bit key encrypts the text with XChaCha20-Poly1305
// (authenticated encryption: a wrong phrase or any modification of the vault
// is detected and nothing is revealed).
//
// Binary layout (all integers big-endian):
//
//	magic     4  bytes  "BEV1" (vaults made before the rename: "CBV1")
//	time      4  bytes  Argon2id iterations
//	memory    4  bytes  Argon2id memory in KiB
//	threads   1  byte   Argon2id parallelism
//	salt      32 bytes  random
//	nonce     24 bytes  random
//	payload   N  bytes  XChaCha20-Poly1305 ciphertext + 16-byte tag
//
// The whole header is authenticated as associated data. The plaintext is
// framed as a 4-byte length followed by the text and zero padding up to a
// multiple of 256 bytes, so the vault does not reveal the exact text length
// (e.g. 12 vs 24 seed words look the same).
package vault

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"

	"bestencryption/internal/securemem"
)

const (
	magic            = "BEV1"
	legacyMagic      = "CBV1" // vaults made before the rename; read-only
	saltSize         = 32
	keySize          = chacha20poly1305.KeySize
	nonceSize        = chacha20poly1305.NonceSizeX
	lengthPrefixSize = 4
	paddingBlock     = 256
	headerSize       = len(magic) + 4 + 4 + 1 + saltSize + nonceSize

	armorBegin = "-----BEGIN BEST ENCRYPTION VAULT-----"
	armorEnd   = "-----END BEST ENCRYPTION VAULT-----"

	// Armor lines of vaults made before the rename; accepted when reading.
	legacyArmorBegin = "-----BEGIN CRYPTOBUILD VAULT-----"
	legacyArmorEnd   = "-----END CRYPTOBUILD VAULT-----"
	armorWidth       = 64

	// MaxPlaintextSize limits the size of the text that can be encrypted.
	MaxPlaintextSize = 16 << 20

	maxTime      = 64
	minMemoryKiB = 8 * 1024
	maxMemoryKiB = 4 * 1024 * 1024
	maxThreads   = 64
)

var (
	ErrEmptyPassphrase = errors.New("seed phrase must not be empty")
	ErrEmptyPlaintext  = errors.New("nothing to encrypt")
	ErrTooLarge        = errors.New("text is too large")
	ErrMalformed       = errors.New("vault data is malformed or truncated")
	ErrUnknownFormat   = errors.New("not a Best Encryption vault")
	ErrDecrypt         = errors.New("wrong seed phrase or the vault was modified")
)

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

// Encrypt seals plaintext with a key derived from passphrase and returns the
// binary vault.
func Encrypt(plaintext, passphrase []byte, p Params) ([]byte, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	if len(passphrase) == 0 {
		return nil, ErrEmptyPassphrase
	}
	if len(plaintext) == 0 {
		return nil, ErrEmptyPlaintext
	}
	if len(plaintext) > MaxPlaintextSize {
		return nil, ErrTooLarge
	}

	header := make([]byte, headerSize)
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

	key, err := deriveKey(passphrase, salt, p)
	if err != nil {
		return nil, err
	}
	defer key.Destroy()

	aead, err := chacha20poly1305.NewX(key.Bytes())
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

	out := make([]byte, headerSize, headerSize+framedSize+aead.Overhead())
	copy(out, header)
	return aead.Seal(out, nonce, buf, header), nil
}

// Decrypt opens a binary vault. The returned buffer holds the original text
// and must be destroyed by the caller.
func Decrypt(blob, passphrase []byte) (*securemem.Buffer, error) {
	if len(passphrase) == 0 {
		return nil, ErrEmptyPassphrase
	}
	overhead := chacha20poly1305.Overhead
	if len(blob) < headerSize+lengthPrefixSize+overhead {
		return nil, ErrMalformed
	}
	if len(blob) > headerSize+MaxPlaintextSize+paddingBlock+lengthPrefixSize+overhead {
		return nil, ErrTooLarge
	}
	if !hasMagic(blob) {
		return nil, ErrUnknownFormat
	}

	off := len(magic)
	p := Params{
		Time:      binary.BigEndian.Uint32(blob[off:]),
		MemoryKiB: binary.BigEndian.Uint32(blob[off+4:]),
		Threads:   blob[off+8],
	}
	off += 9
	if err := p.validate(); err != nil {
		return nil, err
	}
	salt := blob[off : off+saltSize]
	off += saltSize
	nonce := blob[off : off+nonceSize]
	header := blob[:headerSize]
	ciphertext := blob[headerSize:]

	key, err := deriveKey(passphrase, salt, p)
	if err != nil {
		return nil, err
	}
	defer key.Destroy()

	aead, err := chacha20poly1305.NewX(key.Bytes())
	if err != nil {
		return nil, err
	}

	framed, err := securemem.New(len(ciphertext) - overhead)
	if err != nil {
		return nil, err
	}
	defer framed.Destroy()

	opened, err := aead.Open(framed.Full()[:0], nonce, ciphertext, header)
	if err != nil {
		return nil, ErrDecrypt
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
	result, err := securemem.FromBytes(buf[lengthPrefixSize : lengthPrefixSize+n])
	if err != nil {
		return nil, err
	}
	return result, nil
}

func deriveKey(passphrase, salt []byte, p Params) (*securemem.Buffer, error) {
	raw := argon2.IDKey(passphrase, salt, p.Time, p.MemoryKiB, p.Threads, keySize)
	defer securemem.Wipe(raw)
	return securemem.FromBytes(raw)
}

func roundUp(n, block int) int {
	return ((n + block - 1) / block) * block
}

// Armor encodes a binary vault as copy-paste friendly text.
func Armor(blob []byte) string {
	enc := base64.StdEncoding.EncodeToString(blob)
	var sb strings.Builder
	sb.Grow(len(enc) + len(enc)/armorWidth + len(armorBegin) + len(armorEnd) + 4)
	sb.WriteString(armorBegin)
	sb.WriteByte('\n')
	for len(enc) > armorWidth {
		sb.WriteString(enc[:armorWidth])
		sb.WriteByte('\n')
		enc = enc[armorWidth:]
	}
	if len(enc) > 0 {
		sb.WriteString(enc)
		sb.WriteByte('\n')
	}
	sb.WriteString(armorEnd)
	sb.WriteByte('\n')
	return sb.String()
}

// Dearmor decodes text produced by Armor. It tolerates missing armor lines,
// extra whitespace and line breaks inserted by editors or messengers.
func Dearmor(text []byte) ([]byte, error) {
	s := string(text)
	for _, begin := range []string{armorBegin, legacyArmorBegin} {
		if i := strings.Index(s, begin); i >= 0 {
			s = s[i+len(begin):]
			break
		}
	}
	for _, end := range []string{armorEnd, legacyArmorEnd} {
		if i := strings.Index(s, end); i >= 0 {
			s = s[:i]
			break
		}
	}
	clean := strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s)
	if clean == "" {
		return nil, ErrMalformed
	}
	blob, err := base64.StdEncoding.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if !hasMagic(blob) {
		return nil, ErrUnknownFormat
	}
	return blob, nil
}

// IsArmorEnd reports whether line is the closing armor line.
func IsArmorEnd(line []byte) bool {
	trimmed := string(bytes.TrimSpace(line))
	return trimmed == armorEnd || trimmed == legacyArmorEnd
}

// hasMagic reports whether blob starts with the current or the legacy magic.
// Both have the same length, so the header layout is identical.
func hasMagic(blob []byte) bool {
	return bytes.HasPrefix(blob, []byte(magic)) || bytes.HasPrefix(blob, []byte(legacyMagic))
}
