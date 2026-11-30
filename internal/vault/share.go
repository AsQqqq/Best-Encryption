package vault

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"

	"bestencryption/internal/securemem"
)

// Share layout ("BES1"):
//
//	magic      4  bytes  "BES1"
//	set ID     16 bytes  random, identical in all shares of one split
//	threshold  1  byte   K, shares needed to restore
//	count      1  byte   N, shares created
//	index      1  byte   x coordinate of this share (1..N)
//	nonce      24 bytes  identical in all shares
//	key share  32 bytes  Shamir share of the random encryption key
//	payload    M  bytes  XChaCha20-Poly1305 ciphertext + tag, identical in all
//
// The payload is authenticated with magic|set ID|threshold|count as
// associated data. Wrong or mixed shares are detected when restoring.

const (
	setIDSize = 16

	shareCommonSize = magicSize + setIDSize + 2 // authenticated header
	shareHeaderSize = shareCommonSize + 1 + nonceSize + keySize

	// MinShares and MaxShares bound N; the threshold K is 2..N.
	MinShares = 2
	MaxShares = 16
)

var (
	ErrInvalidThreshold = fmt.Errorf("threshold must be 2..N and N must be %d..%d", MinShares, MaxShares)
	ErrMixedShares      = errors.New("the shares belong to different splits")
	ErrDuplicateShare   = errors.New("this share was already added")
	ErrNotEnoughShares  = errors.New("not enough shares to restore the text")
	ErrSharesCorrupted  = errors.New("the shares are damaged or do not belong together")
)

// ShareInfo describes a share without restoring anything.
type ShareInfo struct {
	SetID     [setIDSize]byte
	Threshold int
	Count     int
	Index     int
}

// SameSet reports whether two shares come from the same split.
func (s ShareInfo) SameSet(o ShareInfo) bool {
	return s.SetID == o.SetID && s.Threshold == o.Threshold && s.Count == o.Count
}

// Split encrypts plaintext with a random key and splits the key into count
// shares, any threshold of which restore the text. No seed phrase is
// involved: the shares themselves are the secret.
func Split(plaintext []byte, threshold, count int) ([][]byte, error) {
	if count < MinShares || count > MaxShares || threshold < 2 || threshold > count {
		return nil, ErrInvalidThreshold
	}
	if err := checkPlaintext(plaintext); err != nil {
		return nil, err
	}

	key, err := securemem.New(keySize)
	if err != nil {
		return nil, err
	}
	defer key.Destroy()
	if _, err := rand.Read(key.Bytes()); err != nil {
		return nil, fmt.Errorf("random key: %w", err)
	}

	common := make([]byte, shareCommonSize)
	off := copy(common, magicShare)
	if _, err := rand.Read(common[off : off+setIDSize]); err != nil {
		return nil, fmt.Errorf("random set ID: %w", err)
	}
	off += setIDSize
	common[off] = byte(threshold)
	common[off+1] = byte(count)

	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("random nonce: %w", err)
	}

	sealed, err := sealPayload(key.Bytes(), common, nonce, plaintext)
	if err != nil {
		return nil, err
	}
	ciphertext := sealed[len(common):]

	keyShares, err := shamirSplit(key.Bytes(), threshold, count)
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, s := range keyShares {
			securemem.Wipe(s)
		}
	}()

	out := make([][]byte, count)
	for i := 0; i < count; i++ {
		share := make([]byte, 0, shareHeaderSize+len(ciphertext))
		share = append(share, common...)
		share = append(share, byte(i+1))
		share = append(share, nonce...)
		share = append(share, keyShares[i]...)
		share = append(share, ciphertext...)
		out[i] = share
	}
	return out, nil
}

// InspectShare parses the public part of a share.
func InspectShare(blob []byte) (ShareInfo, error) {
	var info ShareInfo
	switch KindOf(blob) {
	case KindShare:
	case KindPhrase, KindKeyFile:
		return info, ErrNotAShare
	default:
		return info, ErrUnknownFormat
	}
	if len(blob) < shareHeaderSize+lengthPrefixSize+tagSize {
		return info, ErrMalformed
	}
	if len(blob) > shareHeaderSize+maxFramedSize()+tagSize {
		return info, ErrTooLarge
	}
	off := magicSize
	copy(info.SetID[:], blob[off:off+setIDSize])
	off += setIDSize
	info.Threshold = int(blob[off])
	info.Count = int(blob[off+1])
	info.Index = int(blob[off+2])
	if info.Count < MinShares || info.Count > MaxShares ||
		info.Threshold < 2 || info.Threshold > info.Count ||
		info.Index < 1 || info.Index > info.Count {
		return info, ErrMalformed
	}
	return info, nil
}

// Combine restores the text from shares. Extra shares beyond the threshold
// are checked for consistency and otherwise ignored. The returned buffer
// must be destroyed by the caller.
func Combine(shares [][]byte) (*securemem.Buffer, error) {
	if len(shares) == 0 {
		return nil, ErrNotEnoughShares
	}
	first, err := InspectShare(shares[0])
	if err != nil {
		return nil, err
	}
	payloadStart := shareCommonSize + 1
	seen := make(map[int]bool, len(shares))
	for _, s := range shares {
		info, err := InspectShare(s)
		if err != nil {
			return nil, err
		}
		if !info.SameSet(first) ||
			!bytes.Equal(s[payloadStart:payloadStart+nonceSize], shares[0][payloadStart:payloadStart+nonceSize]) ||
			!bytes.Equal(s[shareHeaderSize:], shares[0][shareHeaderSize:]) {
			return nil, ErrMixedShares
		}
		if seen[info.Index] {
			return nil, ErrDuplicateShare
		}
		seen[info.Index] = true
	}
	if len(shares) < first.Threshold {
		return nil, fmt.Errorf("%w: have %d of %d", ErrNotEnoughShares, len(shares), first.Threshold)
	}

	use := shares[:first.Threshold]
	xs := make([]byte, len(use))
	ys := make([][]byte, len(use))
	for i, s := range use {
		xs[i] = s[shareCommonSize]
		ys[i] = s[payloadStart+nonceSize : shareHeaderSize]
	}
	keyBytes, err := shamirCombine(xs, ys)
	if err != nil {
		return nil, ErrSharesCorrupted
	}
	key, err := securemem.FromBytes(keyBytes)
	securemem.Wipe(keyBytes)
	if err != nil {
		return nil, err
	}
	defer key.Destroy()

	base := shares[0]
	plain, err := openPayload(key.Bytes(), base[:shareCommonSize],
		base[payloadStart:payloadStart+nonceSize], base[shareHeaderSize:])
	if err != nil {
		if errors.Is(err, errAuth) {
			return nil, ErrSharesCorrupted
		}
		return nil, err
	}
	return plain, nil
}
