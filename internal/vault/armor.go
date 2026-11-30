package vault

import (
	"encoding/base64"
	"fmt"
	"strings"
	"unicode"
)

const (
	armorWidth = 64

	labelVault  = "BEST ENCRYPTION VAULT"
	labelShare  = "BEST ENCRYPTION SHARE"
	armorPrefix = "-----"
)

// Armor encodes a vault or share as copy-paste friendly text:
//
//	-----BEGIN BEST ENCRYPTION VAULT-----
//	<base64, 64 characters per line>
//	-----END BEST ENCRYPTION VAULT-----
func Armor(blob []byte) string {
	label := labelVault
	if KindOf(blob) == KindShare {
		label = labelShare
	}
	enc := base64.StdEncoding.EncodeToString(blob)
	var sb strings.Builder
	sb.Grow(len(enc) + len(enc)/armorWidth + 2*len(label) + 32)
	sb.WriteString(armorPrefix + "BEGIN " + label + armorPrefix + "\n")
	for len(enc) > armorWidth {
		sb.WriteString(enc[:armorWidth])
		sb.WriteByte('\n')
		enc = enc[armorWidth:]
	}
	if len(enc) > 0 {
		sb.WriteString(enc)
		sb.WriteByte('\n')
	}
	sb.WriteString(armorPrefix + "END " + label + armorPrefix + "\n")
	return sb.String()
}

// DearmorAll decodes every armored block found in text (several shares can
// be pasted at once). Text without armor lines is decoded as one block.
// Editors and messengers may add spaces and line breaks; they are ignored.
func DearmorAll(text []byte) ([][]byte, error) {
	lines := strings.Split(string(text), "\n")

	hasArmor := false
	for _, l := range lines {
		if isArmorBegin(strings.TrimSpace(l)) {
			hasArmor = true
			break
		}
	}
	if !hasArmor {
		var body strings.Builder
		for _, l := range lines {
			if !strings.HasPrefix(strings.TrimSpace(l), armorPrefix) {
				body.WriteString(l)
			}
		}
		blob, err := decodeBlock(body.String())
		if err != nil {
			return nil, err
		}
		return [][]byte{blob}, nil
	}

	var blobs [][]byte
	var body strings.Builder
	inBlock := false
	flush := func() error {
		if !inBlock {
			return nil
		}
		blob, err := decodeBlock(body.String())
		if err != nil {
			return err
		}
		blobs = append(blobs, blob)
		body.Reset()
		inBlock = false
		return nil
	}
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		switch {
		case isArmorBegin(line):
			if err := flush(); err != nil {
				return nil, err
			}
			inBlock = true
		case isArmorEnd(line):
			if err := flush(); err != nil {
				return nil, err
			}
		case inBlock:
			body.WriteString(line)
		}
	}
	// Tolerate a missing END line on the last block.
	if err := flush(); err != nil {
		return nil, err
	}
	if len(blobs) == 0 {
		return nil, ErrNothingToDecrypt
	}
	return blobs, nil
}

// Dearmor decodes exactly one block.
func Dearmor(text []byte) ([]byte, error) {
	blobs, err := DearmorAll(text)
	if err != nil {
		return nil, err
	}
	if len(blobs) != 1 {
		return nil, ErrMultipleBlocks
	}
	return blobs[0], nil
}

// IsArmorEnd reports whether line closes an armored block.
func IsArmorEnd(line []byte) bool {
	return isArmorEnd(strings.TrimSpace(string(line)))
}

func isArmorBegin(line string) bool {
	return strings.HasPrefix(line, armorPrefix+"BEGIN ") && strings.HasSuffix(line, armorPrefix)
}

func isArmorEnd(line string) bool {
	return strings.HasPrefix(line, armorPrefix+"END ") && strings.HasSuffix(line, armorPrefix)
}

func decodeBlock(s string) ([]byte, error) {
	clean := strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s)
	if clean == "" {
		return nil, ErrNothingToDecrypt
	}
	blob, err := base64.StdEncoding.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if KindOf(blob) == KindUnknown {
		return nil, ErrUnknownFormat
	}
	return blob, nil
}
