package main

import (
	"math"
	"unicode"
	"unicode/utf8"
)

// passphraseStrength returns a rough strength level (0..4) and a label.
//
// The estimate is length * log2(alphabet size), where the alphabet grows with
// every character class used. Long runs of one character are penalised. It is
// only a hint for the user: real strength depends on how unpredictable the
// phrase is, which no program can measure.
func passphraseStrength(p []byte) (int, string) {
	var lower, upper, digit, symbol, space, other bool
	runes := 0
	repeats := 0
	var prev rune = -1
	for i := 0; i < len(p); {
		r, size := utf8.DecodeRune(p[i:])
		i += size
		runes++
		if r == prev {
			repeats++
		}
		prev = r
		switch {
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= '0' && r <= '9':
			digit = true
		case r == ' ':
			space = true
		case r < utf8.RuneSelf && unicode.IsPrint(r):
			symbol = true
		default:
			other = true // non-ASCII letters (Cyrillic etc.) and other symbols
		}
	}

	pool := 0
	if lower {
		pool += 26
	}
	if upper {
		pool += 26
	}
	if digit {
		pool += 10
	}
	if symbol {
		pool += 32
	}
	if space {
		pool++
	}
	if other {
		pool += 64
	}
	if pool < 2 {
		pool = 2
	}

	effective := runes - repeats
	if effective < 1 {
		effective = 1
	}
	bits := float64(effective) * math.Log2(float64(pool))

	switch {
	case bits < 40:
		return 1, "weak"
	case bits < 64:
		return 2, "fair"
	case bits < 96:
		return 3, "good"
	default:
		return 4, "strong"
	}
}
